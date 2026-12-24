// SPDX-License-Identifier: Apache-2.0
//! OpenTelemetry over HTTP, as JSON. A collector passes it on to whatever a
//! company already uses. Costs are metrics, findings are log records.
//!
//! Costs are deltas: what this window cost. Adding them up gives the bill.

use anyhow::{Context, Result};
use reqwest::{
    blocking::{Client, RequestBuilder, Response},
    header::{HeaderMap, HeaderName, HeaderValue},
};
use serde_json::{json, Value};

use super::{rows, said, Answer, Batch, Target};
use crate::{
    alerts::Change,
    analyze::{Report, Verdict},
    collect::GIB,
    config,
};

/// The variable every OpenTelemetry client reads: "key=value,key2=value2".
const HEADERS: &str = "OTEL_EXPORTER_OTLP_HEADERS";
const METRICS: &str = "metrics";
const LOGS: &str = "logs";

const DELTA: u8 = 1;
const INFO: u8 = 9;
const WARN: u8 = 13;
const ERROR: u8 = 17;

pub struct Otlp {
    url: String,
    functions: bool,
    headers: HeaderMap,
}

impl Otlp {
    pub fn new(cfg: &config::Otlp) -> Result<Self> {
        let given = std::env::var(HEADERS).unwrap_or_default();
        Ok(Self {
            url: cfg.url.trim_end_matches('/').into(),
            functions: cfg.functions,
            // Not what is wrong with it: it is a secret.
            headers: headers(&given).with_context(|| format!("{HEADERS} is not key=value,..."))?,
        })
    }
}

fn headers(given: &str) -> Option<HeaderMap> {
    let mut all = HeaderMap::new();
    for pair in given.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=')?;
        let mut value = HeaderValue::from_bytes(&unescape(value.trim())?).ok()?;
        value.set_sensitive(true);
        all.insert(key.trim().parse::<HeaderName>().ok()?, value);
    }
    Some(all)
}

/// "Bearer%20abc", as the specification wants values to be written.
fn unescape(s: &str) -> Option<Vec<u8>> {
    let mut parts = s.split('%');
    let mut out = parts.next()?.as_bytes().to_vec();
    for p in parts {
        let code = u8::from_str_radix(p.get(..2)?, 16).ok()?;
        out.push(code);
        out.extend(&p.as_bytes()[2..]);
    }
    Some(out)
}

fn attributes(of: &[(&str, &str)]) -> Value {
    of.iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| json!({ "key": k, "value": { "stringValue": v } }))
        .collect()
}

/// "shop/checkout/api", and its parts under the names everybody uses for them.
fn workload(name: &str) -> Vec<(&str, &str)> {
    let mut all = vec![("culprit.workload", name)];
    if let [namespace, _, container] = name.split('/').collect::<Vec<_>>()[..] {
        all.push(("k8s.namespace.name", namespace));
        all.push(("k8s.container.name", container));
    }
    all
}

/// Points of one metric while they are collected.
struct Metric {
    name: &'static str,
    unit: &'static str,
    about: &'static str,
    /// Adds up over time, or stands for a moment.
    adds_up: bool,
    points: Vec<Value>,
}

struct Window {
    start: String,
    end: String,
}

impl Window {
    fn of(r: &Report) -> Self {
        let end = u128::from(r.unix_time) * 1_000_000_000;
        let length = (r.seconds * 1e9) as u128;
        Self {
            start: end.saturating_sub(length).to_string(),
            end: end.to_string(),
        }
    }
}

impl Metric {
    fn new(name: &'static str, unit: &'static str, about: &'static str, adds_up: bool) -> Self {
        Self {
            name,
            unit,
            about,
            adds_up,
            points: Vec::new(),
        }
    }

    fn add(&mut self, w: &Window, of: &[(&str, &str)], more: &[(&str, &str)], value: f64) {
        let of = [of, more].concat();
        self.points.push(json!({
            "startTimeUnixNano": w.start,
            "timeUnixNano": w.end,
            "asDouble": value,
            "attributes": attributes(&of),
        }));
    }

    fn finish(self) -> Option<Value> {
        if self.points.is_empty() {
            return None;
        }
        let mut m = json!({ "name": self.name, "unit": self.unit, "description": self.about });
        let points = json!(self.points);
        if self.adds_up {
            m["sum"] = json!({ "aggregationTemporality": DELTA, "isMonotonic": true, "dataPoints": points });
        } else {
            m["gauge"] = json!({ "dataPoints": points });
        }
        Some(m)
    }
}

fn metrics(r: &Report, node: &str, with_functions: bool) -> (usize, Vec<Value>) {
    let w = Window::of(r);
    let mut cost = Metric::new(
        "culprit.workload.cost",
        "{USD}",
        "What a workload cost. The types cpu, memory and idle of all workloads add up to the price of the node.",
        true,
    );
    let mut cpu = Metric::new("culprit.workload.cpu.time", "s", "CPU time, exact.", true);
    let mut memory = Metric::new(
        "culprit.workload.memory.usage",
        "By",
        "Memory in use on average, without file cache that can go at any time.",
        false,
    );
    let mut bytes = Metric::new(
        "culprit.workload.network.io",
        "By",
        "Bytes sent and received, by class of destination.",
        true,
    );
    let mut risk = Metric::new(
        "culprit.workload.risk.score",
        "1",
        "How much its most suspicious process looks like an attack, 0 to 100.",
        false,
    );
    for row in rows::windows(r, node) {
        let of = workload(row.workload);
        let kinds = [
            ("cpu", row.cpu_usd),
            ("memory", row.memory_usd),
            ("idle", row.idle_usd),
        ];
        for (kind, usd) in kinds.iter().filter(|(k, usd)| *k == "cpu" || *usd > 0.0) {
            cost.add(&w, &of, &[("culprit.cost.type", kind)], *usd);
        }
        for (class, usd) in row.traffic_usd.iter().filter(|(_, usd)| **usd > 0.0) {
            let more = [
                ("culprit.cost.type", "network"),
                ("culprit.traffic.class", class),
            ];
            cost.add(&w, &of, &more, *usd);
        }
        cpu.add(&w, &of, &[], row.cpu_seconds);
        memory.add(&w, &of, &[], row.memory_gib * GIB);
        for (class, n) in &row.traffic_bytes {
            bytes.add(&w, &of, &[("culprit.traffic.class", class)], *n as f64);
        }
        risk.add(&w, &of, &[], row.risk_score.into());
    }
    let mut functions = Metric::new(
        "culprit.function.cost",
        "{USD}",
        "What a function cost. The functions of a workload add up to its cpu and network.",
        true,
    );
    let rows = with_functions.then(|| rows::functions(r, node));
    for row in rows.into_iter().flatten() {
        let mut of = workload(row.workload);
        of.push(("code.function.name", row.function));
        let (file, line) = row
            .location
            .rsplit_once(':')
            .filter(|(_, l)| l.bytes().all(|c| c.is_ascii_digit()))
            .unwrap_or((row.location, ""));
        of.extend([("code.file.path", file), ("code.line.number", line)]);
        for (kind, usd) in [("cpu", row.cpu_usd), ("network", row.net_usd)] {
            if usd > 0.0 {
                functions.add(&w, &of, &[("culprit.cost.type", kind)], usd);
            }
        }
    }
    let mut overhead = Metric::new(
        "culprit.agent.overhead",
        "%",
        "The agent's own part of the node's CPU, measured.",
        false,
    );
    let o = &r.quality.overhead;
    overhead.add(&w, &[], &[], o.probes_percent + o.daemon_percent);
    let all = [cost, cpu, memory, bytes, risk, functions, overhead];
    let count = all.iter().map(|m| m.points.len()).sum();
    (count, all.into_iter().filter_map(Metric::finish).collect())
}

fn findings(r: &Report, changes: &[Change]) -> Vec<Value> {
    let time = Window::of(r).end;
    let word = |v: Verdict| {
        let v = serde_json::to_value(v).unwrap_or_default();
        v.as_str().unwrap_or_default().to_string()
    };
    let one = |c: &Change| {
        let w = &r.workloads[c.workload];
        let (severity, text) = match c.to {
            Verdict::Normal => (INFO, "INFO"),
            Verdict::SuspiciousProcess => (ERROR, "ERROR"),
            _ => (WARN, "WARN"),
        };
        let (from, to) = (word(c.from), word(c.to));
        let mut of = workload(&w.name);
        of.extend([
            ("event.name", "culprit.finding"),
            ("culprit.verdict", &to),
            ("culprit.verdict.previous", &from),
        ]);
        let mut of = attributes(&of);
        let numbers = [
            ("culprit.cost.usd_month", Some(w.usd_month)),
            ("culprit.cost.baseline_usd_month", w.baseline_usd_month),
            (
                "culprit.risk.score",
                w.risks.first().map(|k| f64::from(k.score)),
            ),
        ];
        for (key, value) in numbers {
            if let (Some(v), Some(of)) = (value, of.as_array_mut()) {
                of.push(json!({ "key": key, "value": { "doubleValue": v } }));
            }
        }
        json!({
            "timeUnixNano": time,
            "observedTimeUnixNano": time,
            "severityNumber": severity,
            "severityText": text,
            "body": { "stringValue": format!("{}: {}", w.name, w.explanation) },
            "attributes": of,
        })
    };
    changes.iter().map(one).collect()
}

impl Target for Otlp {
    fn batches(&self, r: &Report, changes: &[Change], node: &str) -> Result<Vec<Batch>> {
        let resource = json!({ "attributes": attributes(&[
            ("service.name", "culprit"),
            ("service.version", env!("CARGO_PKG_VERSION")),
            ("k8s.cluster.name", &r.cluster),
            ("k8s.node.name", node),
            ("cloud.availability_zone", &r.zone),
        ]) });
        let scope = json!({ "name": "culprit", "version": env!("CARGO_PKG_VERSION") });
        let (count, metrics) = metrics(r, node, self.functions);
        let logs = findings(r, changes);
        Ok(vec![
            // First: a finding should not wait behind numbers.
            Batch {
                kind: LOGS,
                rows: logs.len(),
                body: serde_json::to_vec(&json!({ "resourceLogs": [{ "resource": resource,
                    "scopeLogs": [{ "scope": scope, "logRecords": logs }] }] }))?,
            },
            Batch {
                kind: METRICS,
                rows: count,
                body: serde_json::to_vec(&json!({ "resourceMetrics": [{ "resource": resource,
                    "scopeMetrics": [{ "scope": scope, "metrics": metrics }] }] }))?,
            },
        ])
    }

    fn request(&self, http: &Client, kind: &str, _: &str) -> Option<RequestBuilder> {
        let r = http
            .post(format!("{}/v1/{kind}", self.url))
            .headers(self.headers.clone())
            .header("Content-Type", "application/json");
        Some(r)
    }

    fn answer(&self, r: Response) -> Answer {
        match r.status().as_u16() {
            200..300 => partial(&r.text().unwrap_or_default()),
            // The specification names these four as worth another try. A wrong
            // address or password is worth one too: a person will correct it.
            429 | 502..505 | 401 | 403 | 404 => Answer::Later(said(r)),
            _ => Answer::Refused(said(r)),
        }
    }
}

/// A success can still say that some of it was thrown away.
fn partial(body: &str) -> Answer {
    let answer: Value = serde_json::from_str(body).unwrap_or_default();
    let part = &answer["partialSuccess"];
    // 64-bit numbers are strings in this encoding, but not everybody knows.
    let number = |v: &Value| v.as_u64().or_else(|| v.as_str()?.parse().ok());
    let refused = ["rejectedDataPoints", "rejectedLogRecords"]
        .iter()
        .find_map(|k| number(&part[k]))
        .unwrap_or(0);
    if refused == 0 {
        return Answer::Taken;
    }
    let why = part["errorMessage"].as_str().unwrap_or("no reason given");
    Answer::Partly(refused, why.chars().take(200).collect())
}

#[cfg(test)]
mod tests {
    use super::{super::rows::tests::report, *};

    fn target(functions: bool) -> Otlp {
        Otlp {
            url: "http://x".into(),
            functions,
            headers: HeaderMap::new(),
        }
    }

    fn body(b: &Batch) -> Value {
        serde_json::from_slice(&b.body).unwrap()
    }

    fn points<'a>(v: &'a Value, name: &str) -> Vec<&'a Value> {
        let metrics = v["resourceMetrics"][0]["scopeMetrics"][0]["metrics"].as_array();
        let m = metrics.unwrap().iter().find(|m| m["name"] == name).unwrap();
        let of = if m["sum"].is_object() { "sum" } else { "gauge" };
        m[of]["dataPoints"].as_array().unwrap().iter().collect()
    }

    fn attribute<'a>(of: &'a Value, key: &str) -> Option<&'a str> {
        let all = of["attributes"].as_array()?;
        all.iter().find(|a| a["key"] == key)?["value"]["stringValue"].as_str()
    }

    #[test]
    fn costs_add_up_to_the_price_of_the_node_and_functions_to_their_workload() {
        let r = report();
        let all = target(true).batches(&r, &[], "node-1").unwrap();
        assert_eq!((all[0].kind, all[0].rows), (LOGS, 0));
        let v = body(&all[1]);
        let sum = |points: Vec<&Value>, not: &str| -> f64 {
            points
                .iter()
                .filter(|p| attribute(p, "culprit.cost.type") != Some(not))
                .map(|p| p["asDouble"].as_f64().unwrap())
                .sum()
        };
        let node = 80.0 * 60.0 / (730.0 * 3600.0);
        let costs = points(&v, "culprit.workload.cost");
        assert!((sum(costs.clone(), "network") - node).abs() < 1e-12);
        let api = |name| -> Vec<&Value> {
            points(&v, name)
                .into_iter()
                .filter(|p| attribute(p, "culprit.workload") == Some("shop/api/api"))
                .collect()
        };
        let whole = sum(api("culprit.workload.cost"), "idle");
        assert!((sum(api("culprit.function.cost"), "") - whole).abs() < 1e-12);

        let first = costs[0];
        assert_eq!(attribute(first, "k8s.namespace.name"), Some("shop"));
        assert_eq!(first["timeUnixNano"], "1000000000");
        let resource = &v["resourceMetrics"][0]["resource"];
        assert_eq!(attribute(resource, "k8s.node.name"), Some("node-1"));
        assert_eq!(attribute(resource, "k8s.cluster.name"), None, "not known");
        assert_eq!(all[1].rows, {
            let names = [
                "cost",
                "cpu.time",
                "memory.usage",
                "network.io",
                "risk.score",
            ];
            let of = names.map(|n| points(&v, &format!("culprit.workload.{n}")).len());
            let rest = ["culprit.function.cost", "culprit.agent.overhead"];
            of.iter().sum::<usize>() + rest.map(|n| points(&v, n).len()).iter().sum::<usize>()
        });
        let without = target(false).batches(&r, &[], "node-1").unwrap();
        assert!(!String::from_utf8_lossy(&without[1].body).contains("culprit.function.cost"));
    }

    #[test]
    fn a_finding_is_a_log_record_with_the_right_severity() {
        let mut r = report();
        r.workloads[0].explanation = "a file from /tmp talks to a mining port".into();
        let change = |from, to| Change {
            workload: 0,
            from,
            to,
        };
        let changes = [
            change(Verdict::Normal, Verdict::SuspiciousProcess),
            change(Verdict::CostlyTraffic, Verdict::Normal),
        ];
        let all = target(true).batches(&r, &changes, "n").unwrap();
        let v = body(&all[0]);
        let logs = &v["resourceLogs"][0]["scopeLogs"][0]["logRecords"];
        assert_eq!(all[0].rows, 2);
        assert_eq!(logs[0]["severityNumber"], ERROR);
        assert_eq!(logs[1]["severityNumber"], INFO);
        let verdict = attribute(&logs[0], "culprit.verdict");
        assert_eq!(verdict, Some("suspicious_process"));
        let text = logs[0]["body"]["stringValue"].as_str().unwrap();
        assert!(text.starts_with("shop/api/api: a file from /tmp"));
    }

    #[test]
    fn headers_follow_the_specification() {
        let h = headers("Authorization=Bearer%20a=b, x-tenant=shop,").unwrap();
        assert_eq!(h["authorization"], "Bearer a=b");
        assert_eq!(h["x-tenant"], "shop");
        assert!(headers("").unwrap().is_empty());
        for bad in ["no-value", "a b=c", "a=%zz", "a=%0a", "a=%"] {
            assert!(headers(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_partial_success_is_not_a_success() {
        assert!(matches!(partial("{}"), Answer::Taken));
        assert!(matches!(partial(""), Answer::Taken));
        assert!(matches!(partial(r#"{"partialSuccess":{}}"#), Answer::Taken));
        let said = r#"{"partialSuccess":{"rejectedDataPoints":"3","errorMessage":"too old"}}"#;
        assert!(matches!(partial(said), Answer::Partly(3, why) if why == "too old"));
    }
}
