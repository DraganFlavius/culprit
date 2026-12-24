// SPDX-License-Identifier: Apache-2.0
//! What a window cost, row by row. Every export says the same with its own words.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::{
    analyze::{Report, TrafficCost, Verdict, WorkloadReport, HOURS_PER_MONTH},
    config::UNKNOWN,
    governor::Level,
};

/// Dollars and seconds are what this window cost, so SQL can add them up.
/// `*_usd_month` are rates and must not be.
#[derive(Serialize)]
pub struct Row<'a> {
    pub time: u64,
    pub cluster: &'a str,
    pub zone: &'a str,
    pub node: &'a str,
    pub workload: &'a str,
    pub pods: Vec<&'a str>,
    pub seconds: f64,
    pub cpu_seconds: f64,
    pub cpu_usd: f64,
    /// Average over the window, without file cache that can go at any time.
    pub memory_gib: f64,
    pub memory_usd: f64,
    /// This workload's part of the capacity nobody used. With it, the rows of a
    /// window add up to the price of the node.
    pub idle_usd: f64,
    pub net_usd: f64,
    pub traffic_usd: BTreeMap<&'a str, f64>,
    pub traffic_bytes: BTreeMap<&'a str, u64>,
    pub unpriced_bytes: u64,
    pub usd_month: f64,
    pub baseline_usd_month: Option<f64>,
    pub verdict: Verdict,
    pub risk_score: u32,
    pub explanation: &'a str,
    pub top_function: &'a str,
    pub top_location: &'a str,
    pub overhead_percent: f64,
    pub detail_level: Level,
}

#[derive(Serialize)]
pub struct FunctionRow<'a> {
    pub time: u64,
    pub cluster: &'a str,
    pub node: &'a str,
    pub workload: &'a str,
    pub function: &'a str,
    pub location: &'a str,
    pub cpu_seconds: f64,
    pub cpu_usd: f64,
    /// 95% sampling error as a fraction of the value; the same for `net_error`.
    pub cpu_error: f64,
    pub net_usd: f64,
    pub net_error: f64,
}

/// Our own cost and the workloads too small to list: part of the bill too.
const AGENT: &str = "(culprit)";
const SMALL: &str = "(small workloads)";
/// Functions below this share of a workload are exported as one row.
const MIN_FUNCTION_SHARE: f64 = 0.01;
const OTHER: &str = "[other]";

/// Turns a monthly rate into dollars for this window.
fn window(r: &Report) -> f64 {
    r.seconds / (HOURS_PER_MONTH * 3600.0)
}

pub fn windows<'a>(r: &'a Report, node: &'a str) -> Vec<Row<'a>> {
    let part = window(r);
    let sum = |of: fn(&WorkloadReport) -> f64| r.workloads.iter().map(of).sum::<f64>();
    let cores = sum(|w| w.cores) + r.agent_cores + r.small_cores;
    let gib = sum(|w| w.memory_gib) + r.agent_memory_gib + r.small_memory_gib;
    // What a unit costs, and what each one in use pays for those nobody used.
    let price = |usd: f64, all: f64, used: f64| {
        let each = |n: f64| if n > 0.0 { usd / n } else { 0.0 };
        (each(all), (each(used) - each(all)).max(0.0))
    };
    let (core, core_idle) = price(r.node_usd_month - r.memory_usd_month, r.vcpus as f64, cores);
    let (gib, gib_idle) = price(r.memory_usd_month, r.memory_gib, gib);
    let row = |workload, cores: f64, memory_gib: f64| Row {
        time: r.unix_time,
        cluster: &r.cluster,
        zone: &r.zone,
        node,
        workload,
        pods: vec![],
        seconds: r.seconds,
        cpu_seconds: cores * r.seconds,
        cpu_usd: cores * core * part,
        memory_gib,
        memory_usd: memory_gib * gib * part,
        idle_usd: (cores * core_idle + memory_gib * gib_idle) * part,
        net_usd: 0.0,
        traffic_usd: BTreeMap::new(),
        traffic_bytes: BTreeMap::new(),
        unpriced_bytes: 0,
        usd_month: cores * core + memory_gib * gib,
        baseline_usd_month: None,
        verdict: Verdict::Normal,
        risk_score: 0,
        explanation: "",
        top_function: "",
        top_location: "",
        overhead_percent: r.quality.overhead.probes_percent + r.quality.overhead.daemon_percent,
        detail_level: r.quality.overhead.level,
    };
    let listed = r.workloads.iter().map(|w| {
        let f = w.functions.first();
        let bytes = |t: &TrafficCost| t.tx_bytes + t.rx_bytes;
        let traffic = || w.traffic.iter();
        Row {
            pods: w.pods.iter().map(String::as_str).collect(),
            net_usd: w.net_usd_month * part,
            traffic_usd: traffic()
                .map(|t| (t.class.as_str(), t.usd_month * part))
                .collect(),
            traffic_bytes: traffic().map(|t| (t.class.as_str(), bytes(t))).collect(),
            unpriced_bytes: traffic().filter(|t| t.class == UNKNOWN).map(bytes).sum(),
            usd_month: w.usd_month,
            baseline_usd_month: w.baseline_usd_month,
            verdict: w.verdict,
            risk_score: w.risks.first().map_or(0, |k| k.score),
            explanation: &w.explanation,
            top_function: f.map_or("", |f| &f.name),
            top_location: f.and_then(|f| f.location.as_deref()).unwrap_or(""),
            ..row(&w.name, w.cores, w.memory_gib)
        }
    });
    listed
        .chain([
            row(AGENT, r.agent_cores, r.agent_memory_gib),
            row(SMALL, r.small_cores, r.small_memory_gib),
        ])
        .collect()
}

pub fn functions<'a>(r: &'a Report, node: &'a str) -> Vec<FunctionRow<'a>> {
    let part = window(r);
    let mut out = Vec::new();
    for w in &r.workloads {
        let row = |function, location| FunctionRow {
            time: r.unix_time,
            cluster: &r.cluster,
            node,
            workload: &w.name,
            function,
            location,
            cpu_seconds: 0.0,
            cpu_usd: 0.0,
            cpu_error: 0.0,
            net_usd: 0.0,
            net_error: 0.0,
        };
        let mut other = row(OTHER, "");
        for f in &w.functions {
            let (cpu_seconds, cpu_usd) = (f.cores * r.seconds, f.usd_month * part);
            let net_usd = f.net_usd_month * part;
            if f.total() < w.usd_month * MIN_FUNCTION_SHARE {
                other.cpu_seconds += cpu_seconds;
                other.cpu_usd += cpu_usd;
                other.net_usd += net_usd;
                continue;
            }
            out.push(FunctionRow {
                cpu_seconds,
                cpu_usd,
                cpu_error: f.error,
                net_usd,
                net_error: f.net_error,
                ..row(&f.name, f.location.as_deref().unwrap_or(""))
            });
        }
        if other.cpu_usd + other.net_usd > 0.0 {
            out.push(other);
        }
    }
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn parse<T: Serialize>(rows: Vec<T>) -> Vec<serde_json::Value> {
        let value = |r| serde_json::to_value(r).unwrap();
        rows.iter().map(value).collect()
    }

    fn sum(rows: &[serde_json::Value], field: &str) -> f64 {
        rows.iter().map(|r| r[field].as_f64().unwrap()).sum()
    }

    pub fn report() -> Report {
        let f = |name: &str, cpu: f64, net: f64| {
            serde_json::json!({ "name": name, "location": null, "cores": cpu / 40.0, "usd_month": cpu,
                "error": 0.1, "baseline_usd_month": null, "net_usd_month": net, "net_error": 0.2 })
        };
        let w = |name: &str, cores: f64, net: f64, functions: Vec<serde_json::Value>| {
            serde_json::json!({ "name": name, "cores": cores, "cpu_usd_month": cores * 40.0,
                "net_usd_month": net, "usd_month": cores * 40.0 + net, "baseline_usd_month": null,
                "verdict": "normal", "explanation": "", "functions": functions, "risks": [],
                "traffic": [{ "class": "cross-az", "tx_bytes": 5, "rx_bytes": 6, "usd_month": net,
                    "top_function": null }], "known_exes": [], "known_peers": [] })
        };
        serde_json::from_value(serde_json::json!({
            "unix_time": 1, "node": "n", "node_usd_month": 80.0, "vcpus": 2, "seconds": 60.0, "hz": 49,
            "idle_cores": 1.45, "idle_usd_month": 58.0, "agent_cores": 0.01, "agent_usd_month": 0.4,
            "small_cores": 0.04, "net_usd_month": 30.0,
            "workloads": [
                w("shop/api/api", 0.4, 30.0, vec![f("a", 15.9, 28.0), f("b", 0.05, 2.0), f("c", 0.05, 0.0)]),
                w("shop/web/web", 0.1, 0.0, vec![f("d", 4.0, 0.0)]),
            ],
        }))
        .unwrap()
    }

    #[test]
    fn rows_of_a_window_add_up_to_the_price_of_the_node() {
        let rows = parse(windows(&report(), "n"));
        let node = 80.0 * 60.0 / (730.0 * 3600.0);
        assert!((sum(&rows, "cpu_usd") + sum(&rows, "idle_usd") - node).abs() < 1e-12);
        assert_eq!(rows.len(), 4); // two workloads, ourselves, the small ones
        assert_eq!(rows[0]["traffic_bytes"]["cross-az"], 11);
    }

    #[test]
    fn memory_takes_its_part_of_the_price_and_leaves_the_sum_alone() {
        let mut r = report();
        (r.memory_gib, r.memory_usd_month) = (8.0, 20.0);
        (r.agent_memory_gib, r.small_memory_gib) = (0.05, 0.2);
        r.workloads[0].memory_gib = 3.0;
        let rows = parse(windows(&r, "n"));
        let hours = 60.0 / 3600.0;
        let node = 80.0 / 730.0 * hours;
        let all: f64 = ["cpu_usd", "memory_usd", "idle_usd"]
            .iter()
            .map(|f| sum(&rows, f))
            .sum();
        assert!((all - node).abs() < 1e-12, "{all} vs {node}");
        let expected = 3.0 / 8.0 * 20.0 / 730.0 * hours;
        assert!((rows[0]["memory_usd"].as_f64().unwrap() - expected).abs() < 1e-12);
        assert_eq!(rows[1]["memory_usd"], 0.0);
    }

    #[test]
    fn functions_add_up_to_their_workloads() {
        let r = report();
        let (w, f) = (parse(windows(&r, "n")), parse(functions(&r, "n")));
        let api = |v: &[serde_json::Value]| -> Vec<serde_json::Value> {
            let it = v.iter().filter(|r| r["workload"] == "shop/api/api");
            it.cloned().collect()
        };
        for field in ["cpu_usd", "net_usd", "cpu_seconds"] {
            assert!((sum(&api(&w), field) - sum(&api(&f), field)).abs() < 1e-12);
        }
        assert_eq!(api(&f).len(), 3); // a, b and the rest
    }
}
