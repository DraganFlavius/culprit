// SPDX-License-Identifier: Apache-2.0
//! Ships what every workload and function cost to ClickHouse in the customer's cloud.
//!
//! Rows go to disk first, so a database outage or an agent restart loses nothing
//! until the spool is full. What is then dropped is counted in the next report.
//! Each batch carries a fixed token, so a retry cannot insert twice.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use reqwest::blocking::Client;
use serde::Serialize;

use crate::{
    analyze::{Report, TrafficCost, Verdict, WorkloadReport, HOURS_PER_MONTH},
    baseline::write_atomic,
    config::{ClickHouse, UNKNOWN},
};

/// Dollars and seconds are what this window cost, so SQL can add them up.
/// `*_usd_month` are rates and must not be.
#[derive(Serialize)]
struct Row<'a> {
    time: u64,
    cluster: &'a str,
    zone: &'a str,
    node: &'a str,
    workload: &'a str,
    pods: Vec<&'a str>,
    seconds: f64,
    cpu_seconds: f64,
    cpu_usd: f64,
    /// Average over the window, without file cache that can go at any time.
    memory_gib: f64,
    memory_usd: f64,
    /// This workload's part of the capacity nobody used. With it, the rows of a
    /// window add up to the price of the node.
    idle_usd: f64,
    net_usd: f64,
    traffic_usd: BTreeMap<&'a str, f64>,
    traffic_bytes: BTreeMap<&'a str, u64>,
    unpriced_bytes: u64,
    usd_month: f64,
    baseline_usd_month: Option<f64>,
    verdict: Verdict,
    risk_score: u32,
    explanation: &'a str,
    top_function: &'a str,
    top_location: &'a str,
    overhead_percent: f64,
    detail_level: &'a str,
}

#[derive(Serialize)]
struct FunctionRow<'a> {
    time: u64,
    cluster: &'a str,
    node: &'a str,
    workload: &'a str,
    function: &'a str,
    location: &'a str,
    cpu_seconds: f64,
    cpu_usd: f64,
    /// 95% sampling error as a fraction of the value; the same for `net_error`.
    cpu_error: f64,
    net_usd: f64,
    net_error: f64,
}

/// Our own cost and the workloads too small to list: part of the bill too.
pub const AGENT: &str = "(culprit)";
pub const SMALL: &str = "(small workloads)";
/// Functions below this share of a workload are exported as one row.
const MIN_FUNCTION_SHARE: f64 = 0.01;
const OTHER: &str = "[other]";

fn json_lines<T: Serialize>(rows: impl IntoIterator<Item = T>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for row in rows {
        serde_json::to_writer(&mut out, &row)?;
        out.push(b'\n');
    }
    Ok(out)
}

/// Turns a monthly rate into dollars for this window.
fn window(r: &Report) -> f64 {
    r.seconds / (HOURS_PER_MONTH * 3600.0)
}

fn windows(r: &Report, node: &str) -> Result<Vec<u8>> {
    let part = window(r);
    let level = serde_json::to_value(r.quality.overhead.level)?;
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
        detail_level: level.as_str().unwrap_or(""),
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
    json_lines(listed.chain([
        row(AGENT, r.agent_cores, r.agent_memory_gib),
        row(SMALL, r.small_cores, r.small_memory_gib),
    ]))
}

fn functions(r: &Report, node: &str) -> Result<Vec<u8>> {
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
    json_lines(out)
}

/// Marks a batch for the functions table.
const FUNCTIONS: &str = ".functions";

pub struct Exporter {
    spool: PathBuf,
    functions: bool,
    limit: u64,
    seq: u64,
    lost: Arc<AtomicU64>,
}

impl Exporter {
    pub fn start(cfg: ClickHouse, state: &Path) -> Result<Self> {
        let spool = state.join("spool");
        fs::create_dir_all(&spool).with_context(|| format!("create {}", spool.display()))?;
        let http = Client::builder().timeout(Duration::from_secs(20)).build()?;
        let password = std::env::var("CLICKHOUSE_PASSWORD").unwrap_or_default();
        let limit = cfg.spool_mib.max(1) << 20;
        let functions = cfg.functions_table.is_some();
        let dir = spool.clone();
        thread::Builder::new()
            .name("export".into())
            .spawn(move || ship(&http, &cfg, &password, &dir))?;
        Ok(Self {
            spool,
            functions,
            limit,
            seq: 0,
            lost: Arc::default(),
        })
    }

    pub fn write(&mut self, r: &Report, node: &str) -> Result<()> {
        self.push(r.unix_time, "", &windows(r, node)?)?;
        if self.functions {
            self.push(r.unix_time, FUNCTIONS, &functions(r, node)?)?;
        }
        Ok(())
    }

    fn push(&mut self, time: u64, kind: &str, rows: &[u8]) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        self.seq += 1;
        // pid keeps names unique if we restart within the same second.
        let pid = std::process::id();
        let name = format!("{time:020}-{:06}-{pid}{kind}.jsonl", self.seq);
        write_atomic(&self.spool.join(name), rows)?;
        self.trim();
        Ok(())
    }

    /// Oldest first: during an incident the newest rows matter most.
    fn trim(&self) {
        let files = batches(&self.spool);
        let size = |p: &PathBuf| fs::metadata(p).map_or(0, |m| m.len());
        let mut total: u64 = files.iter().map(size).sum();
        for f in files {
            if total <= self.limit {
                return;
            }
            total = total.saturating_sub(size(&f));
            let n = fs::read(&f).map_or(0, |b| b.iter().filter(|c| **c == b'\n').count());
            if fs::remove_file(&f).is_ok() {
                self.lost.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    }

    /// Call before exiting. A node removed by the autoscaler takes its disk along,
    /// so the last rows must leave now. What cannot is sent after a restart.
    pub fn finish(&self, limit: Duration) {
        let end = Instant::now() + limit;
        while !batches(&self.spool).is_empty() && Instant::now() < end {
            thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn lost_rows(&self) -> u64 {
        self.lost.load(Ordering::Relaxed)
    }
}

fn batches(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .collect();
    v.sort();
    v
}

fn ship(http: &Client, cfg: &ClickHouse, password: &str, spool: &Path) {
    let mut wait = Duration::from_secs(1);
    loop {
        let Some(file) = batches(spool).into_iter().next() else {
            thread::sleep(Duration::from_secs(1));
            continue;
        };
        match send(http, cfg, password, &file) {
            Ok(()) => {
                let _ = fs::remove_file(&file);
                wait = Duration::from_secs(1);
            }
            Err(e) => {
                eprintln!("export: {e:#}; retrying in {}s", wait.as_secs());
                thread::sleep(wait);
                wait = (wait * 2).min(Duration::from_secs(60));
            }
        }
    }
}

fn send(http: &Client, cfg: &ClickHouse, password: &str, file: &Path) -> Result<()> {
    let body = match fs::read(file) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()), // trimmed
        Err(e) => return Err(e.into()),
    };
    let token = file.file_stem().unwrap_or_default().to_string_lossy();
    let table = match &cfg.functions_table {
        Some(t) if token.ends_with(FUNCTIONS) => t,
        _ if token.ends_with(FUNCTIONS) => return Ok(()), // switched off since
        _ => &cfg.table,
    };
    let r = http
        .post(&cfg.url)
        .query(&[
            ("query", format!("INSERT INTO {table} FORMAT JSONEachRow")),
            ("insert_deduplication_token", token.into_owned()),
        ])
        .header("X-ClickHouse-User", &cfg.user)
        .header("X-ClickHouse-Key", password)
        .body(body)
        .send()?;
    let status = r.status();
    if !status.is_success() {
        let why: String = r.text().unwrap_or_default().chars().take(200).collect();
        anyhow::bail!("ClickHouse answered {status}: {}", why.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(rows: &[u8]) -> Vec<serde_json::Value> {
        let lines = rows.split(|b| *b == b'\n').filter(|l| !l.is_empty());
        lines.map(|l| serde_json::from_slice(l).unwrap()).collect()
    }

    fn sum(rows: &[serde_json::Value], field: &str) -> f64 {
        rows.iter().map(|r| r[field].as_f64().unwrap()).sum()
    }

    fn report() -> Report {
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
        let rows = parse(&windows(&report(), "n").unwrap());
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
        let rows = parse(&windows(&r, "n").unwrap());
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
        let (w, f) = (windows(&r, "n").unwrap(), functions(&r, "n").unwrap());
        let (w, f) = (parse(&w), parse(&f));
        let api = |v: &[serde_json::Value]| -> Vec<serde_json::Value> {
            let it = v.iter().filter(|r| r["workload"] == "shop/api/api");
            it.cloned().collect()
        };
        for field in ["cpu_usd", "net_usd", "cpu_seconds"] {
            assert!((sum(&api(&w), field) - sum(&api(&f), field)).abs() < 1e-12);
        }
        assert_eq!(api(&f).len(), 3); // a, b and the rest
    }

    #[test]
    fn exit_waits_for_the_last_rows_but_not_forever() {
        let dir = std::env::temp_dir().join(format!("crf-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut e = Exporter {
            spool: dir.clone(),
            functions: false,
            limit: 1 << 20,
            seq: 0,
            lost: Arc::default(),
        };
        e.push(1, "", b"{}\n").unwrap();
        e.finish(Duration::from_millis(60)); // the database is down
        assert_eq!(batches(&dir).len(), 1, "kept for the next start");
        let sent = batches(&dir).remove(0);
        let shipping = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            fs::remove_file(sent).unwrap();
        });
        let start = Instant::now();
        e.finish(Duration::from_secs(30));
        assert!(batches(&dir).is_empty() && start.elapsed() < Duration::from_secs(10));
        shipping.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_full_spool_drops_the_oldest_rows_and_counts_them() {
        let dir = std::env::temp_dir().join(format!("crs-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut e = Exporter {
            spool: dir.clone(),
            functions: false,
            limit: 25,
            seq: 0,
            lost: Arc::default(),
        };
        for t in 1..=4 {
            e.push(t, "", b"{\"a\":1}\n{}\n").unwrap(); // 11 bytes, 2 rows
        }
        let left = batches(&dir);
        assert_eq!(left.len(), 2);
        assert!(
            left[0].to_string_lossy().contains("0003-"),
            "newest kept: {left:?}"
        );
        assert_eq!(e.lost_rows(), 4);
        fs::remove_dir_all(dir).unwrap();
    }
}
