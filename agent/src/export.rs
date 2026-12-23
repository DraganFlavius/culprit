//! Ships one row per workload and window to ClickHouse in the customer's cloud.
//!
//! Rows go to disk first, so a database outage or an agent restart loses nothing
//! until the spool is full. What is then dropped is counted in the next report.
//! Each batch carries a fixed token, so a retry cannot insert twice.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

use anyhow::{Context, Result};
use reqwest::blocking::Client;
use serde::Serialize;

use crate::{
    analyze::{Report, Verdict},
    baseline::write_atomic,
    config::{ClickHouse, UNKNOWN},
};

#[derive(Serialize)]
struct Row<'a> {
    time: u64,
    node: &'a str,
    workload: &'a str,
    pods: Vec<&'a str>,
    verdict: Verdict,
    risk_score: u32,
    explanation: &'a str,
    cores: f64,
    cpu_usd_month: f64,
    net_usd_month: f64,
    baseline_usd_month: Option<f64>,
    top_function: &'a str,
    top_location: &'a str,
    tx_bytes: u64,
    rx_bytes: u64,
    unpriced_bytes: u64,
    overhead_percent: f64,
    detail_level: String,
}

pub fn rows(r: &Report, node: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let o = &r.quality.overhead;
    for w in &r.workloads {
        let f = w.functions.first();
        let unknown = |t: &&crate::analyze::TrafficCost| t.class == UNKNOWN;
        let row = Row {
            time: r.unix_time,
            node,
            workload: &w.name,
            pods: w.pods.iter().map(String::as_str).collect(),
            verdict: w.verdict,
            risk_score: w.risks.first().map_or(0, |k| k.score),
            explanation: &w.explanation,
            cores: w.cores,
            cpu_usd_month: w.cpu_usd_month,
            net_usd_month: w.net_usd_month,
            baseline_usd_month: w.baseline_usd_month,
            top_function: f.map_or("", |f| &f.name),
            top_location: f.and_then(|f| f.location.as_deref()).unwrap_or(""),
            tx_bytes: w.traffic.iter().map(|t| t.tx_bytes).sum(),
            rx_bytes: w.traffic.iter().map(|t| t.rx_bytes).sum(),
            unpriced_bytes: w
                .traffic
                .iter()
                .filter(unknown)
                .map(|t| t.tx_bytes + t.rx_bytes)
                .sum(),
            overhead_percent: o.probes_percent + o.daemon_percent,
            detail_level: serde_json::to_value(o.level)?.as_str().unwrap_or("").into(),
        };
        serde_json::to_writer(&mut out, &row)?;
        out.push(b'\n');
    }
    Ok(out)
}

pub struct Exporter {
    spool: PathBuf,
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
        let dir = spool.clone();
        thread::Builder::new()
            .name("export".into())
            .spawn(move || ship(&http, &cfg, &password, &dir))?;
        Ok(Self {
            spool,
            limit,
            seq: 0,
            lost: Arc::default(),
        })
    }

    pub fn push(&mut self, time: u64, rows: &[u8]) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        self.seq += 1;
        // pid keeps names unique if we restart within the same second.
        let name = format!("{time:020}-{:06}-{}.jsonl", self.seq, std::process::id());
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
    let r = http
        .post(&cfg.url)
        .query(&[
            (
                "query",
                format!("INSERT INTO {} FORMAT JSONEachRow", cfg.table),
            ),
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

    #[test]
    fn a_full_spool_drops_the_oldest_rows_and_counts_them() {
        let dir = std::env::temp_dir().join(format!("crs-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut e = Exporter {
            spool: dir.clone(),
            limit: 25,
            seq: 0,
            lost: Arc::default(),
        };
        for t in 1..=4 {
            e.push(t, b"{\"a\":1}\n{}\n").unwrap(); // 11 bytes, 2 rows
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
