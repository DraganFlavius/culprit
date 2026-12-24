// SPDX-License-Identifier: Apache-2.0
//! Ships what every workload and function cost to the customer's own systems.
//!
//! Batches go to disk first, so an outage or an agent restart loses nothing until
//! the spool is full. What is then dropped is counted in the next report.

mod clickhouse;
mod otlp;
mod rows;

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use flate2::{write::GzEncoder, Compression};
use reqwest::{
    blocking::{Client, RequestBuilder, Response},
    Certificate,
};

use crate::{alerts::Change, analyze::Report, baseline::write_atomic, config::Config};

/// What one request will carry. `rows` is what is lost if it never arrives.
struct Batch {
    kind: &'static str,
    rows: usize,
    body: Vec<u8>,
}

/// How the other side took a batch.
enum Answer {
    Taken,
    /// It kept all but this many rows, and will not take them later either.
    Partly(u64, String),
    /// It never will.
    Refused(String),
    Later(String),
}

trait Target: Send + Sync {
    fn batches(&self, r: &Report, changes: &[Change], node: &str) -> Result<Vec<Batch>>;
    /// `token` is the same whenever this batch is sent again. `None`: nobody wants
    /// this kind any more.
    fn request(&self, http: &Client, kind: &str, token: &str) -> Option<RequestBuilder>;
    fn answer(&self, r: Response) -> Answer;
}

/// Every export that is configured. One that is down holds up no other.
pub struct Exporters(Vec<Queue>);

impl Exporters {
    pub fn start(cfg: &Config, state: &Path) -> Result<Self> {
        let mut all = Vec::new();
        if let Some(c) = &cfg.clickhouse {
            let target = clickhouse::ClickHouse::new(c.clone());
            let dir = state.join("spool");
            all.push(Queue::start("ClickHouse", target, &c.ca, dir, c.spool_mib)?);
        }
        if let Some(c) = &cfg.otlp {
            let target = otlp::Otlp::new(c)?;
            let dir = state.join("spool-otlp");
            all.push(Queue::start("OTLP", target, &c.ca, dir, c.spool_mib)?);
        }
        Ok(Self(all))
    }

    pub fn write(&mut self, r: &Report, changes: &[Change], node: &str) {
        for q in &mut self.0 {
            // A full disk must not stop the measuring.
            if let Err(e) = q.write(r, changes, node) {
                eprintln!("export to {}: {e:#}", q.name);
            }
        }
    }

    /// Call before exiting. A node removed by the autoscaler takes its disk along,
    /// so the last rows must leave now. What cannot is sent after a restart.
    pub fn finish(&self, limit: Duration) {
        let end = Instant::now() + limit;
        let waiting = || self.0.iter().any(|q| !batches(&q.spool).is_empty());
        while waiting() && Instant::now() < end {
            thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn lost_rows(&self) -> u64 {
        self.0.iter().map(|q| q.lost.load(Ordering::Relaxed)).sum()
    }
}

struct Queue {
    name: &'static str,
    target: Arc<dyn Target>,
    spool: PathBuf,
    limit: u64,
    seq: u64,
    lost: Arc<AtomicU64>,
}

impl Queue {
    fn start(
        name: &'static str,
        target: impl Target + 'static,
        ca: &str,
        spool: PathBuf,
        spool_mib: u64,
    ) -> Result<Self> {
        fs::create_dir_all(&spool).with_context(|| format!("create {}", spool.display()))?;
        let mut http = Client::builder().timeout(Duration::from_secs(20));
        for c in Certificate::from_pem_bundle(ca.as_bytes()).context("read the CA certificate")? {
            http = http.add_root_certificate(c);
        }
        let q = Self {
            name,
            target: Arc::new(target),
            spool,
            limit: spool_mib.max(1) << 20,
            seq: 0,
            lost: Arc::default(),
        };
        let (http, target) = (http.build()?, q.target.clone());
        let (spool, lost) = (q.spool.clone(), q.lost.clone());
        thread::Builder::new()
            .name("export".into())
            .spawn(move || ship(name, &http, &*target, &spool, &lost))?;
        Ok(q)
    }

    fn write(&mut self, r: &Report, changes: &[Change], node: &str) -> Result<()> {
        for b in self.target.batches(r, changes, node)? {
            if b.rows > 0 {
                self.push(r.unix_time, &b)?;
            }
        }
        Ok(())
    }

    fn push(&mut self, time: u64, b: &Batch) -> Result<()> {
        self.seq += 1;
        // pid keeps names unique if we restart within the same second.
        let pid = std::process::id();
        let name = format!("{time:020}-{:06}-{pid}.{}.{}.gz", self.seq, b.kind, b.rows);
        let mut packed = GzEncoder::new(Vec::new(), Compression::fast());
        packed.write_all(&b.body)?;
        write_atomic(&self.spool.join(name), &packed.finish()?)?;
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
            if fs::remove_file(&f).is_ok() {
                self.lost.fetch_add(Name::of(&f).rows, Ordering::Relaxed);
            }
        }
    }
}

/// What the name of a batch says: "TIME-NUMBER-PID.KIND.ROWS.gz".
struct Name {
    token: String,
    kind: String,
    rows: u64,
}

impl Name {
    fn of(file: &Path) -> Self {
        let stem = file.file_stem().unwrap_or_default().to_string_lossy();
        let (token, rows) = stem.rsplit_once('.').unwrap_or((&stem, ""));
        Self {
            token: token.into(),
            kind: token.rsplit('.').next().unwrap_or("").into(),
            rows: rows.parse().unwrap_or(0),
        }
    }
}

fn batches(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "gz"))
        .collect();
    v.sort();
    v
}

fn ship(name: &str, http: &Client, target: &dyn Target, spool: &Path, lost: &AtomicU64) {
    const FIRST: Duration = Duration::from_secs(1);
    let mut wait = FIRST;
    loop {
        let Some(file) = batches(spool).into_iter().next() else {
            thread::sleep(FIRST);
            continue;
        };
        let rows = Name::of(&file).rows;
        let gone = match send(http, target, &file) {
            Answer::Taken => 0,
            Answer::Partly(n, why) => {
                eprintln!("export to {name}: {n} of {rows} rows were refused: {why}");
                n
            }
            Answer::Refused(why) => {
                eprintln!("export to {name}: {rows} rows were refused: {why}");
                rows
            }
            Answer::Later(why) => {
                eprintln!("export to {name}: {why}; retrying in {}s", wait.as_secs());
                thread::sleep(wait);
                wait = (wait * 2).min(Duration::from_secs(60));
                continue;
            }
        };
        lost.fetch_add(gone, Ordering::Relaxed);
        let _ = fs::remove_file(&file);
        wait = FIRST;
    }
}

fn send(http: &Client, target: &dyn Target, file: &Path) -> Answer {
    let body = match fs::read(file) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Answer::Taken, // trimmed
        Err(e) => return Answer::Later(e.to_string()),
    };
    let name = Name::of(file);
    let Some(request) = target.request(http, &name.kind, &name.token) else {
        return Answer::Taken;
    };
    match request.header("Content-Encoding", "gzip").body(body).send() {
        Ok(r) => target.answer(r),
        // The address can carry a password.
        Err(e) => Answer::Later(format!("{:#}", anyhow::Error::from(e.without_url()))),
    }
}

/// What the other side said, cut to one short line.
fn said(r: Response) -> String {
    let status = r.status();
    let why: String = r.text().unwrap_or_default().chars().take(200).collect();
    let why: String = why.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("it answered {status}: {why}")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Nowhere;

    impl Target for Nowhere {
        fn batches(&self, _: &Report, _: &[Change], _: &str) -> Result<Vec<Batch>> {
            Ok(vec![])
        }
        fn request(&self, http: &Client, _: &str, _: &str) -> Option<RequestBuilder> {
            Some(http.post("http://127.0.0.1:1"))
        }
        fn answer(&self, r: Response) -> Answer {
            Answer::Later(said(r))
        }
    }

    fn queue(name: &str, limit: u64) -> Queue {
        let spool = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        fs::create_dir_all(&spool).unwrap();
        Queue {
            name: "nowhere",
            target: Arc::new(Nowhere),
            spool,
            limit,
            seq: 0,
            lost: Arc::default(),
        }
    }

    fn batch(rows: usize) -> Batch {
        Batch {
            kind: "windows",
            rows,
            body: b"{}\n".repeat(rows),
        }
    }

    #[test]
    fn exit_waits_for_the_last_rows_but_not_forever() {
        let mut q = queue("crf", 1 << 20);
        q.push(1, &batch(1)).unwrap();
        let dir = q.spool.clone();
        let all = Exporters(vec![q]);
        all.finish(Duration::from_millis(60)); // the database is down
        assert_eq!(batches(&dir).len(), 1, "kept for the next start");
        let sent = batches(&dir).remove(0);
        let shipping = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            fs::remove_file(sent).unwrap();
        });
        let start = Instant::now();
        all.finish(Duration::from_secs(30));
        assert!(batches(&dir).is_empty() && start.elapsed() < Duration::from_secs(10));
        shipping.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_full_spool_drops_the_oldest_rows_and_counts_them() {
        let mut q = queue("crs", 60);
        for t in 1..=4 {
            q.push(t, &batch(2)).unwrap(); // some 25 bytes each
        }
        let left = batches(&q.spool);
        assert_eq!(left.len(), 2);
        let name = Name::of(&left[0]);
        assert!(name.token.contains("0003-"), "newest kept: {left:?}");
        assert_eq!((name.kind.as_str(), name.rows), ("windows", 2));
        assert_eq!(q.lost.load(Ordering::Relaxed), 4);
        fs::remove_dir_all(&q.spool).unwrap();
    }

    #[test]
    fn a_company_certificate_is_accepted_and_nonsense_is_not() {
        let dir = |n: &str| std::env::temp_dir().join(format!("{n}-{}", std::process::id()));
        assert!(Queue::start("x", Nowhere, "", dir("crc"), 1).is_ok());
        let broken = "-----BEGIN CERTIFICATE-----\nbm8=\n-----END CERTIFICATE-----\n";
        assert!(Queue::start("x", Nowhere, broken, dir("crc"), 1).is_err());
        fs::remove_dir_all(dir("crc")).unwrap();
    }
}
