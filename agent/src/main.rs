// SPDX-License-Identifier: Apache-2.0
//! One agent, one question per workload: why does it cost this much, and is the
//! reason code, traffic, or an attacker?

mod alerts;
mod analyze;
mod baseline;
mod cgroup_path;
mod collect;
mod config;
mod conntrack;
mod export;
mod governor;
mod health;
mod k8s;
mod net;
mod probes;
mod report;
mod symbols;

use std::{
    collections::BTreeMap,
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};

use analyze::{analyze, Known, Quality, Report, Window};
use baseline::{write_atomic, Baseline};
use collect::{Collector, Workload};
use config::Config;
use governor::{Governor, Level};
use health::Heartbeat;
use probes::{cgroup_root, Probes, DROP_NAMES};

const USAGE: &str = "\
culprit report --prices FILE [--seconds 60] [--baseline report.json] [--out DIR]
culprit daemon --prices FILE --state DIR
culprit health --state DIR

report  observes once and writes report.json and report.html
daemon  repeats every window, learns each workload's baseline, exports, reports changes
health  fails if the daemon with that state has stopped measuring

Read-only: it never blocks or changes a workload. Needs a kernel with BTF and
CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN, CAP_SYS_PTRACE, CAP_DAC_READ_SEARCH.";

/// Kernel maps are drained and our own cost is checked this often.
const TICK: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(100);
/// Time to send the last rows on exit. Kubernetes allows 30 seconds in all.
const EXPORT_GRACE: Duration = Duration::from_secs(10);

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

#[derive(Default)]
struct Args {
    daemon: bool,
    prices: PathBuf,
    seconds: Option<u64>,
    baseline: Option<PathBuf>,
    out: PathBuf,
}

fn args(mut it: impl Iterator<Item = String>) -> Result<Args> {
    let mut a = Args {
        out: ".".into(),
        ..Default::default()
    };
    a.daemon = match it.next().as_deref() {
        Some("report") => false,
        Some("daemon") => true,
        _ => bail!("{USAGE}"),
    };
    let (mut prices, mut state) = (None, None);
    while let Some(flag) = it.next() {
        let mut val = || it.next().with_context(|| format!("{flag} needs a value"));
        match (flag.as_str(), a.daemon) {
            ("--prices", _) => prices = Some(val()?),
            ("--seconds", false) => a.seconds = Some(val()?.parse().context("--seconds")?),
            ("--baseline", false) => a.baseline = Some(val()?.into()),
            ("--out", false) => a.out = val()?.into(),
            ("--state", true) => state = Some(val()?),
            _ => bail!("unknown option {flag}\n\n{USAGE}"),
        }
    }
    a.prices = prices.context("--prices is required")?.into();
    if a.daemon {
        a.out = state.context("--state is required")?.into();
    }
    anyhow::ensure!(a.seconds != Some(0), "--seconds must be at least 1");
    Ok(a)
}

/// The measuring half: probes, collector and governor moving in step.
struct Engine {
    cfg: Config,
    probes: Probes,
    collector: Collector,
    governor: Governor,
    vcpus: usize,
    dropped: [u64; DROP_NAMES.len()],
    note: Option<String>,
    /// Up to when everything has been read from the kernel.
    read_until: Instant,
    /// Of the node.
    memory_gib: f64,
    heartbeat: Heartbeat,
}

impl Engine {
    fn start(mut cfg: Config) -> Result<Self> {
        let memory_gib = node_memory_gib()?;
        anyhow::ensure!(
            cfg.node.memory_usd_per_gib_hour * memory_gib < cfg.node.hourly_usd,
            "node.memory_usd_per_gib_hour is too high: {memory_gib:.1} GiB would cost more than the whole node"
        );
        if cfg.node.memory_usd_per_gib_hour > 0.0 {
            // Better no answer than memory that seems to belong to nobody.
            let on = fs::read_to_string(cgroup_root().join("cgroup.controllers"))
                .is_ok_and(|c| c.split_whitespace().any(|c| c == "memory"));
            anyhow::ensure!(
                on,
                "memory has a price, but this node's cgroups do not account for memory"
            );
        }
        let mut note = None;
        let cluster = match k8s::Cluster::connect() {
            None => None,
            Some(Err(e)) => {
                note = Some(format!("not connected: {e:#}"));
                None
            }
            Some(Ok(mut c)) => {
                c.refresh(false);
                match c.zones() {
                    Some(Ok(z)) => {
                        cfg.learn_cidrs(ranges(&cfg, &z));
                        note = Some(zone_note(&mut cfg, &z));
                    }
                    Some(Err(e)) => note = Some(format!("zones unknown: {e:#}")),
                    None => {}
                }
                Some(c)
            }
        };
        let vcpus = thread::available_parallelism()?.get();
        let probes = Probes::start(&cfg, cfg.agent.hz, Level::Full.knobs())?;
        let governor = Governor::new(cfg.agent.budget_percent, vcpus);
        let collector = Collector::new(cluster, cfg.agent.java_names);
        let dropped = probes.drops();
        Ok(Self {
            cfg,
            probes,
            collector,
            governor,
            vcpus,
            dropped,
            note,
            read_until: Instant::now(),
            memory_gib,
            heartbeat: Heartbeat::none(),
        })
    }

    /// Learns the zones of nodes that joined since we last looked, and marks the
    /// workloads whose traffic to them was still without a price.
    fn learn_nodes(&mut self, workloads: &mut [Workload]) -> Result<()> {
        let unknown = self.probes.unknown_zone();
        let Some(cluster) = self.collector.cluster() else {
            return Ok(());
        };
        let mut unplaced: BTreeMap<IpAddr, u64> = BTreeMap::new();
        for w in workloads {
            for ((class, peer), bytes) in &w.traffic_by_peer {
                // "10.0.2.7:443", or without a port when it is not known.
                let with_port = peer.parse::<SocketAddr>().map(|p| p.ip());
                if let (true, Ok(ip)) = (*class == unknown, with_port.or_else(|_| peer.parse())) {
                    *unplaced.entry(ip).or_default() += bytes;
                    w.unsettled |= !cluster.asked_about(ip);
                }
            }
        }
        let mut largest: Vec<_> = unplaced.into_iter().collect();
        largest.sort_by_key(|(_, bytes)| std::cmp::Reverse(*bytes));
        if let Some(all) = cluster.zones() {
            let all = all?;
            self.cfg.learn_cidrs(ranges(&self.cfg, &all));
            self.note = Some(zone_note(&mut self.cfg, &all));
        } else if !largest.is_empty() {
            let new = cluster.locate(largest.into_iter().map(|(ip, _)| ip))?;
            let new = ranges(&self.cfg, &new);
            if new.is_empty() {
                return Ok(());
            }
            self.cfg.learn_more_cidrs(new);
        } else {
            return Ok(());
        }
        self.probes.load_zones(&self.cfg)
    }

    /// Observes for `length` and returns the finished report.
    fn window(&mut self, length: Duration, known: &Known, export_lost: u64) -> Result<Report> {
        // Counting never stops, so a window begins where the last one was read,
        // not after the report, the export and the API calls in between.
        let started = std::mem::replace(&mut self.read_until, Instant::now());
        let deadline = Instant::now() + length;
        let mut tick = Instant::now() + TICK;
        while Instant::now() < deadline && !STOP.load(Ordering::Relaxed) {
            thread::sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
            self.collector.poll(&mut self.probes);
            if Instant::now() >= tick {
                self.heartbeat.beat();
                // Drain first: every epoch then has one detail level throughout.
                self.collector.flush(&mut self.probes, &self.cfg)?;
                self.governor.check(&mut self.probes)?;
                self.probes.track_nat();
                tick = Instant::now() + TICK;
            }
        }
        self.collector.flush(&mut self.probes, &self.cfg)?;
        self.read_until = Instant::now();
        let seconds = (self.read_until - started).as_secs_f64();
        let mut workloads = self.collector.take_window(&self.cfg);
        if let Err(e) = self.learn_nodes(&mut workloads) {
            self.note = Some(format!("new nodes may be missing: {e:#}"));
        }
        let unknown = self.probes.unknown_zone();
        if workloads.iter().any(|w| w.traffic.contains_key(&unknown)) {
            // IPVS edits the connection table without calling our probe.
            let _ = self.probes.sync_conntrack();
        }
        let (overhead, agent_cpu_seconds) = self.governor.take();
        let now = self.probes.drops();
        let lost: BTreeMap<String, u64> = DROP_NAMES
            .iter()
            .zip(now.iter().zip(&self.dropped))
            .filter(|(_, (now, before))| now > before)
            .map(|(n, (now, before))| (n.to_string(), now - before))
            .collect();
        self.dropped = now;
        let kubernetes = match (self.collector.cluster_status(), &self.note) {
            (Some(s), Some(n)) => Some(format!("{s}; {n}")),
            (Some(s), None) => Some(s.into()),
            (None, n) => n.clone(),
        };
        let win = Window {
            unix_time: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            seconds,
            vcpus: self.vcpus,
            hz: self.cfg.agent.hz,
            agent_cpu_seconds,
            agent_memory_gib: governor::resident_gib(),
            agent_tgid: std::process::id(),
            memory_gib: self.memory_gib,
            quality: Quality {
                overhead,
                nat: self.probes.nat_status.clone(),
                kubernetes,
                lost,
                unpriced_bytes: 0,
                export_lost_rows: export_lost,
                hidden_processes: self.collector.hidden(),
            },
        };
        Ok(analyze(&self.cfg, &win, &workloads, known))
    }
}

fn node_memory_gib() -> Result<f64> {
    let info = fs::read_to_string("/proc/meminfo").context("read /proc/meminfo")?;
    let kib: f64 = info
        .lines()
        .find_map(|l| {
            l.strip_prefix("MemTotal:")?
                .strip_suffix("kB")?
                .trim()
                .parse()
                .ok()
        })
        .context("no MemTotal in /proc/meminfo")?;
    Ok(kib / 1024.0 / 1024.0)
}

/// Address ranges of nodes with the price classes the operator chose for them.
fn ranges(cfg: &Config, z: &k8s::Zones) -> Vec<(u16, String)> {
    let of = |class: &Option<String>, ranges: &[String]| -> Vec<(u16, String)> {
        match class.as_ref().and_then(|c| cfg.class_id(c)) {
            Some(id) => ranges.iter().map(|r| (id, r.clone())).collect(),
            None => vec![],
        }
    };
    let mut all = of(&cfg.kubernetes.same_zone_class, &z.same);
    all.extend(of(&cfg.kubernetes.cross_zone_class, &z.cross));
    all
}

fn zone_note(cfg: &mut Config, z: &k8s::Zones) -> String {
    let Some(own) = &z.own else {
        return "this node has no topology.kubernetes.io/zone label".into();
    };
    cfg.node.zone.clone_from(own);
    let n = z.same.len() + z.cross.len();
    format!("zone {own}, {n} ranges learned from nodes")
}

fn warn(what: &str, done: Result<()>) {
    if let Err(e) = done {
        eprintln!("cannot {what}: {e:#}");
    }
}

fn save(r: &Report, dir: &Path) -> Result<()> {
    write_atomic(&dir.join("report.json"), &serde_json::to_vec_pretty(r)?)?;
    write_atomic(&dir.join("report.html"), report::html(r).as_bytes())
}

fn once(a: &Args, cfg: Config) -> Result<()> {
    let known = match &a.baseline {
        None => Known::new(),
        Some(p) => {
            let text = fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?;
            let r =
                serde_json::from_str(&text).with_context(|| format!("parse {}", p.display()))?;
            baseline::known(&r)
        }
    };
    let seconds = a.seconds.unwrap_or(cfg.agent.window_seconds);
    let mut engine = Engine::start(cfg)?;
    eprintln!("watching for {seconds}s ...");
    let r = engine.window(Duration::from_secs(seconds), &known, 0)?;
    save(&r, &a.out)?;
    print!("{}", report::text(&r));
    Ok(())
}

fn daemon(a: &Args, cfg: Config) -> Result<()> {
    let length = Duration::from_secs(cfg.agent.window_seconds);
    let (need, confirm) = (cfg.agent.learn_windows, cfg.agent.confirm_windows);
    let accept = u64::from(cfg.agent.accept_after_days) * 24 * 3600;
    let file = a.out.join("baseline.json");
    let mut baseline = Baseline::load(&file)?;
    let mut exporters = export::Exporters::start(&cfg, &a.out)?;
    let node = std::env::var("NODE_NAME").unwrap_or_else(|_| {
        fs::read_to_string("/proc/sys/kernel/hostname")
            .map_or("unknown".into(), |h| h.trim().into())
    });
    let mut engine = Engine::start(cfg)?;
    engine.heartbeat = Heartbeat::start(&a.out)?;
    let findings = a.out.join("findings.json");
    let mut tracker = alerts::Tracker::load(&findings)?;
    eprintln!(
        "watching {node}, one report every {}s ...",
        length.as_secs()
    );
    while !STOP.load(Ordering::Relaxed) {
        let mut r = engine.window(length, &baseline.known(need), exporters.lost_rows())?;
        let changes = tracker.settle(&mut r, confirm);
        // A full disk must not stop the measuring.
        warn("save the report", save(&r, &a.out));
        if tracker.changed() {
            warn("save the findings", tracker.save(&findings));
        }
        exporters.write(&r, &changes, &node);
        for c in changes {
            let w = &r.workloads[c.workload];
            let line = serde_json::json!({ "time": r.unix_time, "node": node, "workload": w.name,
                "from": c.from, "to": c.to, "usd_month": w.usd_month, "explanation": w.explanation });
            println!("{line}");
        }
        // A window cut short by shutdown is not a typical one.
        if STOP.load(Ordering::Relaxed) {
            break;
        }
        let learning = baseline.learning(need);
        let lesson = baseline.observe(&r, need, accept);
        if lesson.changed {
            warn("save the baseline", baseline.save(&file));
        }
        if learning > 0 && baseline.learning(need) == 0 {
            eprintln!("baseline learned for all workloads seen so far");
        }
        for (name, usd) in lesson.accepted {
            let days = accept / 24 / 3600;
            eprintln!("{name}: ${usd:.2}/month for {days} days is its normal cost from now on");
        }
    }
    exporters.finish(EXPORT_GRACE);
    Ok(())
}

fn run() -> Result<()> {
    let a = args(std::env::args().skip(1))?;
    let cfg = Config::load(&a.prices)?;
    fs::create_dir_all(&a.out).with_context(|| format!("create {}", a.out.display()))?;
    // Sampled stacks pass through our memory: they must not end up in a core dump.
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let mut files = none;
    // SAFETY: both are live, initialised rlimits.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        // Every program and library whose functions we name stays open, and a
        // busy node has more of them than the usual 1024.
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut files) == 0 {
            files.rlim_cur = files.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &files);
        }
    }
    // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
    unsafe {
        libc::signal(libc::SIGTERM, on_stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_stop as *const () as libc::sighandler_t);
    }
    if a.daemon {
        daemon(&a, cfg)
    } else {
        once(&a, cfg)
    }
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("--version") => {
            println!("culprit {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Some(symbols::native::COMMAND) => {
            // Nobody reads what this process would print. It ends with the agent.
            let end = symbols::native::serve();
            return end.map_or(ExitCode::FAILURE, |()| ExitCode::SUCCESS);
        }
        Some("health") => {
            let dir = std::env::args().skip_while(|a| a != "--state").nth(1);
            return match dir.map(|d| health::check(Path::new(&d))) {
                Some(Ok(age)) => {
                    println!("measuring, seen {} s ago", age.as_secs());
                    ExitCode::SUCCESS
                }
                Some(Err(e)) => {
                    eprintln!("error: {e:#}");
                    ExitCode::FAILURE
                }
                None => {
                    eprintln!("error: --state is required");
                    ExitCode::FAILURE
                }
            };
        }
        Some("--help") => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    let result = run();
    if std::env::var_os("CULPRIT_MEMORY").is_some() {
        eprintln!("peak memory {:.1} MiB", governor::peak_mib());
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<Args> {
        args(s.split_whitespace().map(String::from))
    }

    #[test]
    fn command_line() {
        let a = parse("report --prices p.toml --seconds 5 --out d").unwrap();
        assert!(!a.daemon && a.seconds == Some(5) && a.out == Path::new("d"));
        assert!(parse("daemon --prices p.toml --state s").unwrap().daemon);
        for bad in [
            "",
            "--prices p",
            "report",
            "daemon --prices p",
            "report --prices p --seconds 0",
            "daemon --prices p --state s --out x",
        ] {
            assert!(parse(bad).is_err(), "accepted: {bad}");
        }
    }
}
