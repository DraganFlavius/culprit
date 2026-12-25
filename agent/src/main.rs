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
    collections::{BTreeMap, HashSet},
    fs,
    io::Write,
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
culprit show   --state DIR [--json]
culprit check  --prices FILE
culprit health --state DIR

report  observes once and writes report.json and report.html
daemon  repeats every window, learns each workload's baseline, exports, reports changes
show    prints the last report of the daemon with that state
check   reads the price sheet and says what is in it, anywhere and without root
health  fails if the daemon with that state has stopped measuring

Read-only: it never blocks or changes a workload. Needs a kernel with BTF and
CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN, CAP_SYS_PTRACE, CAP_DAC_READ_SEARCH.";

/// Kernel maps are drained and our own cost is checked this often.
const TICK: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(100);
/// How long what was learned may be in memory only: halfway through a workload, and
/// when it is complete.
const SAVE: Duration = Duration::from_secs(600);
const SAVE_LEARNED: Duration = Duration::from_secs(30);
/// How long to wait for the API server when a node starts and its price depends on it.
const API_PATIENCE: Duration = Duration::from_secs(120);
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
    price_note: Option<String>,
    /// Of the node.
    memory_gib: f64,
    heartbeat: Heartbeat,
}

impl Engine {
    fn start(mut cfg: Config) -> Result<Self> {
        let (mut note, mut price_note) = (None, None);
        let mut cluster = match k8s::Cluster::connect() {
            None => None,
            Some(Err(e)) => {
                note = Some(format!("not connected: {e:#}"));
                None
            }
            Some(Ok(c)) => Some(c),
        };
        if cfg.priced_by_label() {
            let c = cluster
                .as_mut()
                .context("[[node.type]] works on Kubernetes only")?;
            if let Some(hint) = cfg.choose_price(&own_labels(c)?)? {
                eprintln!("{hint}");
                price_note = Some(hint);
            }
        }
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
        if let Some(c) = &mut cluster {
            c.refresh(false);
            // Nothing is measured yet, so this may take its time.
            let nodes = c.list_nodes();
            let known = nodes.and_then(|()| c.update(&[], &HashSet::new()));
            match known {
                Ok(()) => note = Some(learn_zones(&mut cfg, c.zones(), &c.how())),
                Err(e) => note = Some(format!("zones unknown: {e:#}")),
            }
        } else if !cfg.node.zone.is_empty() {
            let own = Some(cfg.node.zone.clone());
            let zones = k8s::Zones {
                own,
                ..Default::default()
            };
            learn_zones(&mut cfg, zones, "");
        }
        let vcpus = cores()?;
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
            price_note,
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
        let mut seen = HashSet::new();
        for w in workloads {
            for ((class, peer), bytes) in &w.traffic_by_peer {
                // "10.0.2.7:443", or without a port when it is not known.
                let with_port = peer.parse::<SocketAddr>().map(|p| p.ip());
                let Ok(ip) = with_port.or_else(|_| peer.parse()) else {
                    continue;
                };
                seen.insert(ip);
                if *class == unknown {
                    *unplaced.entry(ip).or_default() += bytes;
                    w.unsettled |= !cluster.asked_about(ip);
                }
            }
        }
        let mut largest: Vec<_> = unplaced.into_iter().collect();
        largest.sort_by_key(|(_, bytes)| std::cmp::Reverse(*bytes));
        let largest: Vec<IpAddr> = largest.into_iter().map(|(ip, _)| ip).collect();
        let done = cluster.update(&largest, &seen);
        // What it learned before a request failed is good.
        if cluster.changed() {
            let (zones, how) = (cluster.zones(), cluster.how());
            self.note = Some(learn_zones(&mut self.cfg, zones, &how));
            self.probes.load_zones(&self.cfg)?;
        }
        done
    }

    /// Observes for `length` and returns the finished report.
    fn window(&mut self, length: Duration, known: &Known, export_lost: u64) -> Result<Report> {
        // Counting never stops, so a window begins where the last one was read,
        // not after the report, the export and the API calls in between.
        let started = self.collector.read_at();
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
        let seconds = (self.collector.read_at() - started).as_secs_f64();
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
        let status = self.collector.cluster_status();
        let notes = [status, self.note.as_deref(), self.price_note.as_deref()];
        let notes: Vec<&str> = notes.into_iter().flatten().collect();
        let kubernetes = (!notes.is_empty()).then(|| notes.join("; "));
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

/// Cores of the node. Not what this process may use: with a CPU limit on the agent
/// that is less, and every price would be wrong.
fn cores() -> Result<usize> {
    let online = fs::read_to_string("/sys/devices/system/cpu/online").unwrap_or_default();
    match count_cpus(&online) {
        Some(n) => Ok(n),
        None => Ok(thread::available_parallelism()?.get()),
    }
}

/// "0-3,6" is five.
fn count_cpus(list: &str) -> Option<usize> {
    let count = |part: &str| {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let (first, last): (usize, usize) = (first.parse().ok()?, last.parse().ok()?);
        last.checked_sub(first).map(|n| n + 1)
    };
    list.trim().split(',').map(count).sum()
}

/// On a node that has just started, the way to the API server may not be there yet.
fn own_labels(cluster: &mut k8s::Cluster) -> Result<std::collections::HashMap<String, String>> {
    let give_up = Instant::now() + API_PATIENCE;
    loop {
        match cluster.own_labels() {
            Ok(labels) => return Ok(labels),
            Err(e) if Instant::now() > give_up || STOP.load(Ordering::Relaxed) => {
                return Err(e.context("the price of this node depends on its labels"));
            }
            Err(_) => thread::sleep(Duration::from_secs(2)),
        }
    }
}

/// Takes over what is known about zones and says so for the report.
fn learn_zones(cfg: &mut Config, mut z: k8s::Zones, how: &str) -> String {
    let Some(own) = z.own.clone() else {
        return "this node has no topology.kubernetes.io/zone label".into();
    };
    for (zone, subnets) in &cfg.kubernetes.zone_cidrs {
        let list = if *zone == own {
            &mut z.same
        } else {
            &mut z.cross
        };
        list.extend(subnets.iter().cloned());
    }
    cfg.learn_cidrs(ranges(cfg, &z));
    let note = format!("zone {own}, {how}");
    cfg.node.zone = own;
    note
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
    let before: Option<Report> = match &a.baseline {
        None => None,
        Some(p) => {
            let text = fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?;
            serde_json::from_str(&text).with_context(|| format!("parse {}", p.display()))?
        }
    };
    let known = before.as_ref().map(baseline::known).unwrap_or_default();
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
    let (mut unsaved, mut learned, mut saved) = (false, false, Instant::now());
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
        // On a busy node somebody is always being learned. The disk need not know at
        // once: whatever a crash takes away is learned again.
        unsaved |= lesson.changed;
        learned |= lesson.learned;
        let patience = if learned { SAVE_LEARNED } else { SAVE };
        if unsaved && saved.elapsed() >= patience {
            warn("save the baseline", baseline.save(&file));
            (unsaved, learned, saved) = (false, false, Instant::now());
        }
        if learning > 0 && baseline.learning(need) == 0 {
            eprintln!("baseline learned for all workloads seen so far");
        }
        for (name, usd) in lesson.accepted {
            let days = accept / 24 / 3600;
            eprintln!("{name}: ${usd:.2}/month for {days} days is its normal cost from now on");
        }
    }
    if unsaved {
        warn("save the baseline", baseline.save(&file));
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

/// The value of an option, for the commands that take one.
fn option(name: &str) -> Result<PathBuf> {
    let value = std::env::args().skip_while(|a| a != name).nth(1);
    Ok(value.with_context(|| format!("{name} is required"))?.into())
}

/// Commands that only look at something and answer. `None`: it is none of them.
fn question(command: &str) -> Option<Result<String>> {
    Some(match command {
        "--version" => Ok(format!("culprit {}\n", env!("CARGO_PKG_VERSION"))),
        "--help" => Ok(format!("{USAGE}\n")),
        "check" => option("--prices").and_then(|f| Ok(Config::load(&f)?.summary())),
        "health" => option("--state")
            .and_then(|d| health::check(&d))
            .map(|age| format!("measuring, seen {} s ago\n", age.as_secs())),
        "show" => option("--state").and_then(|d| {
            let file = d.join("report.json");
            let text = fs::read_to_string(&file)
                .with_context(|| format!("no report yet: read {}", file.display()))?;
            if std::env::args().any(|a| a == "--json") {
                return Ok(text);
            }
            Ok(report::text(&serde_json::from_str(&text)?))
        }),
        _ => return None,
    })
}

fn main() -> ExitCode {
    let command = std::env::args().nth(1).unwrap_or_default();
    if command == symbols::native::COMMAND {
        // Nobody reads what this process would print. It ends with the agent.
        let end = symbols::native::serve();
        return end.map_or(ExitCode::FAILURE, |()| ExitCode::SUCCESS);
    }
    if let Some(answer) = question(&command) {
        return match answer {
            Ok(text) => {
                // Whoever reads it may stop early, as `head` does.
                let _ = std::io::stdout().write_all(text.as_bytes());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e:#}");
                ExitCode::FAILURE
            }
        };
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
    fn subnets_say_the_zone_of_what_is_not_in_the_cluster() {
        let sheet = "[node]\nhourly_usd=0.1\nzone='eu-1a'\n[internet]\ntx_usd_per_gb=0.09\nrx_usd_per_gb=0.0\n\
            [[class]]\nname='same'\ntx_usd_per_gb=0.0\nrx_usd_per_gb=0.0\n[[class]]\nname='cross'\ntx_usd_per_gb=0.01\nrx_usd_per_gb=0.01\n\
            [kubernetes]\nsame_zone_class='same'\ncross_zone_class='cross'\n\
            [kubernetes.zone_cidrs]\neu-1a=['10.0.0.0/19']\neu-1b=['10.0.32.0/19', '10.0.96.0/19']\n";
        let mut cfg = Config::parse(sheet).unwrap();
        let class = |c: &Config, ip: &str| {
            c.classes()[usize::from(c.class_of(ip.parse().unwrap()))]
                .name
                .clone()
        };
        assert_eq!(class(&cfg, "10.0.33.7"), config::UNKNOWN);
        // The same sheet is right on a node of each zone.
        for (own, near, far) in [
            ("eu-1a", "10.0.3.7", "10.0.33.7"),
            ("eu-1b", "10.0.97.7", "10.0.3.7"),
        ] {
            let zones = k8s::Zones {
                own: Some(own.into()),
                ..Default::default()
            };
            learn_zones(&mut cfg, zones, "");
            assert_eq!(
                (class(&cfg, near), class(&cfg, far)),
                ("same".into(), "cross".into()),
                "{own}"
            );
        }
        assert_eq!(class(&cfg, "10.0.200.1"), config::UNKNOWN);
    }

    #[test]
    fn cores_of_the_node() {
        assert_eq!(count_cpus("0-3\n"), Some(4));
        assert_eq!(count_cpus("0"), Some(1));
        assert_eq!(count_cpus("0-3,6,8-9"), Some(7));
        assert_eq!(count_cpus(""), None);
        assert_eq!(count_cpus("3-0"), None);
        assert!(cores().unwrap() >= 1);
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
