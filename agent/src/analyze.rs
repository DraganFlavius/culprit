// SPDX-License-Identifier: Apache-2.0
//! Money and risk. Pure functions over collected facts: no kernel, no I/O.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::{
    collect::{
        connects_pods, is_system, starts_containers, Hits, Process, Workload, GIB, MANY_PEERS,
    },
    config::{Config, INTERNET, UNKNOWN},
    governor::{Level, Overhead},
};

pub const HOURS_PER_MONTH: f64 = 730.0;
/// CPU or traffic too small for a single sample.
pub const NOT_SAMPLED: &str = "[not sampled]";
/// Below this a relative change is noise, not news.
const MIN_DELTA_USD_MONTH: f64 = 0.50;
const REGRESSION: f64 = 0.40;
/// Bytes a second below which traffic says nothing about how much there is to do.
const LEAST_TRAFFIC: f64 = 100.0;
/// Functions a report lists for each workload.
const KEPT_FUNCTIONS: usize = 8;
/// How much of its cost a workload may move to other functions and still be said
/// to do the same. Fixed work, such as waking up, weighs less on a busy day.
const SAME_MIX: f64 = 0.25;
pub const SUSPICIOUS: u32 = 60;
/// runc before 1.2 runs from a copy of itself in memory, so that no container can
/// overwrite the original (CVE-2019-5736).
const RUNC_COPY: &str = "/memfd:runc_cloned:";
/// A habit, see `habits`.
const LOAD_EBPF: &str = "load eBPF";

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Normal,
    CodeRegression,
    CostlyTraffic,
    MemoryGrowth,
    SuspiciousProcess,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FunctionCost {
    pub name: String,
    pub location: Option<String>,
    pub cores: f64,
    pub usd_month: f64,
    /// 95% sampling error, as a fraction of the value.
    pub error: f64,
    pub baseline_usd_month: Option<f64>,
    /// Network dollars of the traffic this function sent or received, and the
    /// error of that split. `usd_month` above is CPU alone.
    #[serde(default)]
    pub net_usd_month: f64,
    #[serde(default)]
    pub net_error: f64,
}

impl FunctionCost {
    pub fn total(&self) -> f64 {
        self.usd_month + self.net_usd_month
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TrafficCost {
    pub class: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub usd_month: f64,
    pub top_function: Option<String>,
    #[serde(default)]
    pub top_peer: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ProcessRisk {
    pub pid: u32,
    pub exe: String,
    pub score: u32,
    pub cores: f64,
    pub usd_month: f64,
    pub reasons: Vec<String>,
}

fn yes() -> bool {
    true
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WorkloadReport {
    pub name: String,
    #[serde(default)]
    pub pods: BTreeSet<String>,
    pub cores: f64,
    pub cpu_usd_month: f64,
    /// Average use, and its dollars. Zero when the price sheet has no price for it.
    #[serde(default)]
    pub memory_gib: f64,
    #[serde(default)]
    pub memory_usd_month: f64,
    pub net_usd_month: f64,
    /// Bytes were counted, not estimated, and every destination had been looked up.
    /// Only then may traffic be compared or teach what is normal.
    #[serde(default = "yes")]
    pub traffic_exact: bool,
    /// Bytes a second to and from everybody: how much the workload had to do.
    #[serde(default)]
    pub sent_per_second: f64,
    #[serde(default)]
    pub received_per_second: f64,
    pub usd_month: f64,
    pub baseline_usd_month: Option<f64>,
    pub verdict: Verdict,
    pub explanation: String,
    /// It cost more, but what would tell why was not measured. Neither opens nor
    /// closes a finding.
    #[serde(default)]
    pub undecided: bool,
    pub functions: Vec<FunctionCost>,
    pub traffic: Vec<TrafficCost>,
    pub risks: Vec<ProcessRisk>,
    /// Executables and destinations seen; becomes the next run's "known good".
    pub known_exes: BTreeSet<String>,
    pub known_peers: BTreeSet<String>,
    #[serde(default)]
    pub known_habits: BTreeSet<String>,
}

/// How far the numbers in this report can be trusted. Measured every window.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Quality {
    pub overhead: Overhead,
    pub nat: String,
    pub kubernetes: Option<String>,
    /// Records the kernel could not keep, by kind. Empty means nothing was lost.
    pub lost: BTreeMap<String, u64>,
    /// Private traffic whose zone is unknown: counted, listed, not priced.
    pub unpriced_bytes: u64,
    pub export_lost_rows: u64,
    /// Processes the agent may not look at: no names, and attacks are missed.
    pub hidden_processes: usize,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Report {
    #[serde(default)]
    pub unix_time: u64,
    pub node: String,
    #[serde(default)]
    pub cluster: String,
    #[serde(default)]
    pub zone: String,
    pub node_usd_month: f64,
    pub vcpus: usize,
    /// Memory of the node, and the part of its price that pays for it.
    #[serde(default)]
    pub memory_gib: f64,
    #[serde(default)]
    pub memory_usd_month: f64,
    pub seconds: f64,
    pub hz: u64,
    pub idle_cores: f64,
    #[serde(default)]
    pub idle_memory_gib: f64,
    pub idle_usd_month: f64,
    pub agent_cores: f64,
    #[serde(default)]
    pub agent_memory_gib: f64,
    pub agent_usd_month: f64,
    /// Workloads too small to list, together.
    #[serde(default)]
    pub small_cores: f64,
    #[serde(default)]
    pub small_memory_gib: f64,
    pub net_usd_month: f64,
    #[serde(default)]
    pub quality: Quality,
    pub workloads: Vec<WorkloadReport>,
}

#[derive(Clone)]
pub struct Window {
    pub unix_time: u64,
    pub seconds: f64,
    pub vcpus: usize,
    pub hz: u64,
    pub agent_cpu_seconds: f64,
    pub agent_memory_gib: f64,
    pub agent_tgid: u32,
    /// Of the whole node.
    pub memory_gib: f64,
    pub quality: Quality,
}

/// What a unit of each resource costs in a month.
#[derive(Clone, Copy)]
struct Prices {
    core: f64,
    gib: f64,
}

/// The first datagram of a flow leaves before NAT has picked a backend, so a few
/// unpriced bytes are normal. Below this they stay in the JSON only.
pub const NOTABLE_BYTES: u64 = 1 << 20;

/// What each workload looked like when it was healthy.
pub type Known<'a> = HashMap<&'a str, &'a WorkloadReport>;

pub fn analyze(cfg: &Config, win: &Window, workloads: &[Workload], known: &Known) -> Report {
    // No more CPU can be used than there is. If it looks so, by some milliseconds
    // between the clock and the counters, the window was that much longer.
    let busy: f64 = workloads.iter().map(|w| w.cpu_seconds).sum();
    let win = &Window {
        seconds: win.seconds.max(busy / win.vcpus as f64),
        ..win.clone()
    };
    let node = cfg.node.hourly_usd * HOURS_PER_MONTH;
    let gib = cfg.node.memory_usd_per_gib_hour * HOURS_PER_MONTH;
    let memory = win.memory_gib * gib;
    let prices = Prices {
        core: (node - memory) / win.vcpus as f64,
        gib,
    };
    let mut out: Vec<WorkloadReport> = workloads
        .iter()
        .map(|w| one(cfg, win, prices, w, known.get(w.name.as_str()).copied()))
        .filter(|w| {
            w.usd_month >= 0.005
                || w.risks.iter().any(|r| r.score >= SUSPICIOUS)
                || w.traffic
                    .iter()
                    .any(|t| t.class == UNKNOWN && t.tx_bytes + t.rx_bytes >= NOTABLE_BYTES)
        })
        .collect();
    out.sort_by(|a, b| b.usd_month.total_cmp(&a.usd_month));

    let agent_cores = win.agent_cpu_seconds / win.seconds;
    let used = busy / win.seconds;
    let idle = (win.vcpus as f64 - used).max(0.0);
    let used_gib: f64 = workloads.iter().map(|w| w.memory_gib).sum();
    // The kernel's own memory belongs to nobody, so it counts as idle.
    let idle_gib = (win.memory_gib - used_gib).max(0.0);
    let agent_gib = if gib > 0.0 { win.agent_memory_gib } else { 0.0 };
    let rest = |used: f64, agent: f64, of: fn(&WorkloadReport) -> f64| {
        (used - agent - out.iter().map(of).sum::<f64>()).max(0.0)
    };
    let mut quality = win.quality.clone();
    quality.unpriced_bytes = out
        .iter()
        .flat_map(|w| &w.traffic)
        .filter(|t| t.class == UNKNOWN)
        .map(|t| t.tx_bytes + t.rx_bytes)
        .sum();
    Report {
        unix_time: win.unix_time,
        node: cfg.node.label.clone(),
        cluster: cfg.node.cluster.clone(),
        zone: cfg.node.zone.clone(),
        node_usd_month: node,
        vcpus: win.vcpus,
        memory_gib: win.memory_gib,
        memory_usd_month: memory,
        seconds: win.seconds,
        hz: win.hz,
        idle_cores: idle,
        idle_memory_gib: idle_gib,
        idle_usd_month: idle * prices.core + idle_gib * gib,
        agent_cores,
        agent_memory_gib: agent_gib,
        agent_usd_month: agent_cores * prices.core + agent_gib * gib,
        small_cores: rest(used, agent_cores, |w| w.cores),
        small_memory_gib: rest(used_gib, agent_gib, |w| w.memory_gib),
        net_usd_month: out.iter().map(|w| w.net_usd_month).sum(),
        quality,
        workloads: out,
    }
}

fn one(
    cfg: &Config,
    win: &Window,
    prices: Prices,
    w: &Workload,
    base: Option<&WorkloadReport>,
) -> WorkloadReport {
    let mut cpu_seconds = w.cpu_seconds;
    let mut memory_gib = w.memory_gib;
    let mut samples = w.samples;
    if let Some(me) = w.processes.get(&win.agent_tgid) {
        cpu_seconds = (cpu_seconds - win.agent_cpu_seconds).max(0.0);
        memory_gib = (memory_gib - win.agent_memory_gib).max(0.0);
        samples -= me.samples;
    }
    let cores = cpu_seconds / win.seconds;
    let cpu_usd = cores * prices.core;
    let memory_usd = memory_gib * prices.gib;
    let per_sample = if samples > 0 {
        cores / samples as f64
    } else {
        0.0
    };

    let mut by_fn: HashMap<&str, (Hits, HashMap<&str, u64>)> = HashMap::new();
    for (_, p) in w
        .processes
        .iter()
        .filter(|(pid, _)| **pid != win.agent_tgid)
    {
        for (f, n) in &p.functions {
            let e = by_fn.entry(f.name.as_str()).or_default();
            e.0.weight += n.weight;
            e.0.seen += n.seen;
            if let Some(l) = &f.location {
                *e.1.entry(l.as_str()).or_default() += n.weight;
            }
        }
    }
    let mut functions: Vec<FunctionCost> = by_fn
        .into_iter()
        .map(|(name, (n, lines))| {
            let c = n.weight as f64 * per_sample;
            let share = n.weight as f64 / samples as f64;
            FunctionCost {
                name: name.to_string(),
                location: lines
                    .into_iter()
                    .max_by_key(|(l, n)| (*n, *l))
                    .map(|(l, _)| l.into()),
                cores: c,
                usd_month: c * prices.core,
                error: 1.96 * ((1.0 - share).max(0.0) / n.seen as f64).sqrt(),
                baseline_usd_month: base.map(|b| {
                    b.functions
                        .iter()
                        .find(|x| x.name == name)
                        .map_or(0.0, |x| x.usd_month)
                }),
                net_usd_month: 0.0,
                net_error: 0.0,
            }
        })
        .collect();

    if samples == 0 && cpu_usd > 0.0 {
        let f = unsampled(&mut functions, NOT_SAMPLED, base.is_some());
        (f.cores, f.usd_month, f.error) = (cores, cpu_usd, 1.0);
    }

    let scale = HOURS_PER_MONTH * 3600.0 / win.seconds / GIB;
    let mut traffic: Vec<TrafficCost> = w
        .traffic
        .iter()
        .filter_map(|(id, (tx, rx))| {
            let c = cfg.classes().get(usize::from(*id))?;
            Some(TrafficCost {
                class: c.name.clone(),
                tx_bytes: *tx,
                rx_bytes: *rx,
                usd_month: (*tx as f64 * c.tx_usd_per_gb + *rx as f64 * c.rx_usd_per_gb) * scale,
                top_function: top(&w.traffic_by_function, *id).map(|f| f.name.clone()),
                top_peer: top(&w.traffic_by_peer, *id).cloned(),
            })
        })
        .collect();
    traffic.sort_by(|a, b| b.usd_month.total_cmp(&a.usd_month));
    let net_usd: f64 = traffic.iter().map(|t| t.usd_month).sum();
    split_network(cfg, w, scale, net_usd, base, &mut functions);
    functions.sort_by(|a, b| b.total().total_cmp(&a.total()));

    let mut risks: Vec<ProcessRisk> = w
        .processes
        .iter()
        .filter(|(pid, _)| **pid != win.agent_tgid)
        .filter_map(|(pid, p)| {
            let c = p.samples as f64 * per_sample;
            if cfg.risk.trusts(&w.name) {
                return None;
            }
            let (score, reasons) = score(cfg, p, c, base, &w.name);
            (score > 0).then(|| ProcessRisk {
                pid: *pid,
                exe: p.exe.clone(),
                score,
                cores: c,
                usd_month: c * prices.core,
                reasons,
            })
        })
        .collect();
    risks.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(b.usd_month.total_cmp(&a.usd_month))
    });

    let total = cpu_usd + memory_usd + net_usd;
    let rate =
        |of: fn(&TrafficCost) -> u64| traffic.iter().map(of).sum::<u64>() as f64 / win.seconds;
    let (sent, received) = (rate(|t| t.tx_bytes), rate(|t| t.rx_bytes));
    let counted = win.quality.overhead.level < Level::EstimatedNetwork;
    let traffic_exact = counted && !w.unsettled;
    let (mut verdict, mut explanation, undecided) = verdict(
        &Totals {
            cpu: cpu_usd,
            memory: memory_usd,
            memory_gib,
            net: net_usd,
            sent,
            received,
            exact: traffic_exact,
            why_not: if counted {
                "some of it went to a node we had just discovered"
            } else {
                "it was not counted exactly"
            },
        },
        &functions,
        &traffic,
        &risks,
        base,
    );
    // They get busy in every rollout. That is not the team's code, so only an
    // attack counts there.
    let cost = !matches!(verdict, Verdict::Normal | Verdict::SuspiciousProcess);
    if cost && is_system(&w.name) {
        verdict = Verdict::Normal;
        explanation = format!("the machine itself at work: {explanation}");
    }

    let known_exes = w
        .processes
        .values()
        .map(|p| p.exe.clone())
        .filter(|e| !e.is_empty())
        .collect();
    let known_peers = w
        .processes
        .values()
        .flat_map(|p| p.connects.keys())
        .filter(|(_, _, class)| *class == INTERNET)
        .map(|(a, port, _)| format!("{a}:{port}"))
        .take(MANY_PEERS)
        .collect();
    let known_habits = w.processes.values().flat_map(|p| habits(cfg, p)).collect();
    functions.truncate(KEPT_FUNCTIONS);
    WorkloadReport {
        name: w.name.clone(),
        pods: w.pods.clone(),
        cores,
        cpu_usd_month: cpu_usd,
        memory_gib,
        memory_usd_month: memory_usd,
        net_usd_month: net_usd,
        traffic_exact,
        sent_per_second: sent,
        received_per_second: received,
        usd_month: total,
        baseline_usd_month: base.map(|b| b.usd_month),
        verdict,
        explanation,
        undecided,
        functions,
        traffic,
        risks,
        known_exes,
        known_peers,
        known_habits,
    }
}

/// The heaviest entry of one class. Ties break by value so reports are stable.
/// The line of a function, added at zero cost when no CPU sample hit it.
fn unsampled<'a>(all: &'a mut Vec<FunctionCost>, name: &str, known: bool) -> &'a mut FunctionCost {
    let i = all.iter().position(|f| f.name == name).unwrap_or(all.len());
    if i == all.len() {
        all.push(FunctionCost {
            name: name.into(),
            location: None,
            cores: 0.0,
            usd_month: 0.0,
            error: 0.0,
            baseline_usd_month: known.then_some(0.0),
            net_usd_month: 0.0,
            net_error: 0.0,
        });
    }
    &mut all[i]
}

/// Splits each class's exact dollars by the bytes sampled per function. Traffic no
/// sample covered keeps its own line, so functions add up to their container.
fn split_network(
    cfg: &Config,
    w: &Workload,
    scale: f64,
    total: f64,
    base: Option<&WorkloadReport>,
    functions: &mut Vec<FunctionCost>,
) {
    if total <= 0.0 {
        return;
    }
    let mut split: BTreeMap<&str, (f64, u64)> = BTreeMap::new();
    for (id, (tx, rx)) in &w.traffic {
        let Some(c) = cfg.classes().get(usize::from(*id)) else {
            continue;
        };
        let usd = (*tx as f64 * c.tx_usd_per_gb + *rx as f64 * c.rx_usd_per_gb) * scale;
        let of_class = || w.traffic_by_function.iter().filter(|((k, _), _)| k == id);
        let bytes: u64 = of_class().map(|(_, h)| h.weight).sum();
        if bytes == 0 {
            split.entry(NOT_SAMPLED).or_default().0 += usd;
        }
        for ((_, f), h) in of_class().filter(|_| bytes > 0) {
            let e = split.entry(f.name.as_str()).or_default();
            e.0 += usd * h.weight as f64 / bytes as f64;
            e.1 += h.seen;
        }
    }
    for (name, (usd, seen)) in split.into_iter().filter(|(_, (usd, _))| *usd > 0.0) {
        let f = unsampled(functions, name, base.is_some());
        f.net_usd_month = usd;
        f.net_error = match seen {
            0 => 1.0,
            n => 1.96 * ((1.0 - usd / total).max(0.0) / n as f64).sqrt(),
        };
    }
}

fn top<T: Ord, N: Ord>(m: &HashMap<(u16, T), N>, class: u16) -> Option<&T> {
    m.iter()
        .filter(|((c, _), _)| *c == class)
        .max_by(|((_, a), n), ((_, b), k)| n.cmp(k).then(b.cmp(a)))
        .map(|((_, t), _)| t)
}

/// The programs that turn an image into a running container.
fn is_runtime(exe: &str) -> bool {
    matches!(exe.rsplit('/').next(), Some("runc" | "crun" | "youki"))
}

/// Things a program does habitually. Seen in the baseline, they are its job.
fn habits(cfg: &Config, p: &Process) -> BTreeSet<String> {
    let mut h: BTreeSet<String> = p.sensitive.iter().map(|f| format!("open {f}")).collect();
    if p.bpf_loads > 0 {
        h.insert(LOAD_EBPF.into());
    }
    if p.connects
        .keys()
        .any(|(a, _, _)| cfg.risk.metadata_addrs.contains(a))
    {
        h.insert("query metadata".into());
    }
    h
}

/// Additive and explainable: every point comes with the sentence that earned it.
/// One kind of evidence scores once, however often it repeats.
fn score(
    cfg: &Config,
    p: &Process,
    cores: f64,
    base: Option<&WorkloadReport>,
    workload: &str,
) -> (u32, Vec<String>) {
    let mut s = 0;
    let mut why = Vec::new();
    let mut add = |points: u32, reason: String| {
        s += points;
        why.push(reason);
    };
    let mut in_place = true;
    if starts_containers(workload) && p.exe.starts_with(RUNC_COPY) {
        // Expected there, and only there. Everything else about it still counts.
    } else if p.exe.starts_with("/memfd:") {
        in_place = false;
        add(50, "runs from memory, no file on disk".into());
    } else if let Some(d) = cfg
        .risk
        .writable_dirs
        .iter()
        .find(|d| p.exe.starts_with(*d))
    {
        in_place = false;
        add(40, format!("executable lives in {d}"));
    } else if p.exe.ends_with(" (deleted)") {
        add(15, "executable was deleted after start".into());
    }
    let unknown = !p.exe.is_empty() && base.is_some_and(|b| !b.known_exes.contains(&p.exe));
    if unknown {
        let how = if p.fresh { "started just now, " } else { "" };
        add(15, format!("{how}absent from baseline"));
        if cores >= 0.25 {
            add(15, format!("burns {cores:.2} cores"));
        }
    }
    // A known program keeps its habits; a stranger does not inherit them. What
    // connects the pods has some by nature, on a node that has just started too.
    // A container runtime tries out what the kernel can do, by loading programs, and
    // on a quiet node it was not seen doing so while we learned.
    let by_nature = |h: &str| {
        let runtime = starts_containers(workload) && is_runtime(&p.exe) && h == LOAD_EBPF;
        in_place && (connects_pods(workload) || runtime)
    };
    let usual =
        |h: &str| by_nature(h) || !unknown && base.is_some_and(|b| b.known_habits.contains(h));
    for h in habits(cfg, p).iter().filter(|h| !usual(h)) {
        match h.as_str() {
            // Almost no application does this; rootkits do.
            LOAD_EBPF => add(50, format!("loaded {} eBPF program(s)", p.bpf_loads)),
            "query metadata" => add(
                25,
                "queried the cloud metadata service (IAM credentials)".into(),
            ),
            open => add(25, format!("opened {}", open.trim_start_matches("open "))),
        }
    }
    let peers = |pick: &dyn Fn(&str, u16) -> bool| -> Vec<String> {
        p.connects
            .keys()
            .filter(|(a, port, class)| *class == INTERNET && pick(a, *port))
            .map(|(a, port, _)| format!("{a}:{port}"))
            .collect()
    };
    let more = |v: &[String]| {
        if v.len() > 1 {
            format!(" and {} more", v.len() - 1)
        } else {
            String::new()
        }
    };
    let mining = peers(&|_, port| cfg.risk.mining_ports.contains(&port));
    if let Some(m) = mining.first() {
        add(
            20,
            format!(
                "connected to {m}{}, a common mining-pool port",
                more(&mining)
            ),
        );
    }
    let new = peers(&|a, port| {
        !cfg.risk.mining_ports.contains(&port)
            && base.is_some_and(|b| {
                b.known_peers.len() < MANY_PEERS && !b.known_peers.contains(&format!("{a}:{port}"))
            })
    });
    if let Some(n) = new.first() {
        add(10, format!("new internet destination {n}{}", more(&new)));
    }
    (s.min(100), why)
}

/// Other parts may have shrunk, so one cause can exceed the net change.
fn part(cause: f64, delta: f64) -> String {
    if cause >= delta * 0.99 {
        format!("all of the ${delta:.2}/month increase")
    } else {
        format!("${cause:.2} of the ${delta:.2}/month increase")
    }
}

struct Totals {
    cpu: f64,
    memory: f64,
    memory_gib: f64,
    net: f64,
    sent: f64,
    received: f64,
    exact: bool,
    /// Why traffic cannot be compared, when it is not exact.
    why_not: &'static str,
}

/// Whether spending so much more is a regression.
pub fn grew(delta: f64, before: f64) -> bool {
    delta >= MIN_DELTA_USD_MONTH && delta >= before * REGRESSION
}

/// How much a workload had to do, compared with normally.
#[derive(Debug, PartialEq)]
enum Work {
    /// Not more, or nothing says so.
    Usual,
    /// So many times as much.
    More(f64),
    /// It normally answers requests, but they were not counted this time.
    Unknown,
}

/// More work shows in two ways together: bytes both sent and received have grown,
/// and the workload spends its time on the same functions in the same proportions.
/// More bytes one way only, or another mix, is a change in the program.
fn work(now: &Totals, functions: &[FunctionCost], b: &WorkloadReport) -> Work {
    let least = b.sent_per_second.min(b.received_per_second);
    if !b.traffic_exact || least < LEAST_TRAFFIC || !same_mix(now.cpu, functions, b) {
        return Work::Usual;
    }
    if !now.exact {
        return Work::Unknown;
    }
    let times = (now.sent / b.sent_per_second).min(now.received / b.received_per_second);
    if times > 1.0 {
        Work::More(times)
    } else {
        Work::Usual
    }
}

/// Half the sum of all differences between the shares is what has moved from one
/// function to another. A little of it is chance, because functions are sampled.
fn same_mix(cpu: f64, functions: &[FunctionCost], b: &WorkloadReport) -> bool {
    if cpu <= 0.0 || b.cpu_usd_month <= 0.0 {
        return false;
    }
    // The baseline keeps the largest functions, so all others count as one.
    let names: BTreeSet<&str> = b
        .functions
        .iter()
        .chain(functions.iter().take(KEPT_FUNCTIONS))
        .map(|f| f.name.as_str())
        .collect();
    let (mut moved, mut chance, mut rest) = (0.0, 0.0, 0.0);
    for name in names {
        let of = |all: &[FunctionCost]| {
            let f = all.iter().find(|f| f.name == name);
            f.map_or((0.0, 0.0), |f| (f.usd_month, f.error))
        };
        let ((usd, error), (before, error_before)) = (of(functions), of(&b.functions));
        let (share, share_before) = (usd / cpu, before / b.cpu_usd_month);
        moved += (share - share_before).abs();
        rest += share - share_before;
        // `error` is 1.96 standard deviations, and 0.8 is what to expect.
        chance += 0.8 * (share * error + share_before * error_before) / 1.96;
    }
    (moved + rest.abs()) / 2.0 <= SAME_MIX + chance / 2.0
}

/// Also says whether the question had to stay open. Security first, then cost. Traffic is compared only while it is counted
/// exactly: an estimate may inform, it may not accuse.
fn verdict(
    now: &Totals,
    functions: &[FunctionCost],
    traffic: &[TrafficCost],
    risks: &[ProcessRisk],
    base: Option<&WorkloadReport>,
) -> (Verdict, String, bool) {
    if let Some(r) = risks.iter().find(|r| r.score >= SUSPICIOUS) {
        return (
            Verdict::SuspiciousProcess,
            format!(
                "{} (pid {}) costs ${:.2}/month and scores {}/100",
                r.exe, r.pid, r.usd_month, r.score
            ),
            false,
        );
    }
    let quiet = risks.first().map_or("nothing suspicious".to_string(), |r| {
        format!(
            "weak signal only: {} ({}/100)",
            r.reasons.join(", "),
            r.score
        )
    });
    let Some(b) = base else {
        return (Verdict::Normal, format!("no baseline yet; {quiet}"), false);
    };
    let exact = now.exact && b.traffic_exact;
    let (total, before, what) = if exact {
        let what = "cost matches the baseline".to_string();
        (now.cpu + now.net, b.cpu_usd_month + b.net_usd_month, what)
    } else {
        let why = if now.exact {
            "its normal amount is still being learned"
        } else {
            now.why_not
        };
        let what = format!("CPU cost matches the baseline, traffic not compared because {why}");
        (now.cpu, b.cpu_usd_month, what)
    };
    // What more work explains is expected. Only what goes beyond it is judged.
    let work = work(now, functions, b);
    let times = match work {
        Work::More(times) => times,
        _ => 1.0,
    };
    let beyond = |now: f64, before: f64| now - before * times;
    let too_much = |now: f64, before: f64| grew(beyond(now, before), before * times);
    // CPU also on its own, or traffic that costs much more hides a slow function;
    // and memory, or a leak in a busy program goes unseen.
    let cpu_alone = too_much(now.cpu, b.cpu_usd_month);
    if work == Work::Unknown && (cpu_alone || too_much(now.memory, b.memory_usd_month)) {
        let text = format!(
            "${:.2}/month more with the same mix of functions; whether it had more to do \
             is not known because {}; {quiet}",
            now.cpu + now.memory - b.cpu_usd_month - b.memory_usd_month,
            now.why_not
        );
        return (Verdict::Normal, text, true);
    }
    if !too_much(total, before) && !cpu_alone {
        if too_much(now.memory, b.memory_usd_month) {
            let text = format!(
                "uses {:.2} GiB of memory, {:.2} before: ${:.2}/month more; {quiet}",
                now.memory_gib,
                b.memory_gib,
                now.memory - b.memory_usd_month
            );
            return (Verdict::MemoryGrowth, text, false);
        }
        if grew(total - before, before) {
            let text = format!(
                "{times:.1} times the traffic and the same mix of functions: more to do, \
                 not a change in the program (${:.2}/month more); {quiet}",
                total - before
            );
            return (Verdict::Normal, text, false);
        }
        return (Verdict::Normal, format!("{what}; {quiet}"), false);
    }
    let on_top = if times > 1.0 {
        format!(", on top of {times:.1} times the traffic")
    } else {
        String::new()
    };
    let delta = beyond(total, before);
    let cpu = beyond(now.cpu, b.cpu_usd_month);
    if cpu >= delta / 2.0 {
        let more = |f: &FunctionCost| beyond(f.usd_month, f.baseline_usd_month.unwrap_or(0.0));
        let top = functions.iter().max_by(|a, b| more(a).total_cmp(&more(b)));
        let text = top.map_or_else(String::new, |f| {
            let at = f
                .location
                .as_ref()
                .map(|l| format!(" at {l}"))
                .unwrap_or_default();
            let of = part(more(f), delta.max(cpu));
            format!("{}{at} explains {of}{on_top}; {quiet}", f.name)
        });
        return (Verdict::CodeRegression, text, false);
    }
    let old = |c: &str| {
        b.traffic
            .iter()
            .find(|t| t.class == c)
            .map_or(0.0, |t| t.usd_month)
    };
    let more = |t: &TrafficCost| beyond(t.usd_month, old(&t.class));
    let top = traffic.iter().max_by(|a, b| more(a).total_cmp(&more(b)));
    let text = top.map_or_else(String::new, |t| {
        let by = t
            .top_function
            .as_ref()
            .map(|f| format!(", sent by {f}"))
            .unwrap_or_default();
        let of = part(more(t), delta);
        format!("{} traffic{by} explains {of}{on_top}; {quiet}", t.class)
    });
    (Verdict::CostlyTraffic, text, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::symbols::Function;

    fn cfg() -> Config {
        Config::parse(
            r#"
            [node]
            hourly_usd = 0.10
            label = "test"
            [internet]
            tx_usd_per_gb = 0.09
            rx_usd_per_gb = 0.0
            [[class]]
            name = "cross-az"
            cidrs = ["10.0.2.0/24"]
            tx_usd_per_gb = 0.01
            rx_usd_per_gb = 0.01
            "#,
        )
        .unwrap()
    }

    fn win() -> Window {
        Window {
            unix_time: 0,
            seconds: 100.0,
            vcpus: 2,
            hz: 49,
            agent_cpu_seconds: 0.0,
            agent_memory_gib: 0.0,
            agent_tgid: 1,
            memory_gib: 8.0,
            quality: Quality::default(),
        }
    }

    fn workload(cpu: f64, funcs: &[(&str, u64)]) -> Workload {
        let functions: HashMap<_, _> = funcs
            .iter()
            .map(|(n, c)| {
                (
                    Function {
                        name: n.to_string(),
                        location: None,
                    },
                    Hits {
                        weight: *c,
                        seen: *c,
                    },
                )
            })
            .collect();
        let samples = funcs.iter().map(|(_, c)| c).sum();
        let p = Process {
            exe: "/app/svc".into(),
            samples,
            functions,
            ..Default::default()
        };
        Workload {
            name: "svc".into(),
            cpu_seconds: cpu,
            samples,
            processes: BTreeMap::from([(7, p)]),
            ..Default::default()
        }
    }

    /// The same node, with 0.005 of its 0.10 an hour for each of 8 GiB.
    fn run_with_memory(w: Workload, base: Option<&Report>) -> Report {
        let mut cfg = cfg();
        cfg.node.memory_usd_per_gib_hour = 0.005;
        let known = base.map(crate::baseline::known).unwrap_or_default();
        analyze(&cfg, &win(), &[w], &known)
    }

    #[test]
    fn memory_comes_out_of_the_price_of_the_node() {
        let mut w = workload(100.0, &[("f", 100)]); // one of two cores
        w.memory_gib = 2.0; // of eight
        let r = run_with_memory(w, None);
        let x = &r.workloads[0];
        assert!((x.memory_usd_month - 2.0 * 0.005 * 730.0).abs() < 1e-9);
        assert!((x.cpu_usd_month - (0.10 - 0.04) / 2.0 * 730.0).abs() < 1e-9);
        assert!((x.usd_month + r.idle_usd_month - r.node_usd_month).abs() < 1e-9);
        assert_eq!((r.idle_cores, r.idle_memory_gib), (1.0, 6.0));
    }

    #[test]
    fn a_leak_is_found_in_a_busy_program() {
        let with = |gib: f64| {
            let mut w = workload(150.0, &[("f", 100)]);
            w.memory_gib = gib;
            w
        };
        let base = run_with_memory(with(1.0), None);
        let same = run_with_memory(with(1.2), Some(&base));
        assert_eq!(same.workloads[0].verdict, Verdict::Normal);
        let leak = run_with_memory(with(2.5), Some(&base));
        let w = &leak.workloads[0];
        assert_eq!(w.verdict, Verdict::MemoryGrowth, "{}", w.explanation);
        assert!(w.explanation.contains("2.50 GiB of memory, 1.00 before"));
        // More CPU explains itself first, with the function to look at.
        let mut both = with(2.5);
        both.cpu_seconds = 100.0;
        let mut half = with(1.0);
        half.cpu_seconds = 50.0;
        let base = run_with_memory(half, None);
        let r = run_with_memory(both, Some(&base));
        assert_eq!(r.workloads[0].verdict, Verdict::CodeRegression);
    }

    fn run(w: Workload, base: Option<&Report>) -> Report {
        let known = base.map(crate::baseline::known).unwrap_or_default();
        analyze(&cfg(), &win(), &[w], &known)
    }

    #[test]
    fn workloads_plus_idle_equal_the_node_price() {
        // 200 are all there is in this window; the last one is a clock that is off.
        for used in [60.0, 200.0, 201.0] {
            let r = run(workload(used, &[("a", 100)]), None);
            let cpu: f64 = r.workloads.iter().map(|w| w.cpu_usd_month).sum();
            assert!((cpu + r.idle_usd_month - r.node_usd_month).abs() < 1e-9);
        }
    }

    #[test]
    fn the_agent_is_billed_once_even_if_no_sample_hit_it() {
        let win = Window {
            agent_cpu_seconds: 2.0,
            ..win()
        };
        let mut pod = workload(2.0, &[]);
        pod.name = "culprit/culprit/agent".into();
        pod.processes = BTreeMap::from([(win.agent_tgid, Process::default())]);
        let all = [workload(60.0, &[("a", 100)]), pod];
        let r = analyze(&cfg(), &win, &all, &Known::default());
        let cpu: f64 = r.workloads.iter().map(|w| w.cpu_usd_month).sum();
        let whole = cpu + r.agent_usd_month + r.idle_usd_month;
        assert!((whole - r.node_usd_month).abs() < 1e-9);
        assert_eq!(r.workloads.len(), 1, "nothing is left for its pod");
    }

    #[test]
    fn function_costs_sum_to_the_exact_container_cost() {
        let r = run(workload(60.0, &[("a", 75), ("b", 25)]), None);
        let w = &r.workloads[0];
        let sum: f64 = w.functions.iter().map(|f| f.usd_month).sum();
        assert!((sum - w.cpu_usd_month).abs() < 1e-9);
        assert!((w.functions[0].cores - 0.45).abs() < 1e-9);
    }

    #[test]
    fn cpu_too_small_to_sample_is_still_listed() {
        let r = run(workload(1.0, &[]), None);
        let w = &r.workloads[0];
        assert_eq!(w.functions[0].name, NOT_SAMPLED);
        assert_eq!(w.functions[0].usd_month, w.cpu_usd_month);
    }

    #[test]
    fn code_regression_names_the_function() {
        let base = run(workload(10.0, &[("verify", 10), ("other", 40)]), None);
        let r = run(
            workload(40.0, &[("verify", 160), ("other", 40)]),
            Some(&base),
        );
        let w = &r.workloads[0];
        assert_eq!(w.verdict, Verdict::CodeRegression);
        assert!(w.explanation.starts_with("verify"), "{}", w.explanation);
    }

    #[test]
    fn container_runtime_is_never_a_regression_but_can_be_attacked() {
        let named = |mut w: Workload| {
            w.name = "shop/checkout/(pod)".into();
            w
        };
        let base = run(named(workload(1.0, &[("init", 5)])), None);
        let busy = run(named(workload(40.0, &[("init", 200)])), Some(&base));
        assert_eq!(busy.workloads[0].verdict, Verdict::Normal);
        assert!(busy.workloads[0].explanation.contains("init explains"));
        for (name, verdict) in [
            ("(host)", Verdict::Normal),
            ("user.slice/user-0.slice/session-8.scope", Verdict::Normal),
            (
                "user.slice/user-0.slice/user@0.service/app",
                Verdict::CodeRegression,
            ),
            ("shop/web/session-8.scope", Verdict::CodeRegression),
        ] {
            let on_node = |mut w: Workload| {
                w.name = name.into();
                w
            };
            let calm = run(on_node(workload(1.0, &[("work", 5)])), None);
            let busy = run(on_node(workload(40.0, &[("work", 200)])), Some(&calm));
            assert_eq!(busy.workloads[0].verdict, verdict, "{name}");
        }
        let mut w = named(workload(40.0, &[("init", 200)]));
        w.processes.get_mut(&7).unwrap().exe = "/memfd:x (deleted)".into();
        w.processes.get_mut(&7).unwrap().bpf_loads = 1;
        let hit = run(w, Some(&base));
        assert_eq!(hit.workloads[0].verdict, Verdict::SuspiciousProcess);
    }

    #[test]
    fn starting_a_container_is_no_attack_but_its_disguise_works_nowhere_else() {
        let judged = |name: &str, bpf_loads| {
            let named = |mut w: Workload| {
                w.name = name.into();
                w
            };
            let base = run(named(workload(1.0, &[("main", 5)])), None);
            let mut w = named(workload(40.0, &[("main", 200)]));
            let p = w.processes.get_mut(&7).unwrap();
            p.exe = "/memfd:runc_cloned:/proc/self/exe (deleted)".into();
            (p.fresh, p.bpf_loads) = (true, bpf_loads);
            run(w, Some(&base)).workloads[0].verdict
        };
        for service in [
            "containerd",
            "docker",
            "crio",
            "k3s-agent",
            "snap.microk8s.daemon-containerd",
        ] {
            let name = format!("system.slice/{service}.service");
            assert_eq!(judged(&name, 0), Verdict::Normal, "{service}");
        }
        assert_eq!(judged("shop/checkout/(pod)", 0), Verdict::Normal);

        // The first container after a quiet hour. Elsewhere, or as another program, the
        // same is an attack.
        let first = |name: &str, exe: &str| {
            let named = |mut w: Workload| {
                w.name = name.into();
                w
            };
            let base = run(named(workload(1.0, &[("main", 5)])), None);
            let mut w = named(workload(1.0, &[("main", 5)]));
            let p = Process {
                exe: exe.into(),
                fresh: true,
                bpf_loads: 2,
                ..Default::default()
            };
            w.processes.insert(9, p);
            run(w, Some(&base)).workloads[0].verdict
        };
        let attack = Verdict::SuspiciousProcess;
        assert_eq!(
            first("runtime.slice/containerd.service", "/usr/bin/runc"),
            Verdict::Normal
        );
        assert_eq!(first("podruntime/runtime", "/bin/runc"), Verdict::Normal);
        assert_eq!(
            first(
                "system.slice/k3s.service",
                "/var/lib/rancher/k3s/data/18fd/bin/runc"
            ),
            Verdict::Normal
        );
        assert_eq!(
            first("system.slice/containerd.service", "/usr/bin/other"),
            attack
        );
        assert_eq!(
            first("system.slice/containerd.service", "/tmp/runc"),
            attack
        );
        assert_eq!(first("shop/checkout/api", "/usr/bin/runc"), attack);
        let attack = Verdict::SuspiciousProcess;
        assert_eq!(judged("system.slice/containerd.service", 1), attack);
        assert_eq!(judged("shop/checkout/api", 0), attack);
        assert_eq!(judged("system.slice/not-containerd.service", 0), attack);
        assert_eq!(judged("(host)", 0), attack);
    }

    /// CPU seconds, samples of three functions, bytes sent and received.
    fn service(cpu: f64, mix: [u64; 3], sent: u64, received: u64) -> Workload {
        let [a, b, c] = mix;
        let mut w = workload(cpu, &[("parse", a), ("search", b), ("render", c)]);
        w.traffic.insert(0, (sent, received));
        w
    }

    #[test]
    fn a_busy_day_is_no_regression_but_a_change_on_a_busy_day_is() {
        let normal = run(service(20.0, [300, 500, 200], 9 << 20, 1 << 20), None);
        let verdict = |w: Workload| {
            let r = run(w, Some(&normal));
            let w = &r.workloads[0];
            (w.verdict, w.explanation.clone())
        };
        // Everything three times.
        let (v, why) = verdict(service(60.0, [900, 1500, 600], 27 << 20, 3 << 20));
        assert_eq!(v, Verdict::Normal, "{why}");
        assert!(why.starts_with("3.0 times the traffic"), "{why}");
        // Few samples: the mix looks a bit different by chance.
        let (v, why) = verdict(service(60.0, [6, 17, 5], 27 << 20, 3 << 20));
        assert_eq!(v, Verdict::Normal, "{why}");

        let is = |want, w: Workload, what: &str| {
            let (v, why) = verdict(w);
            assert_eq!(v, want, "{what}: {why}");
        };
        let code = Verdict::CodeRegression;
        let mix = [900, 1500, 600];
        is(
            code,
            service(60.0, mix, 9 << 20, 1 << 20),
            "the same traffic",
        );
        is(
            Verdict::CostlyTraffic,
            service(60.0, mix, 27 << 20, 1 << 20),
            "larger answers to as many questions",
        );
        is(
            code,
            service(120.0, mix, 27 << 20, 3 << 20),
            "dearer per byte",
        );
        let (_, why) = verdict(service(120.0, mix, 27 << 20, 3 << 20));
        assert!(why.contains("on top of 3.0 times the traffic"), "{why}");
        is(
            code,
            service(40.0, [300, 1500, 200], 9 << 20, 1 << 20),
            "small beside its traffic",
        );
        let other = service(60.0, [900, 500, 1600], 27 << 20, 3 << 20);
        // Most of the dollars are traffic, so that is the cause named.
        is(Verdict::CostlyTraffic, other, "another function took over");
        let mut guess = service(60.0, mix, 27 << 20, 3 << 20);
        guess.unsettled = true;
        let r = run(guess, Some(&normal));
        let w = &r.workloads[0];
        assert!(
            w.undecided && w.verdict == Verdict::Normal,
            "{}",
            w.explanation
        );
        assert!(w
            .explanation
            .contains("whether it had more to do is not known"));
        let mut other = service(60.0, [900, 500, 1600], 27 << 20, 3 << 20);
        other.unsettled = true;
        is(code, other, "another mix needs no traffic to be seen");
    }

    #[test]
    fn memory_may_grow_with_the_work_but_not_beyond() {
        let with = |times: u64, gib: f64| {
            let n = times;
            let mut w = service(
                20.0 * n as f64,
                [300 * n, 500 * n, 200 * n],
                n << 20,
                n << 20,
            );
            w.memory_gib = gib;
            w
        };
        let base = run_with_memory(with(1, 1.0), None);
        let day = run_with_memory(with(3, 2.9), Some(&base));
        assert_eq!(day.workloads[0].verdict, Verdict::Normal);
        let leak = run_with_memory(with(3, 5.0), Some(&base));
        assert_eq!(leak.workloads[0].verdict, Verdict::MemoryGrowth);
    }

    #[test]
    fn traffic_growth_is_not_blamed_on_code() {
        let base = run(workload(10.0, &[("a", 50)]), None);
        let mut w = workload(10.0, &[("a", 50)]);
        w.traffic.insert(1, (50 * 1024 * 1024 * 1024, 0));
        let r = run(w, Some(&base));
        assert_eq!(r.workloads[0].verdict, Verdict::CostlyTraffic);
    }

    #[test]
    fn network_dollars_split_by_function_and_add_up() {
        let mut w = workload(10.0, &[("encode", 50)]);
        w.traffic.insert(1, (3 << 30, 0));
        w.traffic.insert(0, (1 << 10, 0)); // another class, too little for a sample
        for (name, seen) in [("export", 30), ("encode", 10)] {
            let f = Function {
                name: name.into(),
                location: None,
            };
            let weight = seen << 16;
            w.traffic_by_function.insert((1, f), Hits { weight, seen });
        }
        let r = run(w, None);
        let w = &r.workloads[0];
        let net = |n: &str| w.functions.iter().find(|f| f.name == n).unwrap();
        let sum: f64 = w.functions.iter().map(|f| f.net_usd_month).sum();
        assert!((sum - w.net_usd_month).abs() < 1e-9);
        assert!((net("export").net_usd_month / net("encode").net_usd_month - 3.0).abs() < 1e-6);
        assert!(net("export").net_error > 0.0 && net("export").net_error < net("encode").net_error);
        assert_eq!(net("export").usd_month, 0.0);
        assert!(
            net("encode").usd_month > 0.0,
            "CPU and network share a line"
        );
        assert_eq!(net(NOT_SAMPLED).net_error, 1.0);
    }

    #[test]
    fn a_cause_never_exceeds_the_increase_it_explains() {
        assert_eq!(part(12.42, 12.18), "all of the $12.18/month increase");
        assert_eq!(part(7.0, 12.0), "$7.00 of the $12.00/month increase");
    }

    #[test]
    fn same_behaviour_is_normal() {
        let base = run(workload(10.0, &[("a", 50)]), None);
        let r = run(workload(11.0, &[("a", 55)]), Some(&base));
        assert_eq!(r.workloads[0].verdict, Verdict::Normal);
    }

    #[test]
    fn miner_beats_every_cost_explanation() {
        let base = run(workload(10.0, &[("a", 50)]), None);
        let mut w = workload(80.0, &[("a", 50)]);
        let p = Process {
            exe: "/tmp/.x".into(),
            fresh: true,
            samples: 350,
            connects: BTreeMap::from([(("203.0.113.50".into(), 3333, 0), 1)]),
            ..Default::default()
        };
        w.samples += 350;
        w.processes.insert(9, p);
        let r = run(w, Some(&base));
        let w = &r.workloads[0];
        assert_eq!(w.verdict, Verdict::SuspiciousProcess);
        assert_eq!(w.risks[0].pid, 9);
        assert_eq!(w.risks[0].score, 90);
        assert_eq!(w.risks[0].reasons.len(), 4);
    }

    #[test]
    fn miner_that_predates_the_agent_is_still_caught() {
        let base = run(workload(10.0, &[("a", 50)]), None);
        let mut w = workload(80.0, &[("a", 50)]);
        let p = Process {
            exe: "/dev/shm/x".into(),
            samples: 350,
            ..Default::default()
        };
        w.samples += 350;
        w.processes.insert(9, p);
        assert_eq!(
            run(w, Some(&base)).workloads[0].verdict,
            Verdict::SuspiciousProcess
        );
    }

    #[test]
    fn a_network_plugin_may_do_its_job_on_a_new_node_but_no_more() {
        let judged = |name: &str, exe: &str| {
            let mut w = workload(5.0, &[("main", 20)]);
            w.name = name.into();
            let p = w.processes.get_mut(&7).unwrap();
            p.exe = exe.into();
            p.bpf_loads = 40;
            p.sensitive = vec!["/var/run/secrets/kubernetes.io/serviceaccount/token".into()];
            run(w, None).workloads[0].verdict
        };
        let attack = Verdict::SuspiciousProcess;
        let agent = "/usr/bin/cilium-agent";
        let cilium = "kube-system/cilium/cilium-agent";
        assert_eq!(judged(cilium, agent), Verdict::Normal);
        assert_eq!(
            judged("kube-system/aws-node/x", "/app/agent"),
            Verdict::Normal
        );
        assert_eq!(judged("shop/cilium/cilium-agent", agent), attack);
        assert_eq!(judged("kube-system/cilium-like/x", agent), attack);
        assert_eq!(judged(cilium, "/tmp/cilium-agent"), attack);
        assert_eq!(judged(cilium, "/memfd:x (deleted)"), attack);
    }

    #[test]
    fn unknown_program_loading_ebpf_is_an_attack() {
        let base = run(workload(10.0, &[("a", 50)]), None);
        let mut w = workload(10.0, &[("a", 50)]);
        let p = Process {
            exe: "/usr/bin/rk".into(),
            bpf_loads: 2,
            ..Default::default()
        };
        w.processes.insert(9, p);
        assert_eq!(
            run(w, Some(&base)).workloads[0].verdict,
            Verdict::SuspiciousProcess
        );
    }

    #[test]
    fn one_weak_signal_never_raises_the_alarm() {
        let base = run(workload(10.0, &[("a", 50)]), None);
        let mut w = workload(10.0, &[("a", 50)]);
        w.processes
            .get_mut(&7)
            .unwrap()
            .connects
            .insert(("198.51.100.7".into(), 443, 0), 1);
        let r = run(w, Some(&base));
        assert_eq!(r.workloads[0].verdict, Verdict::Normal);
        assert_eq!(r.workloads[0].risks[0].score, 10);
        assert!(r.workloads[0].explanation.contains("weak signal"));
    }

    fn with(mut w: Workload, change: impl FnOnce(&mut Process)) -> Workload {
        change(w.processes.get_mut(&7).unwrap());
        w
    }

    #[test]
    fn a_crawler_with_many_new_destinations_is_not_an_attacker() {
        let base = run(workload(10.0, &[("a", 50)]), None);
        let w = with(workload(10.0, &[("a", 50)]), |p| {
            p.connects = (1..=50)
                .map(|i| ((format!("198.51.100.{i}"), 443, 0), 1))
                .collect();
        });
        let r = run(w, Some(&base));
        assert_eq!(r.workloads[0].verdict, Verdict::Normal);
        assert_eq!(r.workloads[0].risks[0].score, 10);
    }

    #[test]
    fn habits_are_forgiven_to_the_program_that_has_them_only() {
        let habit = |p: &mut Process| {
            p.sensitive = vec!["/var/run/secrets/kubernetes.io/serviceaccount/token".into()];
            p.connects = BTreeMap::from([(("169.254.169.254".into(), 80, 1), 1)]);
            p.bpf_loads = 1;
        };
        let base = run(with(workload(10.0, &[("a", 50)]), habit), None);
        let same = run(with(workload(10.0, &[("a", 50)]), habit), Some(&base));
        assert!(same.workloads[0].risks.is_empty());

        let mut w = workload(10.0, &[("a", 50)]);
        let mut thief = Process {
            exe: "/usr/bin/curl".into(),
            ..Default::default()
        };
        habit(&mut thief);
        w.processes.insert(9, thief);
        let r = run(w, Some(&base));
        assert_eq!(r.workloads[0].verdict, Verdict::SuspiciousProcess);
        assert_eq!(r.workloads[0].risks[0].pid, 9);
    }

    #[test]
    fn traffic_that_gets_a_price_later_did_not_get_more_expensive() {
        let sent = |class: u16, unsettled: bool| {
            let mut w = workload(20.0, &[("f", 100)]);
            w.traffic.insert(class, (1 << 30, 0));
            w.unsettled = unsettled;
            w
        };
        let unknown = cfg().unknown_zone();
        let mut b = crate::baseline::Baseline::default();
        // Two windows before its node was known, then two with a price.
        for w in [
            sent(unknown, true),
            sent(unknown, true),
            sent(1, false),
            sent(1, false),
        ] {
            b.observe(&run(w, None), 2, 0);
        }
        let known = b.known(2);
        let r = analyze(&cfg(), &win(), &[sent(1, false)], &known);
        let w = &r.workloads[0];
        assert!(w.net_usd_month > 100.0);
        assert_eq!(w.verdict, Verdict::Normal, "{}", w.explanation);
        // And the window in which it happens accuses nobody either.
        let r = analyze(&cfg(), &win(), &[sent(1, true)], &known);
        assert!(r.workloads[0].explanation.contains("just discovered"));
    }

    #[test]
    fn unknown_zone_traffic_is_reported_but_never_priced() {
        let mut w = workload(10.0, &[("a", 50)]);
        let unknown = cfg().unknown_zone();
        w.traffic.insert(unknown, (5 << 30, 1 << 30));
        let r = run(w, None);
        assert_eq!(r.net_usd_month, 0.0);
        assert_eq!(r.quality.unpriced_bytes, 6 << 30);
        assert_eq!(r.workloads[0].traffic[0].class, UNKNOWN);
    }

    fn at_level(level: Level, w: Workload, base: &Report) -> WorkloadReport {
        let mut win = win();
        win.quality.overhead.level = level;
        analyze(&cfg(), &win, &[w], &crate::baseline::known(base))
            .workloads
            .remove(0)
    }

    #[test]
    fn estimated_or_paused_traffic_never_raises_a_cost_alarm() {
        let base = run(workload(10.0, &[("a", 50)]), None);
        for level in [Level::EstimatedNetwork, Level::NetworkPaused] {
            let mut w = workload(10.0, &[("a", 50)]);
            w.traffic.insert(1, (50 << 30, 0));
            let r = at_level(level, w, &base);
            assert_eq!(r.verdict, Verdict::Normal);
            assert!(r.explanation.contains("traffic not compared"));
        }
    }

    #[test]
    fn an_inexact_baseline_is_not_used_to_accuse_traffic() {
        let mut base = run(workload(10.0, &[("a", 50)]), None);
        base.workloads[0].traffic_exact = false;
        let mut w = workload(10.0, &[("a", 50)]);
        w.traffic.insert(1, (50 << 30, 0));
        assert_eq!(at_level(Level::Full, w, &base).verdict, Verdict::Normal);
    }

    #[test]
    fn a_code_bug_is_still_found_while_the_network_is_paused() {
        let mut heavy = workload(10.0, &[("a", 50)]);
        heavy.traffic.insert(1, (50 << 30, 0));
        let base = run(heavy, None);
        let r = at_level(Level::NetworkPaused, workload(40.0, &[("a", 200)]), &base);
        assert_eq!(r.verdict, Verdict::CodeRegression);
        assert!(r.explanation.starts_with("a explains"), "{}", r.explanation);
    }

    #[test]
    fn missing_or_negative_prices_are_rejected() {
        assert!(Config::parse("[node]\nhourly_usd=0.1\nlabel='x'").is_err());
        assert!(Config::parse(
            "[node]\nhourly_usd=-1.0\nlabel='x'\n[internet]\ntx_usd_per_gb=0.0\nrx_usd_per_gb=0.0"
        )
        .is_err());
    }
}
