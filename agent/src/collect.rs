// SPDX-License-Identifier: Apache-2.0
//! Turns drained kernel counters into per-workload facts, one window at a time.
//!
//! Container CPU comes from the kernel's own accounting (cgroup cpu.stat), so it
//! is exact. Samples only decide how that exact total splits between functions.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use anyhow::Result;

use crate::{
    cgroup_path::parse_cgroup_path,
    config::{Config, LOOPBACK},
    k8s::Cluster,
    net::address,
    probes::{cgroup_root, Probes, SignalKind},
    symbols::{Function, Symbols},
};

/// `weight` compensates for skipped samples; `seen` is what the error depends on.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hits {
    pub weight: u64,
    pub seen: u64,
}

impl Hits {
    fn add(&mut self, seen: u64, one_in: u32) {
        self.seen += seen;
        self.weight += seen * u64::from(one_in);
    }
}

#[derive(Default, Debug, Clone)]
pub struct Process {
    pub exe: String,
    /// Started during this window.
    pub fresh: bool,
    pub samples: u64,
    pub functions: HashMap<Function, Hits>,
    pub sensitive: Vec<String>,
    pub bpf_loads: u64,
    /// (address, port, class) -> attempts
    pub connects: BTreeMap<(String, u16, u16), u64>,
}

#[derive(Default, Debug, Clone)]
pub struct Workload {
    pub name: String,
    pub pods: BTreeSet<String>,
    pub cpu_seconds: f64,
    pub samples: u64,
    pub processes: BTreeMap<u32, Process>,
    /// class -> (tx, rx) bytes
    pub traffic: BTreeMap<u16, (u64, u64)>,
    /// Sampled detail: one stack per 64 KiB, weighted by the bytes it stands for.
    pub traffic_by_function: HashMap<(u16, Function), Hits>,
    pub traffic_by_peer: HashMap<(u16, String), u64>,
}

/// What a process has done since it started. Outlives the window: a stolen token
/// stays stolen in the next report.
#[derive(Default, Clone)]
struct Evidence {
    cgroup: u64,
    exe: String,
    fresh: bool,
    sensitive: Vec<String>,
    bpf_loads: u64,
    connects: BTreeMap<(String, u16, u16), u64>,
}

pub struct Collector {
    cgroups: HashMap<u64, PathBuf>,
    cpu_last: HashMap<u64, u64>,
    window: HashMap<u64, Workload>,
    evidence: HashMap<u32, Evidence>,
    symbols: Symbols,
    cluster: Option<Cluster>,
}

/// A pod's own cgroup, outside its containers: the container runtime's helpers.
pub const POD_RUNTIME: &str = "(pod)";

impl Collector {
    pub fn new(cluster: Option<Cluster>, java_names: bool) -> Self {
        let mut c = Self {
            cgroups: HashMap::new(),
            cpu_last: HashMap::new(),
            window: HashMap::new(),
            evidence: HashMap::new(),
            symbols: Symbols::new(java_names),
            cluster,
        };
        c.scan_cgroups();
        // Usage before our start is not ours to report. A cgroup that appears
        // later has no entry here, so all of its usage counts.
        for (id, path) in &c.cgroups {
            c.cpu_last.insert(*id, usage_usec(path).unwrap_or(0));
        }
        c
    }

    fn scan_cgroups(&mut self) {
        fn walk(dir: &Path, out: &mut HashMap<u64, PathBuf>) {
            if let Ok(m) = fs::metadata(dir) {
                out.insert(m.ino(), dir.to_path_buf());
            }
            for e in fs::read_dir(dir).into_iter().flatten().flatten() {
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    walk(&e.path(), out);
                }
            }
        }
        let mut found = HashMap::new();
        walk(cgroup_root(), &mut found);
        // Keep names of cgroups that vanished during this window.
        self.cgroups.retain(|id, _| self.window.contains_key(id));
        self.cgroups.extend(found);
    }

    fn evidence(&mut self, tgid: u32, cgroup: u64) -> &mut Evidence {
        self.evidence.entry(tgid).or_insert_with(|| Evidence {
            cgroup,
            exe: exe_of(tgid),
            ..Default::default()
        })
    }

    /// Rare events. Called often, so short-lived processes are still identifiable.
    pub fn on_signals(&mut self, probes: &mut Probes) {
        for s in probes.poll_signals() {
            if s.tgid == std::process::id() {
                continue;
            }
            match s.kind {
                SignalKind::Exec => {
                    self.symbols.forget(s.tgid); // same pid, new image
                    let mut exe = exe_of(s.tgid);
                    if exe.is_empty() {
                        exe = s.path;
                    }
                    // Container runtimes join the target cgroup before exec, so
                    // this is where the program belongs. A new image also starts
                    // with a clean record.
                    let fresh = Evidence {
                        cgroup: s.cgroup,
                        exe,
                        fresh: true,
                        ..Default::default()
                    };
                    self.evidence.insert(s.tgid, fresh);
                }
                SignalKind::SensitiveOpen => {
                    let e = self.evidence(s.tgid, s.cgroup);
                    if !e.sensitive.contains(&s.path) {
                        e.sensitive.push(s.path);
                    }
                }
                SignalKind::BpfLoad => self.evidence(s.tgid, s.cgroup).bpf_loads += 1,
            }
        }
    }

    /// Takes one closed epoch out of the kernel.
    pub fn flush(&mut self, probes: &mut Probes, cfg: &Config) -> Result<()> {
        self.on_signals(probes);
        self.symbols.new_round();
        // Both are constant within an epoch.
        let one_in = probes.knobs().cpu_one_in;
        let stack_every = u64::from(probes.knobs().stack_every.max(1));
        let d = probes.drain()?;
        let empty = Vec::new();

        for (key, n) in &d.cpu {
            let exe = self.evidence(key.tgid, key.cgroup).exe.clone();
            let f = if key.ustack < 0 {
                Function::group("kernel")
            } else {
                let stack = d.stacks.get(&key.ustack).unwrap_or(&empty);
                self.symbols.owner(key.tgid, &exe, stack)
            };
            let w = self.window.entry(key.cgroup).or_default();
            w.samples += n * u64::from(one_in);
            let p = w.processes.entry(key.tgid).or_default();
            p.samples += n * u64::from(one_in);
            p.functions.entry(f).or_default().add(*n, one_in);
        }
        for (key, v) in &d.net {
            let w = self.window.entry(key.cgroup).or_default();
            let t = w.traffic.entry(key.class_id).or_default();
            t.0 += v.tx;
            t.1 += v.rx;
        }
        for (key, bytes) in &d.flows {
            let exe = self.evidence(key.tgid, key.cgroup).exe.clone();
            let mut stack = d.stacks.get(&key.ustack).unwrap_or(&empty).clone();
            if key.caller != 0 && self.symbols.is_app(key.tgid, &exe, key.caller) {
                stack.insert(1.min(stack.len()), key.caller);
            }
            let f = self.symbols.owner(key.tgid, &exe, &stack);
            let peer = match key.peer_port {
                0 => address(&key.peer).to_string(),
                p => std::net::SocketAddr::new(address(&key.peer), p).to_string(),
            };
            let w = self.window.entry(key.cgroup).or_default();
            let h = w.traffic_by_function.entry((key.class_id, f)).or_default();
            h.weight += bytes;
            h.seen += bytes.div_ceil(stack_every);
            *w.traffic_by_peer.entry((key.class_id, peer)).or_default() += bytes;
        }
        let loopback = cfg.class_id(LOOPBACK);
        for (key, n) in &d.conns {
            if Some(key.class_id) != loopback {
                let peer = (address(&key.peer).to_string(), key.peer_port, key.class_id);
                *self
                    .evidence(key.tgid, key.cgroup)
                    .connects
                    .entry(peer)
                    .or_default() += n;
            }
        }
        self.scan_cgroups();
        self.account_cpu();
        Ok(())
    }

    /// cpu.stat is hierarchical: subtract children so nothing counts twice.
    fn account_cpu(&mut self) {
        let mut spent: HashMap<&Path, u64> = HashMap::new();
        let mut now = HashMap::new();
        for (id, path) in &self.cgroups {
            if let Some(total) = usage_usec(path) {
                let before = self.cpu_last.get(id).copied().unwrap_or(0);
                spent.insert(path, total.saturating_sub(before));
                now.insert(*id, total);
            }
        }
        let mut children: HashMap<&Path, u64> = HashMap::new();
        for (path, usec) in &spent {
            if let Some(parent) = path.parent() {
                *children.entry(parent).or_default() += usec;
            }
        }
        for (id, path) in &self.cgroups {
            let own = spent.get(path.as_path()).map_or(0, |s| {
                s.saturating_sub(children.get(path.as_path()).copied().unwrap_or(0))
            });
            if own > 0 {
                self.window.entry(*id).or_default().cpu_seconds += own as f64 / 1e6;
            }
        }
        self.cpu_last = now;
    }

    /// Closes the window: names the workloads, attaches evidence, merges replicas.
    pub fn take_window(&mut self, cfg: &Config) -> Vec<Workload> {
        self.read_open_sockets(cfg);
        for (pid, e) in &mut self.evidence {
            // A process is judged once, in the workload its program belongs to.
            // CPU burnt elsewhere before it moved there is still billed there.
            let w = self.window.entry(e.cgroup).or_default();
            let p = w.processes.entry(*pid).or_default();
            p.exe.clone_from(&e.exe);
            p.fresh = std::mem::take(&mut e.fresh);
            p.sensitive.clone_from(&e.sensitive);
            p.bpf_loads = e.bpf_loads;
            p.connects.clone_from(&e.connects);
        }
        if let Some(c) = &mut self.cluster {
            c.refresh(false);
        }
        let mut merged: BTreeMap<String, Workload> = BTreeMap::new();
        for (id, w) in std::mem::take(&mut self.window) {
            let (name, pod) = self.name(id);
            let m = merged.entry(name.clone()).or_insert_with(|| Workload {
                name,
                ..Default::default()
            });
            m.pods.extend(pod);
            merge(m, w);
        }
        self.evidence
            .retain(|pid, _| Path::new(&format!("/proc/{pid}")).exists());
        let alive = &self.evidence;
        self.symbols.retain(|pid| alive.contains_key(&pid));
        merged.into_values().collect()
    }

    fn name(&mut self, cgroup: u64) -> (String, Option<String>) {
        let Some(path) = self.cgroups.get(&cgroup) else {
            return (format!("cgroup:{cgroup}"), None);
        };
        let Some(p) = parse_cgroup_path(&path.to_string_lossy()) else {
            let rel = path.strip_prefix(cgroup_root()).unwrap_or(path);
            let host = rel.as_os_str().is_empty();
            return (
                if host {
                    "(host)".into()
                } else {
                    rel.to_string_lossy().into_owned()
                },
                None,
            );
        };
        let id = p.container_id.unwrap_or_default();
        match self.cluster.as_mut().and_then(|c| c.find(&p.pod_uid, &id)) {
            Some((pod, container)) => {
                let part = container.unwrap_or(POD_RUNTIME);
                (
                    format!("{}/{}/{part}", pod.namespace, pod.owner),
                    Some(format!("{}/{}", pod.namespace, pod.name)),
                )
            }
            None => {
                let short = |s: &str| s.chars().take(12).collect::<String>();
                (
                    format!("pod {}/{}", short(&p.pod_uid), short(&id)),
                    Some(p.pod_uid),
                )
            }
        }
    }

    /// An attacker may have dialled out before this agent started. For programs
    /// running from memory or a writable directory, read their live sockets.
    fn read_open_sockets(&mut self, cfg: &Config) {
        for (pid, e) in &mut self.evidence {
            let odd = e.exe.starts_with("/memfd:")
                || e.exe.ends_with(" (deleted)")
                || cfg.risk.writable_dirs.iter().any(|d| e.exe.starts_with(d));
            if !odd {
                continue;
            }
            for (addr, port) in open_peers(*pid) {
                let known = e
                    .connects
                    .keys()
                    .any(|(a, q, _)| *a == addr.to_string() && *q == port);
                if !known && !addr.is_loopback() {
                    e.connects
                        .insert((addr.to_string(), port, cfg.class_of(addr)), 1);
                }
            }
        }
    }

    pub fn cluster(&mut self) -> Option<&mut Cluster> {
        self.cluster.as_mut()
    }

    pub fn cluster_status(&self) -> Option<&str> {
        self.cluster.as_ref().map(|c| c.status.as_str())
    }
}

fn merge(into: &mut Workload, w: Workload) {
    into.cpu_seconds += w.cpu_seconds;
    into.samples += w.samples;
    into.processes.extend(w.processes); // pids are unique on a node
    for (c, (tx, rx)) in w.traffic {
        let t = into.traffic.entry(c).or_default();
        t.0 += tx;
        t.1 += rx;
    }
    for (k, n) in w.traffic_by_function {
        let h = into.traffic_by_function.entry(k).or_default();
        h.weight += n.weight;
        h.seen += n.seen;
    }
    for (k, n) in w.traffic_by_peer {
        *into.traffic_by_peer.entry(k).or_default() += n;
    }
}

/// Established IPv4 peers of one process, from its own /proc view.
fn open_peers(pid: u32) -> Vec<(IpAddr, u16)> {
    let inodes: HashSet<String> = fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| fs::read_link(e.path()).ok())
        .filter_map(|l| {
            let l = l.to_string_lossy().into_owned();
            Some(l.strip_prefix("socket:[")?.strip_suffix(']')?.to_string())
        })
        .collect();
    let table = fs::read_to_string(format!("/proc/{pid}/net/tcp")).unwrap_or_default();
    table
        .lines()
        .skip(1)
        .filter_map(|l| parse_tcp_line(l, &inodes))
        .collect()
}

fn parse_tcp_line(line: &str, inodes: &HashSet<String>) -> Option<(IpAddr, u16)> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.get(3) != Some(&"01") || !inodes.contains(*f.get(9)?) {
        return None;
    }
    let (ip, port) = f.get(2)?.split_once(':')?;
    let ip = u32::from_str_radix(ip, 16).ok()?.to_ne_bytes();
    Some((
        Ipv4Addr::from(ip).into(),
        u16::from_str_radix(port, 16).ok()?,
    ))
}

fn usage_usec(cgroup: &Path) -> Option<u64> {
    fs::read_to_string(cgroup.join("cpu.stat"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("usage_usec "))?
        .trim()
        .parse()
        .ok()
}

fn exe_of(tgid: u32) -> String {
    fs::read_link(format!("/proc/{tgid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config::parse(
            "[node]\nhourly_usd=0.1\nlabel='x'\n[internet]\ntx_usd_per_gb=0.09\nrx_usd_per_gb=0.0",
        )
        .unwrap()
    }

    #[test]
    fn a_moved_process_is_judged_once_and_billed_twice() {
        let mut c = Collector::new(None, true);
        let (host, pod) = (u64::MAX, u64::MAX - 1);
        let me = std::process::id();
        let p = Process {
            samples: 3,
            ..Default::default()
        };
        for id in [host, pod] {
            let w = Workload {
                samples: 3,
                processes: BTreeMap::from([(me, p.clone())]),
                ..Default::default()
            };
            c.window.insert(id, w);
        }
        c.evidence.insert(
            me,
            Evidence {
                cgroup: pod,
                exe: "/tmp/x".into(),
                ..Default::default()
            },
        );
        let ws = c.take_window(&cfg());
        let get = |id: u64| {
            &ws.iter()
                .find(|w| w.name == format!("cgroup:{id}"))
                .unwrap()
                .processes[&me]
        };
        assert_eq!(get(pod).exe, "/tmp/x");
        assert!(get(host).exe.is_empty());
        assert_eq!(get(host).samples, 3, "its CPU must still be billed");
    }

    #[test]
    fn evidence_survives_the_window_but_freshness_does_not() {
        let mut c = Collector::new(None, true);
        let me = std::process::id();
        let e = Evidence {
            cgroup: 1,
            fresh: true,
            sensitive: vec!["/etc/shadow".into()],
            ..Default::default()
        };
        c.evidence.insert(me, e);
        for fresh in [true, false] {
            let ws = c.take_window(&cfg());
            let p = ws.iter().find_map(|w| w.processes.get(&me)).unwrap();
            assert_eq!(p.fresh, fresh);
            assert_eq!(p.sensitive, ["/etc/shadow"]);
        }
    }

    #[test]
    fn replicas_of_one_workload_add_up() {
        let mut a = Workload {
            cpu_seconds: 1.0,
            traffic: BTreeMap::from([(1, (10, 1))]),
            ..Default::default()
        };
        merge(
            &mut a,
            Workload {
                cpu_seconds: 2.0,
                traffic: BTreeMap::from([(1, (5, 0)), (2, (7, 0))]),
                ..Default::default()
            },
        );
        assert_eq!(a.cpu_seconds, 3.0);
        assert_eq!(a.traffic, BTreeMap::from([(1, (15, 1)), (2, (7, 0))]));
    }

    #[test]
    fn reads_established_peers_of_own_sockets_only() {
        let line = "   1: 0500000A:C350 3271CB3B:0D05 01 00000000:00000000 00:00000000 00000000     0        0 4242 1 0 20 4 30 10 -1";
        let mine = ["4242".to_string()].into();
        let (ip, port) = parse_tcp_line(line, &mine).unwrap();
        assert_eq!((ip.to_string().as_str(), port), ("59.203.113.50", 3333));
        assert!(parse_tcp_line(line, &["1".to_string()].into()).is_none());
        assert!(parse_tcp_line(&line.replace(" 01 ", " 0A "), &mine).is_none());
    }
}
