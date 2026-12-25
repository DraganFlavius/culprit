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
    time::Instant,
};

use anyhow::Result;
use culprit_abi as abi;

use crate::{
    cgroup_path::parse_cgroup_path,
    config::{Config, INTERNET, LOOPBACK},
    k8s::Cluster,
    net::address,
    probes::{cgroup_root, Probes, SignalKind},
    symbols::{native::is_ours, Function, Registers, Snapshot, Symbols},
};

pub const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

/// `weight` compensates for skipped samples; `seen` is what the error depends on.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hits {
    pub weight: u64,
    pub seen: u64,
}

impl Hits {
    fn add(&mut self, weight: u64) {
        self.seen += 1;
        self.weight += weight;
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
    /// Average over the window, without file cache the kernel can take back.
    pub memory_gib: f64,
    pub samples: u64,
    pub processes: BTreeMap<u32, Process>,
    /// class -> (tx, rx) bytes
    pub traffic: BTreeMap<u16, (u64, u64)>,
    /// Sampled detail: one stack per 64 KiB, weighted by the bytes it stands for.
    pub traffic_by_function: HashMap<(u16, Function), Hits>,
    pub traffic_by_peer: HashMap<(u16, String), u64>,
    /// Some of it had no price only because its destination had not been looked up.
    pub unsettled: bool,
}

/// Internet destinations remembered of one process, and of one workload. Whoever has
/// more talks to everybody, a proxy for example, and a new one says nothing.
pub const MANY_PEERS: usize = 256;

/// What a process has done since it started. Outlives the window: a stolen token
/// stays stolen in the next report.
#[derive(Default, Clone)]
struct Evidence {
    cgroup: u64,
    exe: String,
    /// The system does not let us look at this process.
    hidden: bool,
    fresh: bool,
    sensitive: Vec<String>,
    bpf_loads: u64,
    connects: BTreeMap<(String, u16, u16), u64>,
}

impl Evidence {
    /// Keeps what a judgement can rest on: the cloud's metadata service and the
    /// internet. Peers in the cluster change with every rollout, and a process that
    /// runs for months has seen them all.
    fn connected(&mut self, cfg: &Config, ip: IpAddr, port: u16, class: u16, times: u64) {
        let address = ip.to_string();
        let telling = cfg.risk.metadata_addrs.contains(&address)
            || class == INTERNET && cfg.risk.mining_ports.contains(&port);
        let peer = (address, port, class);
        if let Some(n) = self.connects.get_mut(&peer) {
            *n += times;
        } else if telling && self.connects.len() < 2 * MANY_PEERS
            || class == INTERNET && self.connects.len() < MANY_PEERS
        {
            self.connects.insert(peer, times);
        }
    }
}

pub struct Collector {
    /// Those that are there now.
    cgroups: HashMap<u64, PathBuf>,
    /// And those that ended in this window, for their names.
    seen: HashMap<u64, PathBuf>,
    /// What each cgroup had used, and how many readings ago it was last there.
    cpu_last: HashMap<u64, (u64, u8)>,
    cpu_at: Instant,
    memory_at: Instant,
    memory_seconds: f64,
    window: HashMap<u64, Workload>,
    evidence: HashMap<u32, Evidence>,
    symbols: Symbols,
    cluster: Option<Cluster>,
    /// The cgroup of this process.
    home: Option<u64>,
}

/// A pod's own cgroup, outside its containers: the container runtime's helpers.
const POD_RUNTIME: &str = "(pod)";
/// Readings for which a cgroup that is not there is still remembered.
const OVERLOOKED: u8 = 10;
/// Kernel threads, and whatever else is in no service and no container.
const HOST: &str = "(host)";
/// What pods used between our last reading and their end. Only the cgroup above them
/// still knows it.
const ENDED: &str = "(ended pods)";

/// Whether a workload is part of the machine, not somebody's application: it gets
/// busy with every container that starts, or with what a person who is logged in
/// types, and nobody can roll it back. A slice has no process of its own: what it used
/// itself is from services that have ended.
pub fn is_system(workload: &str) -> bool {
    matches!(workload, HOST | ENDED)
        || workload.ends_with(".slice")
        || starts_containers(workload)
        || is_login(workload)
}

/// `user.slice/user-1000.slice/session-8.scope`. Services of a user are not meant:
/// rootless containers run there.
fn is_login(workload: &str) -> bool {
    let last = workload.rsplit('/').next().unwrap_or(workload);
    workload.starts_with("user.slice/") && last.starts_with("session-") && last.ends_with(".scope")
}

/// The name of a cgroup that belongs to no pod, by its path.
fn outside_pods(path: &str) -> String {
    let of_pods = |part: &str| part == "kubepods" || part.ends_with("kubepods.slice");
    match path {
        "" => HOST.into(),
        _ if path.split('/').any(of_pods) => ENDED.into(),
        _ => path.into(),
    }
}

pub fn starts_containers(workload: &str) -> bool {
    const SERVICES: [&str; 13] = [
        "containerd",
        "docker",
        "crio",
        "cri-docker",
        "kubelet",
        "k3s",
        "k3s-agent",
        "rke2-server",
        "rke2-agent",
        "k0sworker",
        "k0scontroller",
        "snap.microk8s.daemon-containerd",
        "snap.microk8s.daemon-kubelite",
    ];
    // Talos has no systemd.
    if matches!(workload, "podruntime/runtime" | "podruntime/kubelet") {
        return true;
    }
    let last = workload.rsplit('/').next().unwrap_or(workload);
    let service = |s: &str| SERVICES.contains(&s) && !workload.starts_with("kubepods");
    last == POD_RUNTIME || last.strip_suffix(".service").is_some_and(service)
}

/// Whether a workload connects the pods of a node. Loading eBPF, talking to the
/// API and asking the cloud for addresses is its job, and it does so whenever a
/// node or a pod starts. The namespace belongs to whoever runs the cluster.
pub fn connects_pods(workload: &str) -> bool {
    const PLUGINS: [&str; 9] = [
        "kube-system/cilium/",
        "cilium/cilium/",
        "kube-system/anetd/", // GKE Dataplane V2
        "kube-system/aws-node/",
        "kube-system/calico-node/",
        "calico-system/calico-node/",
        "kube-system/antrea-agent/",
        "openshift-ovn-kubernetes/ovnkube-node/",
        "kube-system/kube-proxy/",
    ];
    PLUGINS.iter().any(|p| workload.starts_with(p))
}

impl Collector {
    pub fn new(cluster: Option<Cluster>, java_names: bool) -> Self {
        let mut c = Self {
            cgroups: HashMap::new(),
            seen: HashMap::new(),
            cpu_last: HashMap::new(),
            cpu_at: Instant::now(),
            memory_at: Instant::now(),
            memory_seconds: 0.0,
            window: HashMap::new(),
            evidence: HashMap::new(),
            symbols: Symbols::new(java_names),
            cluster,
            home: None,
        };
        c.scan_cgroups();
        c.home = home(&c.cgroups, std::process::id());
        // Usage before our start is not ours to report. A cgroup that appears
        // later has no entry here, so all of its usage counts.
        for (id, path) in &c.cgroups {
            c.cpu_last.insert(*id, (usage_usec(path).unwrap_or(0), 0));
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
        self.seen.retain(|id, _| self.window.contains_key(id));
        self.seen.extend(found.clone());
        self.cgroups = found;
    }

    /// When the CPU counters were read last: a window ends there.
    pub fn read_at(&self) -> Instant {
        self.cpu_at
    }

    fn evidence(&mut self, tgid: u32, cgroup: u64) -> &mut Evidence {
        self.evidence.entry(tgid).or_insert_with(|| {
            let (exe, hidden) = exe_of(tgid);
            Evidence {
                cgroup,
                exe,
                hidden,
                ..Default::default()
            }
        })
    }

    /// Processes that did something and that AppArmor or SELinux keeps from us.
    pub fn hidden(&self) -> usize {
        self.evidence.values().filter(|e| e.hidden).count()
    }

    /// Takes in events and samples. Called often, so short-lived processes are
    /// still there to be identified.
    pub fn poll(&mut self, probes: &mut Probes) {
        for s in probes.poll_signals() {
            if is_ours(s.tgid) {
                continue;
            }
            match s.kind {
                SignalKind::Exec => {
                    self.symbols.forget(s.tgid); // same pid, new image
                    let (mut exe, hidden) = exe_of(s.tgid);
                    if exe.is_empty() {
                        exe = s.path;
                    }
                    // Container runtimes join the target cgroup before exec, so
                    // this is where the program belongs. A new image also starts
                    // with a clean record.
                    let fresh = Evidence {
                        cgroup: s.cgroup,
                        exe,
                        hidden,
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
        let mut deeper = HashMap::new();
        probes.poll_samples(|head, calls, stack| {
            if let Some(at) = self.sample(head, calls, stack) {
                deeper.insert(head.tgid, at);
            }
        });
        for (tgid, at) in deeper {
            probes.look_deeper(tgid, at);
        }
    }

    /// Returns where another piece of the stack would have led to the owner.
    fn sample(&mut self, s: &abi::SampleHead, calls: &[u64], stack: [&[u8]; 2]) -> Option<u32> {
        let ours = is_ours(s.tgid);
        // The helper is part of the agent.
        let tgid = if ours { std::process::id() } else { s.tgid };
        let mut deeper = None;
        let from = s.sp.wrapping_sub(abi::SAMPLE_BELOW.into());
        let f = if calls.is_empty() && stack[0].is_empty() {
            Function::group("kernel")
        } else if ours {
            Function::group("culprit") // no report shows what we do
        } else {
            let exe = self.evidence(tgid, s.cgroup).exe.clone();
            let thread = s.thread.split(|c| *c == 0).next();
            let seen = Snapshot {
                registers: Registers {
                    ip: s.ip,
                    sp: s.sp,
                    fp: s.fp,
                    lr: s.lr,
                },
                stack: [
                    (from, stack[0]),
                    (from.wrapping_add(s.more_at.into()), stack[1]),
                ],
                chain: calls,
                thread: thread
                    .and_then(|t| std::str::from_utf8(t).ok())
                    .unwrap_or(""),
                ..Default::default()
            };
            let owner = self.symbols.owner(tgid, &exe, &seen);
            deeper = owner.missed.and_then(|at| {
                let at = u32::try_from(at.checked_sub(from)?).ok()?;
                // Right behind the first piece if that covers it, so that several
                // paths through one process agree; else from its page on.
                let near = abi::SAMPLE_STACK + abi::SAMPLE_MORE - 1024;
                let at = if at < near {
                    abi::SAMPLE_STACK
                } else {
                    at & !4095
                };
                (at != s.more_at).then_some(at)
            });
            owner.function
        };
        if ours {
            self.home = Some(s.cgroup);
        }
        let w = self.window.entry(s.cgroup).or_default();
        if s.kind == abi::SAMPLE_CPU {
            w.samples += s.weight;
            let p = w.processes.entry(tgid).or_default();
            p.samples += s.weight;
            p.functions.entry(f).or_default().add(s.weight);
            return deeper;
        }
        let peer = match s.peer_port {
            0 => address(&s.peer).to_string(),
            p => std::net::SocketAddr::new(address(&s.peer), p).to_string(),
        };
        let h = w.traffic_by_function.entry((s.class_id, f)).or_default();
        h.add(s.weight);
        *w.traffic_by_peer.entry((s.class_id, peer)).or_default() += s.weight;
        deeper
    }

    /// Takes one closed epoch out of the kernel.
    pub fn flush(&mut self, probes: &mut Probes, cfg: &Config) -> Result<()> {
        self.poll(probes);
        self.symbols.new_round();
        let d = probes.drain()?;

        for (key, v) in &d.net {
            let w = self.window.entry(key.cgroup).or_default();
            let t = w.traffic.entry(key.class_id).or_default();
            t.0 += v.tx;
            t.1 += v.rx;
        }
        let loopback = cfg.class_id(LOOPBACK);
        for (key, n) in &d.conns {
            if Some(key.class_id) != loopback {
                let e = self.evidence(key.tgid, key.cgroup);
                e.connected(cfg, address(&key.peer), key.peer_port, key.class_id, *n);
            }
        }
        self.scan_cgroups();
        self.account_cpu();
        if cfg.node.memory_usd_per_gib_hour > 0.0 {
            self.account_memory();
        }
        Ok(())
    }

    fn account_cpu(&mut self) {
        let mut spent: HashMap<&Path, u64> = HashMap::new();
        self.cpu_at = Instant::now();
        // One that is missing may only have been overlooked. Forgotten at once, it
        // would come back with all that it ever used as the bill of one window.
        self.cpu_last.retain(|_, (_, missing)| {
            *missing += 1;
            *missing <= OVERLOOKED
        });
        for (id, path) in &self.cgroups {
            let before = self.cpu_last.get(id).map_or(0, |(usec, _)| *usec);
            // Unreadable this time: what it uses is counted at the next one.
            let total = usage_usec(path).unwrap_or(before);
            spent.insert(path, total.saturating_sub(before));
            self.cpu_last.insert(*id, (total, 0));
        }
        for (id, usec) in own(&self.cgroups, &spent) {
            self.window.entry(id).or_default().cpu_seconds += usec as f64 / 1e6;
        }
    }

    /// Looks at every visit and weighs by the time since the last one, so what came
    /// or went in between counts for as long as it was there.
    fn account_memory(&mut self) {
        let seconds = self.memory_at.elapsed().as_secs_f64();
        self.memory_at = Instant::now();
        self.memory_seconds += seconds;
        let used: HashMap<&Path, u64> = self
            .cgroups
            .values()
            .filter_map(|p| Some((p.as_path(), working_set(p)?)))
            .collect();
        for (id, bytes) in own(&self.cgroups, &used) {
            // GiB-seconds until the window closes.
            self.window.entry(id).or_default().memory_gib += bytes as f64 / GIB * seconds;
        }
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
        // Our own share is taken out of the workload that we are found in. We use so
        // little that in some windows no sample hits us.
        if let Some(w) = self.home.and_then(|id| self.window.get_mut(&id)) {
            w.processes.entry(std::process::id()).or_default();
        }
        if let Some(c) = &mut self.cluster {
            c.refresh(false);
        }
        let mut merged: BTreeMap<String, Workload> = BTreeMap::new();
        let seconds = std::mem::take(&mut self.memory_seconds).max(f64::MIN_POSITIVE);
        for (id, mut w) in std::mem::take(&mut self.window) {
            w.memory_gib /= seconds;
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
        let Some(path) = self.seen.get(&cgroup) else {
            return (format!("cgroup:{cgroup}"), None);
        };
        let Some(p) = parse_cgroup_path(&path.to_string_lossy()) else {
            let rel = path.strip_prefix(cgroup_root()).unwrap_or(path);
            return (outside_pods(&rel.to_string_lossy()), None);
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
                    e.connected(cfg, addr, port, cfg.class_of(addr), 1);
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
    into.unsettled |= w.unsettled;
    into.cpu_seconds += w.cpu_seconds;
    into.memory_gib += w.memory_gib;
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

/// Memory a cgroup and its children really need, as the kubelet counts it: file
/// cache that was not used lately can go at any time and costs nobody anything.
fn working_set(cgroup: &Path) -> Option<u64> {
    let used: u64 = fs::read_to_string(cgroup.join("memory.current"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let stat = fs::read_to_string(cgroup.join("memory.stat")).ok()?;
    let cache = stat
        .lines()
        .find_map(|l| l.strip_prefix("inactive_file "))
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or(0);
    Some(used.saturating_sub(cache))
}

/// The cgroup that lists this process. In a container `/proc/self/cgroup` does not say.
fn home(cgroups: &HashMap<u64, PathBuf>, pid: u32) -> Option<u64> {
    let pid = pid.to_string();
    let lists = |p: &PathBuf| fs::read_to_string(p.join("cgroup.procs")).unwrap_or_default();
    let mut all = cgroups.iter();
    all.find(|(_, p)| lists(p).lines().any(|l| l == pid))
        .map(|(id, _)| *id)
}

/// Accounting in cgroups is hierarchical: takes out the children, so that nothing
/// counts twice.
fn own(cgroups: &HashMap<u64, PathBuf>, total: &HashMap<&Path, u64>) -> Vec<(u64, u64)> {
    let mut children: HashMap<&Path, u64> = HashMap::new();
    for (path, n) in total {
        if let Some(parent) = path.parent() {
            *children.entry(parent).or_default() += n;
        }
    }
    cgroups
        .iter()
        .filter_map(|(id, path)| {
            let below = children.get(path.as_path()).copied().unwrap_or(0);
            let own = total.get(path.as_path())?.saturating_sub(below);
            (own > 0).then_some((*id, own))
        })
        .collect()
}

/// The program of a process, and whether we were refused to know it. A kernel
/// thread has none and a process that is gone has none any more: no refusal.
fn exe_of(tgid: u32) -> (String, bool) {
    match fs::read_link(format!("/proc/{tgid}/exe")) {
        Ok(p) => (p.to_string_lossy().into_owned(), false),
        Err(e) => (
            String::new(),
            e.kind() == std::io::ErrorKind::PermissionDenied,
        ),
    }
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
    fn a_proxy_that_runs_for_months_does_not_fill_the_memory() {
        let mut cfg = cfg();
        cfg.learn_cidrs(vec![]);
        let ip = |n: u32| IpAddr::from(Ipv4Addr::from(0x0808_0000 + n));
        let mut e = Evidence::default();
        let pod: IpAddr = "10.0.0.7".parse().unwrap();
        e.connected(&cfg, pod, 8080, cfg.unknown_zone(), 1);
        assert!(e.connects.is_empty(), "peers in the cluster come and go");
        for n in 0..100_000 {
            e.connected(&cfg, ip(n), 443, INTERNET, 1);
        }
        assert_eq!(e.connects.len(), MANY_PEERS);
        // What tells is still seen after that.
        e.connected(&cfg, ip(200_000), 3333, INTERNET, 1);
        let metadata = "169.254.169.254".parse().unwrap();
        e.connected(&cfg, metadata, 80, cfg.unknown_zone(), 1);
        e.connected(&cfg, metadata, 80, cfg.unknown_zone(), 1);
        assert_eq!(e.connects.len(), MANY_PEERS + 2);
        assert_eq!(
            e.connects[&("169.254.169.254".into(), 80, cfg.unknown_zone())],
            2
        );
    }

    #[test]
    fn a_restarted_service_counts_once_and_a_failed_read_counts_later() {
        let dir = std::env::temp_dir().join(format!("culprit-restart-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let used = |usec: u64| fs::write(dir.join("cpu.stat"), format!("usage_usec {usec}\n"));
        let mut c = Collector::new(None, false);
        // The same path, but the second cgroup is another one than the first.
        c.seen = HashMap::from([(1, dir.clone()), (2, dir.clone())]);
        c.cgroups = HashMap::from([(2, dir.clone())]);
        c.cpu_last = HashMap::from([(1, (9_000_000, 0))]);
        used(3_000_000).unwrap();
        c.account_cpu();
        fs::remove_file(dir.join("cpu.stat")).unwrap();
        c.account_cpu();
        used(4_000_000).unwrap();
        c.account_cpu();
        // Overlooked once: what it used before is not billed again.
        let all = std::mem::take(&mut c.cgroups);
        c.account_cpu();
        c.cgroups = all;
        used(5_000_000).unwrap();
        c.account_cpu();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(c.window.len(), 1);
        assert_eq!(c.window[&2].cpu_seconds, 5.0);
        // One that is gone is not remembered for ever.
        c.cgroups.clear();
        (0..=OVERLOOKED).for_each(|_| c.account_cpu());
        assert!(c.cpu_last.is_empty());
        assert_eq!(c.name(1), c.name(2));
    }

    #[test]
    fn what_ended_pods_used_has_a_name_and_is_no_regression() {
        for path in [
            "kubepods.slice",
            "kubepods.slice/kubepods-besteffort.slice",
            "kubepods/burstable",
            "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice",
        ] {
            assert_eq!(outside_pods(path), ENDED, "{path}");
        }
        assert_eq!(outside_pods(""), HOST);
        assert_eq!(
            outside_pods("system.slice/cron.service"),
            "system.slice/cron.service"
        );
        assert!(is_system(ENDED) && is_system("system.slice"));
        assert!(!is_system("system.slice/shop.service"));
    }

    #[test]
    fn the_agent_knows_its_own_cgroup_without_a_sample() {
        let me = std::process::id();
        let dir = std::env::temp_dir().join(format!("culprit-home-{me}"));
        let (a, b) = (dir.join("a"), dir.join("b"));
        for (d, pids) in [(&a, format!("1{me}\n")), (&b, format!("1\n{me}\n"))] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join("cgroup.procs"), pids).unwrap();
        }
        let found = home(&HashMap::from([(1, a), (2, b), (3, dir.join("gone"))]), me);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(found, Some(2));

        let mut c = Collector::new(None, false);
        c.home = found;
        c.window = HashMap::from([(2, Workload::default()), (4, Workload::default())]);
        let ws = c.take_window(&cfg());
        let ours: Vec<bool> = ws.iter().map(|w| w.processes.contains_key(&me)).collect();
        assert_eq!(ours, [true, false]);
        // Nothing appears that was not there.
        assert!(c.take_window(&cfg()).is_empty());
    }

    #[test]
    fn what_children_use_is_not_counted_again() {
        let p = |s: &str| PathBuf::from(s);
        let cgroups = HashMap::from([(1, p("/c")), (2, p("/c/pod")), (3, p("/c/pod/a"))]);
        let paths = [(p("/c"), 100), (p("/c/pod"), 90), (p("/c/pod/a"), 90)];
        let total = paths.iter().map(|(p, n)| (p.as_path(), *n)).collect();
        let mut v = own(&cgroups, &total);
        v.sort_unstable();
        assert_eq!(v, [(1, 10), (3, 90)]);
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
