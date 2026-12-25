// SPDX-License-Identifier: Apache-2.0
//! Loads the eBPF object, attaches probes and drains its maps without a race.

use std::{collections::HashMap as Map, net::IpAddr, path::Path, time::Duration};

use anyhow::{Context, Result};
use aya::{
    maps::{
        lpm_trie::Key as LpmKey, Array, HashMap, LpmTrie, MapData, PerCpuArray, PerCpuHashMap,
        RingBuf,
    },
    programs::{
        fentry::FEntryLinkId,
        fexit::FExitLinkId,
        perf_event::{PerfEventConfig, PerfEventScope, SamplePolicy, SoftwareEvent},
        BtfTracePoint, FEntry, FExit, KProbe, PerfEvent, ProgramError,
    },
    util::online_cpus,
    Btf, Ebpf, EbpfLoader, Pod,
};
use culprit_abi as abi;

use crate::{
    config::{Config, Risk},
    conntrack,
    net::{network, octets, parse_cidr},
};

static OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/culprit.bpf.o"));

/// How long a probe that read the old epoch may still be writing under it. Probes
/// run for microseconds; a straggler is not lost either, it shows up next drain.
const GRACE: Duration = Duration::from_millis(50);

/// Bytes for the samples of `cores`. A core takes at most 90 in a second, and on a
/// saturated node it can be two seconds before the agent gets to run. A power of
/// two, as the kernel wants it.
fn sample_buffer(cores: usize) -> u32 {
    (cores.clamp(4, 256) as u32 * (512 << 10)).next_power_of_two()
}

macro_rules! pod {
    ($($name:ident => $abi:ident),* $(,)?) => { $(
        #[repr(transparent)]
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        pub struct $name(pub abi::$abi);
        // SAFETY: `abi!` structs are repr(C), integer-only and proven free of padding.
        unsafe impl Pod for $name {}
    )* };
}
pod! {
    Ctrl => Ctrl, NetKey => NetKey, NetVal => NetVal, ConnKey => ConnKey, NatKey => NatKey, NatVal => NatVal,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SignalKind {
    Exec,
    SensitiveOpen,
    BpfLoad,
}

#[derive(Debug)]
pub struct Signal {
    pub cgroup: u64,
    pub tgid: u32,
    pub kind: SignalKind,
    pub path: String,
}

/// Everything the kernel counted during one epoch. Owned, consistent, final.
#[derive(Default)]
pub struct Drained {
    pub net: Vec<(abi::NetKey, abi::NetVal)>,
    pub conns: Vec<(abi::ConnKey, u64)>,
}

pub const DROP_NAMES: [&str; abi::DROP_KINDS as usize] = [
    "cpu_samples",
    "network_bytes",
    "connection_records",
    "security_signals",
    "flow_bytes",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Knobs {
    pub stack_every: u32,
    pub cpu_one_in: u32,
    pub net_one_in: u32,
    pub network: bool,
}

pub struct Probes {
    ctrl: Array<MapData, Ctrl>,
    net: PerCpuHashMap<MapData, NetKey, NetVal>,
    conns: HashMap<MapData, ConnKey, u64>,
    samples: RingBuf<MapData>,
    deep: HashMap<MapData, u32, u32>,
    signals: RingBuf<MapData>,
    drops: PerCpuArray<MapData, u64>,
    zones: LpmTrie<MapData, [u8; 16], u32>,
    nat: HashMap<MapData, NatKey, NatVal>,
    epoch: u32,
    knobs: Knobs,
    net_links: Vec<NetLink>,
    nat_attached: bool,
    pub nat_status: String,
    btf: Btf,
    risk: Risk,
    unknown_zone: u16,
    /// What the kernel's table of price classes holds.
    ranges: Map<([u8; 16], u32), u16>,
    bpf: Ebpf,
}

enum NetLink {
    Exit(&'static str, FExitLinkId),
    Entry(&'static str, FEntryLinkId),
}

impl Probes {
    pub fn start(cfg: &Config, hz: u64, knobs: Knobs) -> Result<Self> {
        let btf = Btf::from_sys_fs().context("kernel BTF missing (need CONFIG_DEBUG_INFO_BTF)")?;
        let me = std::process::id();
        let unknown_zone = cfg.unknown_zone();
        let mut bpf = EbpfLoader::new()
            .btf(&btf)
            .override_global("AGENT_TGID", &me, true)
            .override_global("UNKNOWN_ZONE", &u32::from(unknown_zone), true)
            .override_global("COPY_STACKS", &u32::from(cfg.agent.copy_stacks), true)
            .map_max_entries(
                "SAMPLES",
                sample_buffer(online_cpus().map_or(1, |c| c.len())),
            )
            .load(OBJECT)
            .context("load eBPF object")?;

        // The kernel compares the last part of the name, poll_signals all of it.
        let mut sensitive: HashMap<_, [u8; 32], u32> =
            HashMap::try_from(bpf.map_mut("SENSITIVE").context("SENSITIVE")?)?;
        for path in &cfg.risk.sensitive_paths {
            let name = path.rsplit('/').next().unwrap_or_default().as_bytes();
            let mut key = [0u8; 32];
            let n = name.len().min(key.len() - 1);
            key[..n].copy_from_slice(&name[..n]);
            sensitive.insert(&key, &1, 0)?;
        }

        let mut take = |n: &'static str| bpf.take_map(n).context(n);
        let mut p = Self {
            ctrl: Array::try_from(take("CTRL")?)?,
            net: PerCpuHashMap::try_from(take("NET_BYTES")?)?,
            conns: HashMap::try_from(take("CONNS")?)?,
            samples: RingBuf::try_from(take("SAMPLES")?)?,
            deep: HashMap::try_from(take("DEEP")?)?,
            signals: RingBuf::try_from(take("SIGNALS")?)?,
            drops: PerCpuArray::try_from(take("DROPS")?)?,
            zones: LpmTrie::try_from(take("ZONES")?)?,
            nat: HashMap::try_from(take("NAT")?)?,
            epoch: 1,
            knobs,
            net_links: Vec::new(),
            nat_attached: false,
            nat_status: String::new(),
            btf,
            risk: cfg.risk.clone(),
            unknown_zone,
            ranges: Map::new(),
            bpf,
        };
        // Policy and translations first, traffic probes last: a socket's class is
        // cached on first use, so it must be right the first time.
        p.write_ctrl()?;
        p.load_zones(cfg)?;
        p.track_nat();
        p.attach_tracepoints()?;
        p.set_network(knobs.network)?;
        p.attach_cpu(hz)?;
        Ok(p)
    }

    pub fn load_zones(&mut self, cfg: &Config) -> Result<()> {
        // Built-in private ranges come first so any declared CIDR overrides them.
        let mut want = Map::new();
        for (id, cidr) in cfg.cidrs() {
            want.insert(network(parse_cidr(cidr)?), id);
        }
        // Add before removing: an address must not fall through in between.
        for (range, id) in &want {
            if self.ranges.get(range) != Some(id) {
                let key = LpmKey::new(range.1, range.0);
                self.zones
                    .insert(&key, &u32::from(*id), 0)
                    .context("add a price class range")?;
            }
        }
        for range in self.ranges.keys().filter(|r| !want.contains_key(*r)) {
            let _ = self.zones.remove(&LpmKey::new(range.1, range.0));
        }
        self.ranges = want;
        Ok(())
    }

    fn attach_tracepoints(&mut self) -> Result<()> {
        for (name, tp) in [
            ("cr_connect", "inet_sock_set_state"),
            ("cr_exec", "sched_process_exec"),
        ] {
            let p: &mut BtfTracePoint = self.bpf.program_mut(name).context(name)?.try_into()?;
            p.load(tp, &self.btf)
                .with_context(|| format!("load {name}"))?;
            p.attach().with_context(|| format!("attach {tp}"))?;
        }
        // These functions are no interface: one signal less is no reason to measure
        // nothing.
        let p: &mut FEntry = self
            .bpf
            .program_mut("cr_open")
            .context("cr_open")?
            .try_into()?;
        match p.load("security_file_open", &self.btf) {
            Ok(()) => p.attach().map(drop).context("attach cr_open")?,
            Err(ProgramError::Btf(e)) => {
                eprintln!("culprit: opened files are not watched on this kernel: {e}");
            }
            Err(e) => return Err(e).context("load cr_open"),
        }
        let p: &mut KProbe = self
            .bpf
            .program_mut("cr_bpf")
            .context("cr_bpf")?
            .try_into()?;
        p.load().context("load cr_bpf")?;
        if let Err(e) = p.attach("bpf_check", 0) {
            eprintln!("culprit: loaded eBPF programs are not watched on this kernel: {e}");
        }
        Ok(())
    }

    fn attach_cpu(&mut self, hz: u64) -> Result<()> {
        let p: &mut PerfEvent = self
            .bpf
            .program_mut("cr_cpu")
            .context("cr_cpu")?
            .try_into()?;
        p.load().context("load cr_cpu")?;
        for cpu in online_cpus().map_err(|(what, e)| anyhow::anyhow!("{what}: {e}"))? {
            p.attach(
                PerfEventConfig::Software(SoftwareEvent::CpuClock),
                PerfEventScope::AllProcessesOneCpu { cpu },
                SamplePolicy::Frequency(hz),
                true,
            )
            .with_context(|| format!("sample cpu {cpu}"))?;
        }
        Ok(())
    }

    fn set_network(&mut self, on: bool) -> Result<()> {
        if !on {
            for link in self.net_links.drain(..) {
                match link {
                    NetLink::Exit(n, id) => {
                        let p: &mut FExit = self.bpf.program_mut(n).context(n)?.try_into()?;
                        p.detach(id)?;
                    }
                    NetLink::Entry(n, id) => {
                        let p: &mut FEntry = self.bpf.program_mut(n).context(n)?.try_into()?;
                        p.detach(id)?;
                    }
                }
            }
            return Ok(());
        }
        if !self.net_links.is_empty() {
            return Ok(());
        }
        for (n, func, required) in [
            ("cr_tcp_tx", "tcp_sendmsg", true),
            ("cr_tcp_page", "tcp_sendpage", false), // sendfile() before Linux 6.5
            ("cr_udp_tx", "udp_sendmsg", true),
            ("cr_udp6_tx", "udpv6_sendmsg", false), // IPv6 may be a module or absent
        ] {
            let p: &mut FExit = self.bpf.program_mut(n).context(n)?.try_into()?;
            if p.fd().is_err() {
                match p.load(func, &self.btf) {
                    Ok(()) => {}
                    Err(ProgramError::Btf(_)) if !required => continue, // no such function
                    Err(e) => return Err(e).with_context(|| format!("load {n}")),
                }
            }
            let id = p.attach().with_context(|| format!("attach {n}"))?;
            self.net_links.push(NetLink::Exit(n, id));
        }
        for (n, func) in [
            ("cr_tcp_rx", "tcp_cleanup_rbuf"),
            ("cr_tcp_close", "tcp_set_state"),
        ] {
            let p: &mut FEntry = self.bpf.program_mut(n).context(n)?.try_into()?;
            if p.fd().is_err() {
                p.load(func, &self.btf)
                    .with_context(|| format!("load {n}"))?;
            }
            let id = p.attach().with_context(|| format!("attach {n}"))?;
            self.net_links.push(NetLink::Entry(n, id));
        }
        Ok(())
    }

    /// Follows address translation. The kernel module may appear later (kube-proxy
    /// starting after us), so this is retried until it succeeds.
    pub fn track_nat(&mut self) {
        if self.nat_attached {
            return;
        }
        let attach = |bpf: &mut Ebpf| -> Result<()> {
            let p: &mut KProbe = bpf.program_mut("cr_nat").context("cr_nat")?.try_into()?;
            if p.fd().is_err() {
                p.load()?;
            }
            p.attach("nf_nat_setup_info", 0)?;
            Ok(())
        };
        match attach(&mut self.bpf) {
            Ok(()) => {
                self.nat_attached = true;
                // Probe first, table second: no connection can fall in between.
                self.nat_status = match self.sync_conntrack() {
                    Ok(n) => format!("active, {n} open connections imported"),
                    Err(e) => format!("active for new connections; {e:#}"),
                };
            }
            Err(_) => self.nat_status = "no NAT module loaded on this node".into(),
        }
    }

    /// Imports translations made before the probe, or by IPVS, which rewrites the
    /// connection table directly.
    pub fn sync_conntrack(&mut self) -> Result<usize> {
        let mut n = 0;
        for t in conntrack::translations()? {
            let class = self.class_of(t.real.ip());
            let key = NatKey(abi::NatKey {
                saddr: octets(t.source.ip()),
                daddr: octets(t.seen.ip()),
                sport: t.source.port(),
                dport: t.seen.port(),
                proto: u32::from(t.proto),
            });
            let val = NatVal(abi::NatVal {
                daddr: octets(t.real.ip()),
                dport: t.real.port(),
                class_id: class,
                at: boot_seconds(),
            });
            self.nat.insert(&key, &val, 0)?;
            n += 1;
            if t.proto == libc::IPPROTO_UDP as u8 {
                // Same rule as in the probe, for sockets that never connect().
                let mut key = key;
                key.0.saddr = [0; 16];
                let mut val = val;
                if self
                    .nat
                    .get(&key, 0)
                    .is_ok_and(|old| old.0.class_id != class)
                {
                    val.0.class_id = self.unknown_zone;
                }
                self.nat.insert(&key, &val, 0)?;
            }
        }
        Ok(n)
    }

    fn class_of(&self, ip: IpAddr) -> u16 {
        self.zones
            .get(&LpmKey::new(128, octets(ip)), 0)
            .map_or(0, |c| c as u16)
    }

    pub fn knobs(&self) -> Knobs {
        self.knobs
    }

    pub fn apply(&mut self, k: Knobs) -> Result<()> {
        if k == self.knobs {
            return Ok(());
        }
        self.set_network(k.network)?;
        self.knobs = k;
        self.write_ctrl()
    }

    fn write_ctrl(&mut self) -> Result<()> {
        let c = Ctrl(abi::Ctrl {
            epoch: self.epoch,
            stack_every: self.knobs.stack_every,
            cpu_one_in: self.knobs.cpu_one_in,
            net_one_in: self.knobs.net_one_in,
        });
        Ok(self.ctrl.set(0, &c, 0)?)
    }

    /// Closes the current epoch and returns all of it.
    pub fn drain(&mut self) -> Result<Drained> {
        self.epoch = self.epoch.wrapping_add(1);
        self.write_ctrl()?;
        std::thread::sleep(GRACE);

        let now = self.epoch;
        let mut d = Drained::default();
        // "Not the current epoch" rather than "the previous one": a straggler that
        // was written after its key was read last time is picked up here.
        for (k, v) in self
            .net
            .iter()
            .flatten()
            .filter(|(k, _)| k.0.epoch != now as u16)
        {
            let mut sum = abi::NetVal {
                tx: 0,
                rx: 0,
                calls: 0,
            };
            for c in v.iter() {
                sum.tx += c.0.tx;
                sum.rx += c.0.rx;
                sum.calls += c.0.calls;
            }
            d.net.push((k.0, sum));
        }
        for (k, n) in self
            .conns
            .iter()
            .flatten()
            .filter(|(k, _)| k.0.epoch != now)
        {
            d.conns.push((k.0, n));
        }
        for (k, _) in &d.net {
            self.net.remove(&NetKey(*k))?;
        }
        for (k, _) in &d.conns {
            self.conns.remove(&ConnKey(*k))?;
        }
        Ok(d)
    }

    /// Hands over every sample taken since the last call: what the kernel knows
    /// about it, the return addresses it found, and one or two pieces of the stack.
    pub fn poll_samples(&mut self, mut each: impl FnMut(&abi::SampleHead, &[u64], [&[u8]; 2])) {
        const HEAD: usize = size_of::<abi::SampleHead>();
        const CALLS: usize = abi::SAMPLE_CALLS as usize;
        while let Some(item) = self.samples.next() {
            let Some((head, rest)) = item.split_at_checked(HEAD) else {
                continue;
            };
            // SAFETY: length checked above; SampleHead is repr(C), integer-only, and
            // any byte pattern is a valid value.
            let head = unsafe { std::ptr::read_unaligned(head.as_ptr().cast::<abi::SampleHead>()) };
            let mut calls = [0; CALLS];
            let mut stack: [&[u8]; 2] = [&[], &[]];
            if let Some((c, s)) = rest.split_at_checked(CALLS * 8) {
                for (to, from) in calls.iter_mut().zip(c.as_chunks::<8>().0) {
                    *to = u64::from_ne_bytes(*from);
                }
                let (first, more) = s.split_at(s.len().min(abi::SAMPLE_STACK as usize));
                stack = [
                    &first[..first.len().min(head.stack_len.into())],
                    &more[..more.len().min(head.more_len as usize)],
                ];
            }
            each(&head, &calls[..CALLS.min(head.calls_len.into())], stack);
        }
    }

    /// From now on samples of this process bring another piece of the stack along,
    /// from this far above the first.
    pub fn look_deeper(&mut self, tgid: u32, at: u32) {
        let _ = self.deep.insert(&tgid, &at, 0);
    }

    pub fn poll_signals(&mut self) -> Vec<Signal> {
        let mut out = Vec::new();
        while let Some(item) = self.signals.next() {
            if item.len() < std::mem::size_of::<abi::Signal>() {
                continue;
            }
            // SAFETY: length checked above; Signal is repr(C), integer-only, and any
            // byte pattern is a valid value.
            let raw = unsafe { std::ptr::read_unaligned(item.as_ptr().cast::<abi::Signal>()) };
            let kind = match raw.kind {
                abi::SIG_EXEC => SignalKind::Exec,
                abi::SIG_SENSITIVE_OPEN => SignalKind::SensitiveOpen,
                abi::SIG_BPF_LOAD => SignalKind::BpfLoad,
                _ => continue,
            };
            let end = raw
                .path
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(raw.path.len());
            let mut path = String::from_utf8_lossy(&raw.path[..end]).into_owned();
            if matches!(kind, SignalKind::SensitiveOpen) {
                match self.risk.sensitive(&path) {
                    Some(name) => path.clone_from(name),
                    None => continue, // another file with the same last name
                }
            }
            out.push(Signal {
                cgroup: raw.cgroup,
                tgid: raw.tgid,
                kind,
                path,
            });
        }
        out
    }

    /// Cumulative losses, by kind.
    pub fn drops(&self) -> [u64; abi::DROP_KINDS as usize] {
        std::array::from_fn(|i| self.counter(i as u32))
    }

    /// Time spent inside our probes since start, summed over CPUs.
    pub fn probe_time(&self) -> Duration {
        Duration::from_nanos(self.counter(abi::SPENT_NS))
    }

    fn counter(&self, i: u32) -> u64 {
        self.drops.get(&i, 0).map_or(0, |v| v.iter().sum())
    }

    pub fn unknown_zone(&self) -> u16 {
        self.unknown_zone
    }
}

/// cgroup v2 mount: `/sys/fs/cgroup` on unified hosts, `.../unified` on hybrid.
pub fn cgroup_root() -> &'static Path {
    let hybrid = Path::new("/sys/fs/cgroup/unified");
    if hybrid.join("cgroup.procs").exists() {
        hybrid
    } else {
        Path::new("/sys/fs/cgroup")
    }
}

fn boot_seconds() -> u32 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: writes one timespec we own.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut t) };
    t.tv_sec as u32
}
