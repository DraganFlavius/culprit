// SPDX-License-Identifier: Apache-2.0
//! Keeps the agent inside its CPU budget. It measures its own real cost, sheds
//! detail in a fixed order, and every report says which level was active.

use std::time::{Duration, Instant};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::{
    probes::{Knobs, Probes},
    symbols::native,
};

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Exact bytes, full stacks.
    #[default]
    Full,
    /// Exact bytes, a third of the CPU samples, a stack per MiB.
    FewerStacks,
    /// Bytes estimated from one call in eight.
    EstimatedNetwork,
    /// Network accounting off. CPU and security stay on.
    NetworkPaused,
}

const LEVELS: [Level; 4] = [
    Level::Full,
    Level::FewerStacks,
    Level::EstimatedNetwork,
    Level::NetworkPaused,
];

impl Level {
    pub fn knobs(self) -> Knobs {
        let full = Knobs {
            stack_every: 64 << 10,
            cpu_one_in: 1,
            net_one_in: 1,
            network: true,
        };
        let fewer = Knobs {
            stack_every: 1 << 20,
            cpu_one_in: 3,
            ..full
        };
        match self {
            Self::Full => full,
            Self::FewerStacks => fewer,
            Self::EstimatedNetwork => Knobs {
                net_one_in: 8,
                ..fewer
            },
            Self::NetworkPaused => Knobs {
                network: false,
                ..fewer
            },
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::Full => "full detail",
            Self::FewerStacks => "fewer stacks, bytes still exact",
            Self::EstimatedNetwork => "network bytes estimated from 1 call in 8",
            Self::NetworkPaused => "network accounting paused",
        }
    }
}

/// Decides, never touches the kernel. Fast to shed, slow to restore.
#[derive(Debug, Default)]
pub struct Policy {
    index: usize,
    /// The previous check was over budget too.
    strained: bool,
    calm: u32,
    /// Checks to wait before trying more detail again; doubles on every relapse.
    patience: u32,
}

const CALM_CHECKS: u32 = 6;
/// One hour of 5-second checks.
const MAX_PATIENCE: u32 = 720;

impl Policy {
    pub fn level(&self) -> Level {
        LEVELS[self.index]
    }

    /// `used` and `budget` are fractions of the whole node.
    pub fn check(&mut self, used: f64, budget: f64) -> Level {
        let patience = self.patience.max(CALM_CHECKS);
        // One check slightly over is a hiccup (a new binary to symbolise); far
        // over, or twice in a row, is load.
        let over = used > budget;
        let act = used > budget * 2.0 || (over && self.strained);
        self.strained = over;
        if over && !act {
            self.calm = 0;
        } else if over {
            if self.index + 1 < LEVELS.len() {
                self.index += 1;
                if self.calm > 0 || self.patience > 0 {
                    self.patience = (patience * 2).min(MAX_PATIENCE);
                }
            }
            self.calm = 0;
        } else if used < budget * 0.5 && self.index > 0 {
            self.calm += 1;
            if self.calm >= patience {
                self.index -= 1;
                self.calm = 0;
                self.patience = patience;
            }
        } else {
            self.calm = 0;
        }
        self.level()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Overhead {
    /// Percent of the node's CPU, measured, not assumed.
    pub probes_percent: f64,
    pub daemon_percent: f64,
    pub budget_percent: f64,
    /// The least detailed level active in this window.
    pub level: Level,
}

pub struct Governor {
    policy: Policy,
    budget: f64,
    cpus: f64,
    last_cpu: f64,
    last_probe: Duration,
    last_at: Instant,
    window: Overhead,
    probe_sum: f64,
    checks: u32,
    warm: bool,
    cpu_window: (f64, Instant),
}

impl Governor {
    pub fn new(budget_percent: f64, cpus: usize) -> Self {
        let now = Instant::now();
        let cpu = own_cpu_seconds();
        Self {
            policy: Policy::default(),
            budget: budget_percent / 100.0,
            cpus: cpus as f64,
            last_cpu: cpu,
            last_probe: Duration::ZERO,
            last_at: now,
            window: Overhead {
                budget_percent,
                ..Default::default()
            },
            probe_sum: 0.0,
            checks: 0,
            warm: false,
            cpu_window: (cpu, now),
        }
    }

    pub fn check(&mut self, probes: &mut Probes) -> Result<()> {
        let (cpu, now) = (own_cpu_seconds(), Instant::now());
        let wall = (now - self.last_at).as_secs_f64();
        let spent = probes.probe_time();
        let probe = (spent - self.last_probe).as_secs_f64() / wall / self.cpus;
        let daemon = (cpu - self.last_cpu) / wall / self.cpus;
        self.last_probe = spent;
        (self.last_cpu, self.last_at) = (cpu, now);

        self.probe_sum += probe;
        self.checks += 1;
        // Our own start-up (parsing symbols, importing connections) is not load.
        let daemon = if std::mem::replace(&mut self.warm, true) {
            daemon
        } else {
            0.0
        };
        let level = self.policy.check(probe + daemon, self.budget);
        if level.knobs() != probes.knobs() {
            probes.apply(level.knobs())?;
        }
        self.window.level = self.window.level.max(level);
        Ok(())
    }

    /// Ends the reporting window. Returns the overhead and our own CPU seconds.
    pub fn take(&mut self) -> (Overhead, f64) {
        let (cpu, now) = (own_cpu_seconds(), Instant::now());
        let spent = cpu - self.cpu_window.0;
        let mut o = self.window.clone();
        o.probes_percent = self.probe_sum / f64::from(self.checks.max(1)) * 100.0;
        o.daemon_percent = spent / (now - self.cpu_window.1).as_secs_f64() / self.cpus * 100.0;
        self.cpu_window = (cpu, now);
        (self.probe_sum, self.checks) = (0.0, 0);
        self.window.level = self.policy.level();
        (o, spent)
    }
}

/// Of this process, or of the helpers it has had.
fn usage(who: libc::c_int) -> libc::rusage {
    // SAFETY: getrusage fills the zeroed struct we own.
    unsafe {
        let mut u: libc::rusage = std::mem::zeroed();
        libc::getrusage(who, &mut u);
        u
    }
}

/// Memory we and our helper hold now.
pub fn resident_gib() -> f64 {
    let pages = |pid: u32| {
        std::fs::read_to_string(format!("/proc/{pid}/statm"))
            .ok()
            .and_then(|s| s.split(' ').nth(1)?.parse::<f64>().ok())
            .unwrap_or(0.0)
    };
    let pages = pages(std::process::id()) + native::helper().map_or(0.0, pages);
    // SAFETY: only asks the C library for a number.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as f64;
    pages * page / crate::collect::GIB
}

/// The most memory we and a helper have held.
pub fn peak_mib() -> f64 {
    let kib = |who| usage(who).ru_maxrss as f64;
    let helper = kib(libc::RUSAGE_CHILDREN).max(native::peak_kib());
    (kib(libc::RUSAGE_SELF) + helper) / 1024.0
}

fn own_cpu_seconds() -> f64 {
    let s = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    let ended = [libc::RUSAGE_SELF, libc::RUSAGE_CHILDREN].map(|who| {
        let u = usage(who);
        s(u.ru_utime) + s(u.ru_stime)
    });
    ended.iter().sum::<f64>() + native::cpu_seconds()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sheds_one_step_per_check_and_stops_at_the_end() {
        let mut p = Policy::default();
        let seen: Vec<_> = (0..5).map(|_| p.check(0.05, 0.01)).collect();
        assert_eq!(
            seen,
            [
                Level::FewerStacks,
                Level::EstimatedNetwork,
                Level::NetworkPaused,
                Level::NetworkPaused,
                Level::NetworkPaused
            ]
        );
    }

    #[test]
    fn restores_only_after_a_calm_stretch() {
        let mut p = Policy::default();
        p.check(0.05, 0.01);
        for _ in 0..CALM_CHECKS - 1 {
            assert_eq!(p.check(0.001, 0.01), Level::FewerStacks);
        }
        assert_eq!(p.check(0.001, 0.01), Level::Full);
    }

    #[test]
    fn a_load_that_always_relapses_is_retried_less_and_less() {
        let (mut p, mut flips, mut last) = (Policy::default(), 0, Level::Full);
        for _ in 0..1000 {
            let used = if p.level() == Level::Full {
                0.05
            } else {
                0.001
            };
            let l = p.check(used, 0.01);
            flips += u32::from(l != last);
            last = l;
        }
        assert!(flips <= 16, "{flips} changes in 1000 checks is flapping");
    }

    #[test]
    fn a_single_hiccup_changes_nothing() {
        let mut p = Policy::default();
        for used in [0.015, 0.005, 0.015, 0.005] {
            assert_eq!(p.check(used, 0.01), Level::Full);
        }
        p.check(0.015, 0.01);
        assert_eq!(p.check(0.015, 0.01), Level::FewerStacks);
    }

    #[test]
    fn inside_the_budget_nothing_changes() {
        let mut p = Policy::default();
        for _ in 0..100 {
            assert_eq!(p.check(0.009, 0.01), Level::Full);
        }
    }

    #[test]
    fn bytes_are_exact_until_the_level_says_otherwise() {
        for l in LEVELS {
            let k = l.knobs();
            let exact = k.network && k.net_one_in == 1;
            assert_eq!(exact, l < Level::EstimatedNetwork, "{l:?}");
        }
    }
}
