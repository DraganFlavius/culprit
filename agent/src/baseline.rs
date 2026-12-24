// SPDX-License-Identifier: Apache-2.0
//! Learns what healthy looks like, per workload, and keeps it across restarts.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::analyze::{FunctionCost, Known, Report, TrafficCost, Verdict, WorkloadReport};

#[derive(Serialize, Deserialize, Default)]
pub struct Baseline {
    workloads: BTreeMap<String, Learned>,
}

#[derive(Serialize, Deserialize)]
struct Learned {
    windows: u32,
    /// Of those, windows in which traffic was counted exactly.
    #[serde(default)]
    traffic_windows: u32,
    mean: WorkloadReport,
}

/// A saved report, used as the reference for a one-shot run.
pub fn known(r: &Report) -> Known {
    r.workloads
        .iter()
        .map(|w| (w.name.clone(), w.clone()))
        .collect()
}

impl Baseline {
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(t) => serde_json::from_str(&t).with_context(|| {
                format!("{} is damaged; delete it to learn again", path.display())
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_atomic(path, &serde_json::to_vec(self)?)
    }

    /// Adds one window. A workload stops learning after `need` windows, so a slow
    /// drift cannot teach us that it is normal. Suspicious windows never count.
    /// CPU and traffic learn separately: a node that always sheds network detail
    /// still gets a CPU baseline, and never a wrong traffic one.
    pub fn observe(&mut self, r: &Report, need: u32) -> bool {
        let mut changed = false;
        for w in &r.workloads {
            if w.verdict == Verdict::SuspiciousProcess {
                continue;
            }
            let l = self
                .workloads
                .entry(w.name.clone())
                .or_insert_with(|| Learned {
                    windows: 0,
                    traffic_windows: 0,
                    mean: empty(&w.name),
                });
            if l.windows < need {
                l.windows += 1;
                blend_cpu(&mut l.mean, w, f64::from(l.windows));
                changed = true;
            }
            if w.traffic_exact && l.traffic_windows < need {
                l.traffic_windows += 1;
                blend_traffic(&mut l.mean, w, f64::from(l.traffic_windows));
                changed = true;
            }
            l.mean.usd_month =
                l.mean.cpu_usd_month + l.mean.memory_usd_month + l.mean.net_usd_month;
            l.mean.traffic_exact = l.traffic_windows >= need;
        }
        changed
    }

    /// Only workloads we have watched long enough.
    pub fn known(&self, need: u32) -> Known {
        self.workloads
            .iter()
            .filter(|(_, l)| l.windows >= need)
            .map(|(n, l)| (n.clone(), l.mean.clone()))
            .collect()
    }

    pub fn learning(&self, need: u32) -> usize {
        self.workloads.values().filter(|l| l.windows < need).count()
    }
}

fn empty(name: &str) -> WorkloadReport {
    WorkloadReport {
        name: name.into(),
        pods: BTreeSet::new(),
        cores: 0.0,
        cpu_usd_month: 0.0,
        memory_gib: 0.0,
        memory_usd_month: 0.0,
        net_usd_month: 0.0,
        traffic_exact: false,
        usd_month: 0.0,
        baseline_usd_month: None,
        verdict: Verdict::Normal,
        explanation: String::new(),
        functions: vec![],
        traffic: vec![],
        risks: vec![],
        known_exes: BTreeSet::new(),
        known_peers: BTreeSet::new(),
        known_habits: BTreeSet::new(),
    }
}

/// Running mean: `n` counts the new value.
fn mix(old: &mut f64, new: f64, n: f64) {
    *old += (new - *old) / n;
}

// Something absent from a window cost zero in it.
fn blend_cpu(m: &mut WorkloadReport, w: &WorkloadReport, n: f64) {
    mix(&mut m.cores, w.cores, n);
    mix(&mut m.cpu_usd_month, w.cpu_usd_month, n);
    mix(&mut m.memory_gib, w.memory_gib, n);
    mix(&mut m.memory_usd_month, w.memory_usd_month, n);
    for f in &w.functions {
        if !m.functions.iter().any(|x| x.name == f.name) {
            m.functions.push(FunctionCost {
                usd_month: 0.0,
                cores: 0.0,
                net_usd_month: 0.0, // compared per class, not per function
                net_error: 0.0,
                ..f.clone()
            });
        }
    }
    for f in &mut m.functions {
        let now = w.functions.iter().find(|x| x.name == f.name);
        mix(&mut f.usd_month, now.map_or(0.0, |x| x.usd_month), n);
        mix(&mut f.cores, now.map_or(0.0, |x| x.cores), n);
    }
    m.known_exes.extend(w.known_exes.iter().cloned());
    m.known_peers.extend(w.known_peers.iter().cloned());
    m.known_habits.extend(w.known_habits.iter().cloned());
}

fn blend_traffic(m: &mut WorkloadReport, w: &WorkloadReport, n: f64) {
    mix(&mut m.net_usd_month, w.net_usd_month, n);
    for t in &w.traffic {
        if !m.traffic.iter().any(|x| x.class == t.class) {
            m.traffic.push(TrafficCost {
                usd_month: 0.0,
                ..t.clone()
            });
        }
    }
    for t in &mut m.traffic {
        let now = w.traffic.iter().find(|x| x.class == t.class);
        mix(&mut t.usd_month, now.map_or(0.0, |x| x.usd_month), n);
    }
}

/// A crash leaves either the old file or the new one, never half of one.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data).with_context(|| format!("write {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("replace {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(name: &str, usd: f64, exe: &str, verdict: &str) -> Report {
        serde_json::from_value(serde_json::json!({
            "node": "n", "node_usd_month": 1.0, "vcpus": 1, "seconds": 60.0, "hz": 49, "idle_cores": 0.0,
            "idle_usd_month": 0.0, "agent_cores": 0.0, "agent_usd_month": 0.0, "net_usd_month": 0.0,
            "workloads": [{ "name": name, "cores": 0.0, "cpu_usd_month": usd, "net_usd_month": 0.0,
                "usd_month": usd, "baseline_usd_month": null, "verdict": verdict, "explanation": "",
                "functions": [], "traffic": [], "risks": [], "known_exes": [exe], "known_peers": [] }]
        }))
        .unwrap()
    }

    #[test]
    fn a_workload_is_compared_only_after_enough_windows() {
        let mut b = Baseline::default();
        for usd in [10.0, 20.0, 30.0] {
            assert!(b.known(3).is_empty());
            b.observe(&report("w", usd, "/a", "normal"), 3);
        }
        assert!((b.known(3)["w"].usd_month - 20.0).abs() < 1e-9);
        assert_eq!(b.learning(3), 0);
    }

    #[test]
    fn drift_and_attacks_do_not_become_normal() {
        let mut b = Baseline::default();
        b.observe(&report("w", 10.0, "/a", "normal"), 2);
        assert!(!b.observe(&report("w", 99.0, "/tmp/miner", "suspicious_process"), 2));
        b.observe(&report("w", 10.0, "/b", "normal"), 2);
        assert!(
            !b.observe(&report("w", 500.0, "/c", "normal"), 2),
            "already frozen"
        );
        let k = b.known(2);
        assert_eq!(k["w"].usd_month, 10.0);
        assert_eq!(k["w"].known_exes.iter().collect::<Vec<_>>(), ["/a", "/b"]);
    }

    #[test]
    fn a_node_that_always_sheds_still_learns_its_cpu() {
        let mut b = Baseline::default();
        let mut r = report("w", 10.0, "/a", "normal");
        r.workloads[0].traffic_exact = false;
        r.workloads[0].net_usd_month = 999.0;
        b.observe(&r, 2);
        b.observe(&r, 2);
        let k = b.known(2);
        assert_eq!((k["w"].cpu_usd_month, k["w"].net_usd_month), (10.0, 0.0));
        assert!(!k["w"].traffic_exact);
        // Traffic may catch up later, when there is budget for it.
        r.workloads[0].traffic_exact = true;
        b.observe(&r, 2);
        b.observe(&r, 2);
        let k = b.known(2);
        assert!(k["w"].traffic_exact);
        assert_eq!((k["w"].cpu_usd_month, k["w"].net_usd_month), (10.0, 999.0));
    }

    #[test]
    fn survives_a_restart_and_refuses_a_damaged_file() {
        let dir = std::env::temp_dir().join(format!("crb-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("baseline.json");
        let mut b = Baseline::load(&f).unwrap();
        b.observe(&report("w", 7.0, "/a", "normal"), 1);
        b.save(&f).unwrap();
        assert_eq!(Baseline::load(&f).unwrap().known(1)["w"].usd_month, 7.0);
        fs::write(&f, "{").unwrap();
        assert!(Baseline::load(&f).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
