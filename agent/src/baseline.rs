// SPDX-License-Identifier: Apache-2.0
//! Learns what healthy looks like, per workload, and keeps it across restarts.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use anyhow::{Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::{
    analyze::{grew, FunctionCost, Known, Report, TrafficCost, Verdict, WorkloadReport},
    collect::MANY_PEERS,
};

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
    /// When it was last seen, in Unix seconds.
    #[serde(default)]
    seen: u64,
    #[serde(default)]
    shift: Option<Shift>,
}

/// A workload that has left its normal level. If it stays away, that is the new one.
#[derive(Serialize, Deserialize)]
struct Shift {
    since: u64,
    /// When it was last away.
    last: u64,
    windows: u32,
    traffic_windows: u32,
    mean: WorkloadReport,
}

const DAY: u64 = 24 * 3600;
/// Back at the old level for this long, nights included: it did return.
const RETURNED: u64 = DAY;
/// A workload that is gone for this long is forgotten.
const FORGET: u64 = 30 * DAY;
/// Jobs with a new name each time would fill the memory in less than that.
const MOST: usize = 2000;

/// What a window has taught.
#[derive(Default)]
pub struct Lesson {
    /// Something has to be saved some time.
    pub changed: bool,
    /// A workload is known well enough to be compared from now on.
    pub learned: bool,
    /// Workloads whose level counts as normal from now on, and its dollars a month.
    pub accepted: Vec<(String, f64)>,
}

/// A saved report, used as the reference for a one-shot run.
pub fn known(r: &Report) -> Known<'_> {
    r.workloads.iter().map(|w| (w.name.as_str(), w)).collect()
}

impl Baseline {
    pub fn load(path: &Path) -> Result<Self> {
        load_state(path)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_atomic(path, &serde_json::to_vec(self)?)
    }

    /// Adds one window. A workload stops learning after `need` windows, so a slow
    /// drift cannot teach us that it is normal. Suspicious windows never count.
    /// CPU and traffic learn separately: a node that always sheds network detail
    /// still gets a CPU baseline, and never a wrong traffic one.
    ///
    /// A level that has lasted `accept` seconds is the new normal, whether higher
    /// (the finding was open all the time) or lower (or a later return to the old
    /// level would go unnoticed). Zero: never.
    pub fn observe(&mut self, r: &Report, need: u32, accept: u64) -> Lesson {
        let mut lesson = Lesson::default();
        let now = r.unix_time;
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
                    seen: now,
                    shift: None,
                });
            let complete = |l: &Learned| (l.windows >= need, l.traffic_windows >= need);
            let before = complete(l);
            let pause = now.saturating_sub(std::mem::replace(&mut l.seen, now));
            if l.windows >= need && accept > 0 {
                if let Some(usd) = follow(l, w, now, pause, need, accept) {
                    lesson.accepted.push((w.name.clone(), usd));
                }
                lesson.changed |= l.shift.is_some();
            }
            if l.windows < need {
                l.windows += 1;
                blend_cpu(&mut l.mean, w, f64::from(l.windows));
                lesson.changed = true;
            }
            if w.traffic_exact && l.traffic_windows < need {
                l.traffic_windows += 1;
                blend_traffic(&mut l.mean, w, f64::from(l.traffic_windows));
                lesson.changed = true;
            }
            settle(&mut l.mean, l.traffic_windows >= need);
            lesson.learned |= complete(l) != before;
        }
        self.workloads.retain(|_, l| {
            if l.seen == 0 {
                l.seen = now; // written by a version that did not know
            }
            now.saturating_sub(l.seen) < FORGET
        });
        self.make_room(need);
        lesson.changed |= !lesson.accepted.is_empty();
        lesson.learned |= !lesson.accepted.is_empty();
        lesson
    }

    /// Forgets first what was never watched to the end, and of that the oldest.
    fn make_room(&mut self, need: u32) {
        let over = self.workloads.len().saturating_sub(MOST);
        if over == 0 {
            return;
        }
        let mut all: Vec<(bool, u64, String)> = self
            .workloads
            .iter()
            .map(|(name, l)| (l.windows >= need, l.seen, name.clone()))
            .collect();
        all.sort_unstable();
        for (_, _, name) in all.into_iter().take(over) {
            self.workloads.remove(&name);
        }
    }

    /// Only workloads we have watched long enough.
    pub fn known(&self, need: u32) -> Known<'_> {
        self.workloads
            .iter()
            .filter(|(_, l)| l.windows >= need)
            .map(|(n, l)| (n.as_str(), &l.mean))
            .collect()
    }

    pub fn learning(&self, need: u32) -> usize {
        self.workloads.values().filter(|l| l.windows < need).count()
    }
}

/// Keeps an eye on a workload that is away from its normal level. Returns the new
/// level when it counts as normal.
fn follow(
    l: &mut Learned,
    w: &WorkloadReport,
    now: u64,
    pause: u64,
    need: u32,
    accept: u64,
) -> Option<f64> {
    let exact = w.traffic_exact && l.mean.traffic_exact;
    let level = |w: &WorkloadReport| w.cpu_usd_month + if exact { w.net_usd_month } else { 0.0 };
    let (before, usd) = (level(&l.mean), level(w));
    let away = w.verdict != Verdict::Normal || grew(before - usd, usd);
    if away && l.shift.is_none() {
        l.shift = Some(Shift {
            since: now,
            last: now,
            windows: 0,
            traffic_windows: 0,
            mean: empty(&w.name),
        });
    }
    let s = l.shift.as_mut()?;
    if away {
        s.last = now;
    }
    if now.saturating_sub(s.last) >= RETURNED || pause >= RETURNED {
        l.shift = None;
        return None;
    }
    s.windows += 1;
    blend_cpu(&mut s.mean, w, f64::from(s.windows));
    if w.traffic_exact {
        s.traffic_windows += 1;
        blend_traffic(&mut s.mean, w, f64::from(s.traffic_windows));
    }
    if now.saturating_sub(s.since) < accept || s.windows < need || !away {
        return None;
    }
    let mut new = l.shift.take()?;
    // What it was seen to do before is still known.
    new.mean.known_exes.append(&mut l.mean.known_exes);
    new.mean.known_peers.append(&mut l.mean.known_peers);
    new.mean.known_habits.append(&mut l.mean.known_habits);
    if new.traffic_windows < need && l.mean.traffic_exact {
        // Too little of it was counted: what was known about traffic stays.
        new.traffic_windows = l.traffic_windows;
        new.mean.net_usd_month = l.mean.net_usd_month;
        new.mean.sent_per_second = l.mean.sent_per_second;
        new.mean.received_per_second = l.mean.received_per_second;
        new.mean.traffic = std::mem::take(&mut l.mean.traffic);
    }
    (l.mean, l.traffic_windows) = (new.mean, new.traffic_windows.min(need));
    settle(&mut l.mean, l.traffic_windows >= need);
    Some(l.mean.usd_month)
}

fn settle(mean: &mut WorkloadReport, traffic_exact: bool) {
    mean.usd_month = mean.cpu_usd_month + mean.memory_usd_month + mean.net_usd_month;
    mean.traffic_exact = traffic_exact;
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
        sent_per_second: 0.0,
        received_per_second: 0.0,
        usd_month: 0.0,
        baseline_usd_month: None,
        verdict: Verdict::Normal,
        explanation: String::new(),
        undecided: false,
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
        // The more windows, the less is left to chance.
        if let Some(now) = now {
            f.error = now.error / n.sqrt();
        }
    }
    m.known_exes.extend(w.known_exes.iter().cloned());
    let room = MANY_PEERS.saturating_sub(m.known_peers.len());
    let new: Vec<String> = w
        .known_peers
        .difference(&m.known_peers)
        .take(room)
        .cloned()
        .collect();
    m.known_peers.extend(new);
    m.known_habits.extend(w.known_habits.iter().cloned());
}

fn blend_traffic(m: &mut WorkloadReport, w: &WorkloadReport, n: f64) {
    mix(&mut m.net_usd_month, w.net_usd_month, n);
    mix(&mut m.sent_per_second, w.sent_per_second, n);
    mix(&mut m.received_per_second, w.received_per_second, n);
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
/// What was saved before, or a fresh start. A node that lost power can leave half a
/// file behind: it is put aside, or the agent would never start there again.
pub fn load_state<T: DeserializeOwned + Default>(path: &Path) -> Result<T> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    serde_json::from_slice(&bytes).or_else(|e| {
        let aside = path.with_extension("damaged");
        fs::rename(path, &aside).with_context(|| format!("move {} away", path.display()))?;
        eprintln!(
            "{} is damaged ({e}); starting anew, it is kept as {}",
            path.display(),
            aside.display()
        );
        Ok(T::default())
    })
}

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
            b.observe(&report("w", usd, "/a", "normal"), 3, 0);
        }
        assert!((b.known(3)["w"].usd_month - 20.0).abs() < 1e-9);
        assert_eq!(b.learning(3), 0);
    }

    #[test]
    fn jobs_with_a_new_name_each_time_do_not_fill_the_memory() {
        let mut b = Baseline::default();
        let mut at = |time: u64, name: &str| {
            let mut r = report(name, 1.0, "/a", "normal");
            r.unix_time = time;
            b.observe(&r, 2, 0)
        };
        assert!(!at(1, "shop/api").learned);
        assert!(at(2, "shop/api").learned);
        assert!(!at(3, "shop/api").learned);
        for i in 0..3000 {
            at(10 + i, &format!("ci/runner-{i}"));
        }
        assert_eq!(b.workloads.len(), MOST);
        assert!(
            b.known(2).contains_key("shop/api"),
            "what is known goes last"
        );
        assert!(
            b.workloads.contains_key("ci/runner-2999") && !b.workloads.contains_key("ci/runner-5")
        );
    }

    #[test]
    fn drift_and_attacks_do_not_become_normal() {
        let mut b = Baseline::default();
        b.observe(&report("w", 10.0, "/a", "normal"), 2, 0);
        assert!(
            !b.observe(&report("w", 99.0, "/tmp/miner", "suspicious_process"), 2, 0)
                .changed
        );
        b.observe(&report("w", 10.0, "/b", "normal"), 2, 0);
        assert!(
            !b.observe(&report("w", 500.0, "/c", "normal"), 2, 0).changed,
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
        b.observe(&r, 2, 0);
        b.observe(&r, 2, 0);
        let k = b.known(2);
        assert_eq!((k["w"].cpu_usd_month, k["w"].net_usd_month), (10.0, 0.0));
        assert!(!k["w"].traffic_exact);
        // Traffic may catch up later, when there is budget for it.
        r.workloads[0].traffic_exact = true;
        b.observe(&r, 2, 0);
        b.observe(&r, 2, 0);
        let k = b.known(2);
        assert!(k["w"].traffic_exact);
        assert_eq!((k["w"].cpu_usd_month, k["w"].net_usd_month), (10.0, 999.0));
    }

    /// A day has 24 windows here. Returns the day on which a level was accepted.
    fn days(b: &mut Baseline, days: std::ops::Range<u64>, usd: impl Fn(u64) -> f64) -> Option<u64> {
        for hour in days.start * 24..days.end * 24 {
            let known = b.known(24)["w"].usd_month;
            let usd = usd(hour % 24);
            let verdict = if grew(usd - known, known) {
                "code_regression"
            } else {
                "normal"
            };
            let mut r = report("w", usd, "/a", verdict);
            r.unix_time = hour * 3600;
            let lesson = b.observe(&r, 24, 7 * DAY);
            if !lesson.accepted.is_empty() {
                return Some(hour / 24);
            }
        }
        None
    }

    fn learned(usd: f64) -> Baseline {
        let mut b = Baseline::default();
        for hour in 0..24 {
            let mut r = report("w", usd, "/a", "normal");
            r.unix_time = 24 * 3600 + hour * 3600;
            b.observe(&r, 24, 7 * DAY);
        }
        b
    }

    #[test]
    fn a_level_that_lasts_a_week_is_normal_whether_higher_or_lower() {
        let mut b = learned(10.0);
        assert_eq!(days(&mut b, 2..20, |_| 20.0), Some(9));
        assert!((b.known(24)["w"].usd_month - 20.0).abs() < 1e-9);
        assert_eq!(
            days(&mut b, 10..30, |_| 10.0),
            Some(17),
            "somebody fixed it"
        );
        assert!((b.known(24)["w"].usd_month - 10.0).abs() < 1e-9);
        // Dearer by day only: still a new level, not one that ends every night.
        let by_day = |hour| if (8..20).contains(&hour) { 30.0 } else { 10.0 };
        assert_eq!(days(&mut b, 18..40, by_day), Some(25));
        assert!((b.known(24)["w"].usd_month - 20.0).abs() < 1.0);
    }

    #[test]
    fn what_ends_before_leaves_no_trace() {
        let mut b = learned(10.0);
        assert_eq!(days(&mut b, 2..8, |_| 20.0), None);
        assert_eq!(days(&mut b, 8..10, |_| 10.0), None);
        assert!(b.workloads["w"].shift.is_none());
        assert_eq!(days(&mut b, 10..16, |_| 20.0), None, "counted anew");
        assert_eq!(b.known(24)["w"].usd_month, 10.0);
        // An agent that was away for days has not seen what it would accept.
        let mut b = learned(10.0);
        assert_eq!(days(&mut b, 2..4, |_| 20.0), None);
        assert_eq!(days(&mut b, 12..15, |_| 20.0), None);
    }

    #[test]
    fn an_attack_never_becomes_normal_and_the_dead_are_forgotten() {
        let mut b = learned(10.0);
        for hour in 48..24 * 20 {
            let mut r = report("w", 90.0, "/tmp/miner", "suspicious_process");
            r.unix_time = hour * 3600;
            assert!(b.observe(&r, 24, 7 * DAY).accepted.is_empty());
        }
        assert_eq!(b.known(24)["w"].usd_month, 10.0);
        assert!(!b.known(24)["w"].known_exes.contains("/tmp/miner"));
        let mut other = report("x", 1.0, "/b", "normal");
        other.unix_time = 24 * 3600 * 60;
        b.observe(&other, 24, 7 * DAY);
        assert_eq!(b.workloads.keys().collect::<Vec<_>>(), ["x"]);
    }

    #[test]
    fn survives_a_restart_and_a_damaged_file() {
        let dir = std::env::temp_dir().join(format!("crb-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("baseline.json");
        let mut b = Baseline::load(&f).unwrap();
        b.observe(&report("w", 7.0, "/a", "normal"), 1, 0);
        b.save(&f).unwrap();
        assert_eq!(Baseline::load(&f).unwrap().known(1)["w"].usd_month, 7.0);
        fs::write(&f, "{").unwrap();
        // Learning again is better than an agent that never starts on that node.
        assert!(Baseline::load(&f).unwrap().workloads.is_empty());
        let aside = f.with_extension("damaged");
        assert_eq!(
            fs::read(aside).unwrap(),
            b"{",
            "kept for whoever wants to know"
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
