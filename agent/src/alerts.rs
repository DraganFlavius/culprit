// SPDX-License-Identifier: Apache-2.0
//! Turns window-by-window verdicts into findings worth waking someone for.
//! An attack counts at once. A cost change must last: a rollout, a cron job or a
//! cold cache makes one window expensive and is nobody's problem.

use std::collections::HashMap;

use crate::analyze::{Report, Verdict};

#[derive(Default)]
struct State {
    open: Option<Verdict>,
    pending: Option<(Verdict, u32)>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Change {
    pub workload: usize,
    pub from: Verdict,
    pub to: Verdict,
}

#[derive(Default)]
pub struct Tracker {
    states: HashMap<String, State>,
}

impl Tracker {
    /// Rewrites each verdict to the confirmed one and returns what changed.
    pub fn settle(&mut self, r: &mut Report, need: u32) -> Vec<Change> {
        let mut changes = Vec::new();
        for (i, w) in r.workloads.iter_mut().enumerate() {
            let s = self.states.entry(w.name.clone()).or_default();
            let open = s.open.unwrap_or(Verdict::Normal);
            let seen = w.verdict;
            // Traffic that was not counted exactly cannot close a traffic finding,
            // and a question left open closes none.
            let uncounted = open == Verdict::CostlyTraffic && !w.traffic_exact;
            let blind = seen == Verdict::Normal && (uncounted || w.undecided);
            if seen == open || blind {
                s.pending = None;
                w.verdict = open;
                continue;
            }
            let count = match s.pending {
                Some((v, n)) if v == seen => n + 1,
                _ => 1,
            };
            if seen == Verdict::SuspiciousProcess || count >= need {
                (s.open, s.pending) = (Some(seen), None);
                changes.push(Change {
                    workload: i,
                    from: open,
                    to: seen,
                });
                continue;
            }
            s.pending = Some((seen, count));
            w.verdict = open;
            w.explanation = match seen {
                Verdict::Normal => format!("not seen for {count} of {need} windows"),
                _ => format!(
                    "{} (window {count} of {need} before this counts)",
                    w.explanation
                ),
            };
        }
        changes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Verdict::{
        CodeRegression as Code, CostlyTraffic as Traffic, Normal, SuspiciousProcess as Attack,
    };

    fn one(v: Verdict, exact: bool) -> Report {
        serde_json::from_value(serde_json::json!({
            "node": "n", "node_usd_month": 1.0, "vcpus": 1, "seconds": 60.0, "hz": 49, "idle_cores": 0.0,
            "idle_usd_month": 0.0, "agent_cores": 0.0, "agent_usd_month": 0.0, "net_usd_month": 0.0,
            "workloads": [{ "name": "w", "cores": 0.0, "cpu_usd_month": 0.0, "net_usd_month": 0.0,
                "traffic_exact": exact, "usd_month": 0.0, "baseline_usd_month": null, "verdict": v, "explanation": "",
                "functions": [], "traffic": [], "risks": [], "known_exes": [], "known_peers": [] }]
        }))
        .unwrap()
    }

    fn feed(seen: &[(Verdict, bool)]) -> (Vec<Verdict>, Vec<(Verdict, Verdict)>) {
        let (mut t, mut shown, mut events) = (Tracker::default(), vec![], vec![]);
        for (v, exact) in seen {
            let mut r = one(*v, *exact);
            events.extend(t.settle(&mut r, 3).into_iter().map(|c| (c.from, c.to)));
            shown.push(r.workloads[0].verdict);
        }
        (shown, events)
    }

    fn exact(v: &[Verdict]) -> Vec<(Verdict, bool)> {
        v.iter().map(|v| (*v, true)).collect()
    }

    #[test]
    fn a_rollout_spike_alarms_nobody() {
        let (shown, events) = feed(&exact(&[Normal, Code, Code, Normal, Code, Normal]));
        assert_eq!(shown, [Normal; 6]);
        assert!(events.is_empty());
    }

    #[test]
    fn a_lasting_regression_is_reported_once_and_closed_once() {
        let (_, events) = feed(&exact(&[
            Code, Code, Code, Code, Normal, Code, Normal, Normal, Normal, Normal,
        ]));
        assert_eq!(events, [(Normal, Code), (Code, Normal)]);
    }

    #[test]
    fn an_attack_never_waits() {
        let (shown, events) = feed(&exact(&[Normal, Attack]));
        assert_eq!(shown, [Normal, Attack]);
        assert_eq!(events, [(Normal, Attack)]);
    }

    #[test]
    fn not_looking_is_not_the_same_as_recovered() {
        let mut seen = exact(&[Traffic, Traffic, Traffic]);
        seen.extend([(Normal, false); 5]);
        let (shown, events) = feed(&seen);
        assert_eq!(shown.last(), Some(&Traffic));
        assert_eq!(events, [(Normal, Traffic)]);
    }

    #[test]
    fn an_open_question_closes_nothing() {
        let mut t = Tracker::default();
        let window = |t: &mut Tracker, verdict, undecided| {
            let mut r = one(verdict, true);
            r.workloads[0].undecided = undecided;
            t.settle(&mut r, 3).len()
        };
        let all: usize = (0..3).map(|_| window(&mut t, Code, false)).sum();
        assert_eq!(all, 1);
        let all: usize = (0..9).map(|_| window(&mut t, Normal, true)).sum();
        assert_eq!(all, 0, "still open");
        let all: usize = (0..3).map(|_| window(&mut t, Normal, false)).sum();
        assert_eq!(all, 1, "over");
    }
}
