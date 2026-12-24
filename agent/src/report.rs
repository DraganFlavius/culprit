// SPDX-License-Identifier: Apache-2.0
//! Terminal and HTML output. Process names and paths come from the observed
//! machine, so an attacker can choose them: every dynamic string is escaped.

use std::fmt::Write;

use crate::{
    analyze::{FunctionCost, Report, TrafficCost, Verdict, WorkloadReport, NOTABLE_BYTES},
    config::UNKNOWN,
    governor::Level,
};

/// Functions below this share of their workload are sampling dust.
const MIN_SHARE: f64 = 0.02;

fn label(v: Verdict) -> (&'static str, &'static str, &'static str) {
    match v {
        Verdict::SuspiciousProcess => ("crit", "▲", "Attack suspected"),
        Verdict::CodeRegression => ("warn", "◆", "Code regression"),
        Verdict::CostlyTraffic => ("warn", "⇄", "Costly traffic"),
        Verdict::MemoryGrowth => ("warn", "▤", "Memory growth"),
        Verdict::Normal => ("good", "✓", "Normal"),
    }
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c if c.is_control() => o.push('\u{fffd}'),
            c => o.push(c),
        }
    }
    o
}

fn plain(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// Healthy and nearly free: summed in one line instead of listed.
const MINOR_USD: f64 = 0.50;

fn is_minor(w: &WorkloadReport) -> bool {
    w.verdict == Verdict::Normal
        && w.usd_month < MINOR_USD
        && w.baseline_usd_month.unwrap_or(0.0) < MINOR_USD
        && !w
            .traffic
            .iter()
            .any(|t| t.class == UNKNOWN && t.tx_bytes + t.rx_bytes >= NOTABLE_BYTES)
}

fn minor_line(r: &Report) -> Option<String> {
    let minor: Vec<_> = r.workloads.iter().filter(|w| is_minor(w)).collect();
    let total: f64 = minor.iter().map(|w| w.usd_month).sum();
    let s = if minor.len() == 1 { "" } else { "s" };
    (!minor.is_empty()).then(|| {
        format!(
            "{} more workload{s} under ${MINOR_USD:.2}/month, ${total:.2} together, nothing unusual",
            minor.len()
        )
    })
}

fn ordered(r: &Report) -> Vec<&WorkloadReport> {
    let mut v: Vec<_> = r.workloads.iter().filter(|w| !is_minor(w)).collect();
    v.sort_by_key(|w| w.verdict != Verdict::SuspiciousProcess); // stable: cost order kept
    v
}

fn bytes(n: u64) -> String {
    match n {
        0..=1023 => format!("{n} B"),
        1024..=1_048_575 => format!("{:.1} KiB", n as f64 / 1024.0),
        1_048_576..=1_073_741_823 => format!("{:.1} MiB", n as f64 / 1_048_576.0),
        _ => format!("{:.2} GiB", n as f64 / 1_073_741_824.0),
    }
}

pub fn text(r: &Report) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "\n{}: ${:.2}/month, {} vCPU, observed {:.0}s at {} Hz",
        plain(&r.node),
        r.node_usd_month,
        r.vcpus,
        r.seconds,
        r.hz
    );
    for w in ordered(r) {
        let (_, icon, name) = label(w.verdict);
        let was = w
            .baseline_usd_month
            .map(|b| format!(" (was ${b:.2})"))
            .unwrap_or_default();
        let _ = writeln!(
            o,
            "\n{icon} {name}: {}  ${:.2}/month{was}\n  {}",
            plain(&w.name),
            w.usd_month,
            plain(&w.explanation)
        );
        if let Some(m) = memory(w) {
            let _ = writeln!(o, "    mem {m}");
        }
        for f in notable(w).take(4) {
            let _ = writeln!(
                o,
                "    cpu {:>14}  net {:>14}  {}  {}",
                dollars(f.usd_month, f.error),
                dollars(f.net_usd_month, f.net_error),
                plain(&f.name),
                plain(f.location.as_deref().unwrap_or(""))
            );
        }
        for t in &w.traffic {
            let _ = writeln!(
                o,
                "    net {:>8}  {}  tx {} rx {}  {}",
                price(t),
                plain(&t.class),
                bytes(t.tx_bytes),
                bytes(t.rx_bytes),
                plain(&route(t))
            );
        }
        for k in w.risks.iter().filter(|k| k.score >= 25) {
            let _ = writeln!(
                o,
                "    risk {}/100  {} (pid {})  {}",
                k.score,
                plain(&k.exe),
                k.pid,
                plain(&k.reasons.join("; "))
            );
        }
    }
    if let Some(line) = minor_line(r) {
        let _ = writeln!(o, "\n{line}");
    }
    let _ = writeln!(
        o,
        "\nIdle: {}, ${:.2}/month. Agent: ${:.2}/month.",
        idle(r),
        r.idle_usd_month,
        r.agent_usd_month
    );
    for (name, value) in quality(r) {
        let _ = writeln!(o, "{name}: {}", plain(&value));
    }
    o
}

/// "1.20 GiB on average", when memory has a price.
fn memory(w: &WorkloadReport) -> Option<String> {
    (w.memory_usd_month >= 0.005).then(|| {
        format!(
            "${:.2}  {:.2} GiB on average",
            w.memory_usd_month, w.memory_gib
        )
    })
}

fn idle(r: &Report) -> String {
    let cores = format!("{:.2} of {} cores", r.idle_cores, r.vcpus);
    if r.memory_usd_month > 0.0 {
        format!(
            "{cores} and {:.1} of {:.1} GiB",
            r.idle_memory_gib, r.memory_gib
        )
    } else {
        cores
    }
}

/// Functions worth a line, by CPU and network together.
fn notable(w: &WorkloadReport) -> impl Iterator<Item = &FunctionCost> {
    let floor = (w.usd_month * MIN_SHARE).max(0.005);
    w.functions.iter().filter(move |f| f.total() >= floor)
}

fn dollars(v: f64, error: f64) -> String {
    match (v, error * 100.0) {
        (v, _) if v < 0.005 => "-".into(),
        (_, e) if e < 0.5 => format!("${v:.2} ±<1%"),
        (_, e) => format!("${v:.2} ±{e:.0}%"),
    }
}

fn price(t: &TrafficCost) -> String {
    if t.class == UNKNOWN {
        "?".into() // counted, never guessed
    } else {
        format!("${:.2}", t.usd_month)
    }
}

/// "sending function to busiest peer", as far as both are known.
fn route(t: &TrafficCost) -> String {
    match (&t.top_function, &t.top_peer) {
        (Some(f), Some(p)) => format!("{f} to {p}"),
        (Some(x), None) | (None, Some(x)) => x.clone(),
        (None, None) => String::new(),
    }
}

/// What a reader needs to decide how far to trust the numbers.
fn quality(r: &Report) -> Vec<(&'static str, String)> {
    let q = &r.quality;
    let o = &q.overhead;
    let mut v = vec![
        (
            "Overhead",
            format!(
                "{:.2}% of the node, measured (probes {:.2}%, daemon {:.2}%); budget {}%",
                o.probes_percent + o.daemon_percent,
                o.probes_percent,
                o.daemon_percent,
                o.budget_percent
            ),
        ),
        ("Detail", o.level.describe().to_string()),
        (
            "Lost",
            if q.lost.is_empty() {
                "nothing".into()
            } else {
                let items: Vec<_> = q
                    .lost
                    .iter()
                    .map(|(k, n)| format!("{n} {}", k.replace('_', " ")))
                    .collect();
                items.join(", ")
            },
        ),
        ("Address translation", q.nat.clone()),
    ];
    if q.unpriced_bytes >= NOTABLE_BYTES {
        v.push((
            "Not priced",
            format!(
                "{} to private addresses whose zone is unknown; declare their CIDR",
                bytes(q.unpriced_bytes)
            ),
        ));
    }
    if let Some(k) = &q.kubernetes {
        v.push(("Kubernetes", k.clone()));
    }
    if q.hidden_processes > 0 {
        v.push((
            "Hidden",
            format!(
                "{} processes may not be looked at, because AppArmor or SELinux confines the agent: \
                 their functions have no names and an attack in them can be missed",
                q.hidden_processes
            ),
        ));
    }
    if q.export_lost_rows > 0 {
        v.push((
            "Export",
            format!(
                "{} rows dropped because the spool was full",
                q.export_lost_rows
            ),
        ));
    }
    v
}

const CSS: &str = "\
:root{color-scheme:light dark;--bg:#f5f5f3;--card:#fff;--ink:#191919;--dim:#5f5f5f;--line:#e2e2df;--cpu:#257de0;--net:#f47230;--mem:#00b894;--was:#b9b9b4;--crit:#dc3c3d;--warn:#fbb315;--good:#0aac23}
@media(prefers-color-scheme:dark){:root{--bg:#111;--card:#191919;--ink:#efefef;--dim:#9c9c9c;--line:#303030;--cpu:#338ced;--net:#e76624;--mem:#00a888;--was:#5c5c5c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{max-width:760px;margin:0 auto;padding:28px 16px 48px}
h1{font-size:1.6rem;line-height:1.25;margin:0 0 8px;text-wrap:balance}h2{font-size:1.05rem;margin:0;overflow-wrap:anywhere}
p,li{overflow-wrap:anywhere}p{margin:0}.dim{color:var(--dim)}.small{font-size:.86rem}
.sum{display:grid;grid-template-columns:repeat(3,1fr);gap:1px;background:var(--line);border:1px solid var(--line);border-radius:10px;overflow:hidden;margin:20px 0}
.sum div{background:var(--card);padding:12px}.sum b{display:block;font-size:1.25rem;font-variant-numeric:tabular-nums}
.key{display:flex;gap:16px;flex-wrap:wrap;margin:0 0 12px}.key i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px}
article{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin:0 0 12px}
.top{display:flex;justify-content:space-between;gap:12px;align-items:baseline;flex-wrap:wrap}
.tag{font-size:.86rem;font-weight:600;white-space:nowrap}.tag i{font-style:normal;margin-right:5px}
.crit i{color:var(--crit)}.warn i{color:var(--warn)}.good i{color:var(--good)}
.money{font-size:1.5rem;font-weight:650;font-variant-numeric:tabular-nums;margin:6px 0 2px}.money small{font-size:.9rem;font-weight:400;color:var(--dim)}
.bars{margin:12px 0 4px;display:grid;grid-template-columns:auto 1fr;gap:4px 10px;align-items:center;font-size:.8rem;color:var(--dim)}
.bar{display:flex;gap:2px;height:14px}.bar span{height:100%;min-width:2px}.bar span:last-child{border-radius:0 4px 4px 0}
details{margin-top:12px;border-top:1px solid var(--line);padding-top:10px}summary{cursor:pointer;font-size:.9rem;min-height:28px}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.86rem;margin-top:8px}
th{font-weight:500;color:var(--dim);text-align:left}td,th{padding:6px 10px 6px 0;border-bottom:1px solid var(--line);vertical-align:top}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}code{font:.92em ui-monospace,monospace;overflow-wrap:anywhere}
ul{margin:10px 0 0;padding-left:20px}section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin-top:20px}section th{width:34%}section tr:last-child th,section tr:last-child td{border:0}footer{margin-top:16px}footer p+p{margin-top:8px}";

pub fn html(r: &Report) -> String {
    let mut o = String::with_capacity(16 * 1024);
    let max = r
        .workloads
        .iter()
        .flat_map(|w| [w.usd_month, w.baseline_usd_month.unwrap_or(0.0)])
        .fold(0.01, f64::max);
    let _ = write!(
        o,
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none';style-src 'unsafe-inline'\">\
         <title>Cost and risk report</title><style>{CSS}</style></head><body><main>"
    );
    let _ = write!(
        o,
        "<h1>{}</h1><p class=\"dim\">{}. Observed for {:.0} seconds; monthly figures assume this rate holds.</p>",
        headline(r), esc(&r.node), r.seconds
    );
    let _ = write!(
        o,
        "<div class=\"sum\"><div><b>${:.2}</b><span class=\"small dim\">node per month</span></div>\
         <div><b>${:.2}</b><span class=\"small dim\">of it sits idle</span></div>\
         <div><b>${:.2}</b><span class=\"small dim\">network on top</span></div></div>",
        r.node_usd_month, r.idle_usd_month, r.net_usd_month
    );
    let memory_key = if r.memory_usd_month > 0.0 {
        "<span><i style=\"background:var(--mem)\"></i>Memory</span>"
    } else {
        ""
    };
    let _ = write!(
        o,
        "<p class=\"key small dim\"><span><i style=\"background:var(--cpu)\"></i>CPU</span>{memory_key}\
         <span><i style=\"background:var(--net)\"></i>Network</span>\
         <span><i style=\"background:var(--was)\"></i>Baseline</span></p>",
    );
    for w in ordered(r) {
        card(&mut o, w, max);
    }
    if let Some(line) = minor_line(r) {
        let _ = write!(o, "<p class=\"small dim\">{}.</p>", esc(&line));
    }
    o.push_str("<section class=\"small\"><h2>How far to trust this</h2><table>");
    for (name, value) in quality(r) {
        let _ = write!(o, "<tr><th>{name}</th><td>{}</td></tr>", esc(&value));
    }
    let bytes_are = if r.quality.overhead.level < Level::EstimatedNetwork {
        "Network bytes are counted, not sampled."
    } else {
        "Network bytes in this window are not exact; see Detail."
    };
    let _ = write!(
        o,
        "</table></section><footer class=\"small dim\"><p>Workload CPU is the kernel's own accounting, so it is exact. \
         Function costs split that total using CPU samples; ± is the 95% sampling error. {bytes_are}</p></footer></main></body></html>"
    );
    o
}

fn headline(r: &Report) -> String {
    let n = |v| r.workloads.iter().filter(|w| w.verdict == v).count();
    let (attacks, costs) = (
        n(Verdict::SuspiciousProcess),
        n(Verdict::CodeRegression) + n(Verdict::CostlyTraffic) + n(Verdict::MemoryGrowth),
    );
    let s = |n: usize| if n == 1 { "" } else { "s" };
    match (attacks, costs) {
        (0, 0) => "Nothing unusual on this node".into(),
        (0, c) => format!("{c} workload{} got more expensive, no attack found", s(c)),
        (a, 0) => format!("{a} suspected attack{} on this node", s(a)),
        (a, c) => format!(
            "{a} suspected attack{} and {c} ordinary cost increase{}",
            s(a),
            s(c)
        ),
    }
}

fn card(o: &mut String, w: &WorkloadReport, max: f64) {
    let (class, icon, name) = label(w.verdict);
    let was = w
        .baseline_usd_month
        .map(|b| format!(" <small>per month, was ${b:.2}</small>"))
        .unwrap_or_else(|| " <small>per month</small>".into());
    let pct = |v: f64| (v / max * 100.0).clamp(0.0, 100.0);
    let _ = write!(
        o,
        "<article><div class=\"top\"><h2>{}</h2><span class=\"tag {class}\"><i>{icon}</i>{name}</span></div>\
         <p class=\"money\">${:.2}{was}</p><p>{}.</p><div class=\"bars\">",
        esc(&w.name), w.usd_month, esc(&w.explanation)
    );
    if let Some(b) = w.baseline_usd_month {
        let _ = write!(
            o,
            "<span>Before</span><div class=\"bar\"><span title=\"${b:.2}\" style=\"width:{:.2}%;background:var(--was)\"></span></div>",
            pct(b)
        );
    }
    o.push_str("<span>Now</span><div class=\"bar\">");
    for (v, var, what) in [
        (w.cpu_usd_month, "cpu", "CPU"),
        (w.memory_usd_month, "mem", "Memory"),
        (w.net_usd_month, "net", "Network"),
    ] {
        if v >= 0.005 {
            let _ = write!(
                o,
                "<span title=\"{what} ${v:.2}\" style=\"width:{:.2}%;background:var(--{var})\"></span>",
                pct(v)
            );
        }
    }
    o.push_str("</div></div>");
    if let Some(k) = w.risks.first().filter(|k| k.score >= 25) {
        let _ = write!(
            o,
            "<ul>{}</ul>",
            k.reasons
                .iter()
                .map(|r| format!("<li>{}</li>", esc(r)))
                .collect::<String>()
        );
    }
    if let Some(m) = memory(w) {
        let _ = write!(o, "<p class=\"small dim\">Memory {m}.</p>");
    }
    o.push_str("<details><summary>Functions and traffic</summary><div class=\"scroll\"><table><tr><th>Function, per month</th><th class=\"n\">CPU</th><th class=\"n\">Network</th></tr>");
    for f in notable(w) {
        let _ = write!(
            o,
            "<tr><td><code>{}</code>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>",
            esc(&f.name),
            f.location
                .as_ref()
                .map(|l| format!("<br><span class=\"dim\">{}</span>", esc(l)))
                .unwrap_or_default(),
            esc(&dollars(f.usd_month, f.error)),
            esc(&dollars(f.net_usd_month, f.net_error))
        );
    }
    o.push_str("</table>");
    if !w.traffic.is_empty() {
        o.push_str("<table><tr><th>Traffic</th><th class=\"n\">Sent</th><th class=\"n\">Received</th><th class=\"n\">$ per month</th></tr>");
        for t in &w.traffic {
            let _ = write!(
                o,
                "<tr><td>{}{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>",
                esc(&t.class),
                Some(route(t)).filter(|x| !x.is_empty()).map(|x| format!("<br><code class=\"dim\">{}</code>", esc(&x))).unwrap_or_default(),
                bytes(t.tx_bytes), bytes(t.rx_bytes), price(t).trim_start_matches('$')
            );
        }
        o.push_str("</table>");
    }
    o.push_str("</div></details></article>");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(text: &str) -> Report {
        serde_json::from_value(serde_json::json!({
            "node": text, "node_usd_month": 1.0, "vcpus": 1, "seconds": 1.0, "hz": 49, "idle_cores": 0.0,
            "idle_usd_month": 0.0, "agent_cores": 0.0, "agent_usd_month": 0.0, "net_usd_month": 0.0,
            "quality": { "overhead": { "probes_percent": 0.2, "daemon_percent": 0.3, "budget_percent": 1.0, "level": "full" },
                "nat": text, "kubernetes": text, "lost": {}, "unpriced_bytes": 5_000_000, "export_lost_rows": 0, "hidden_processes": 2 },
            "workloads": [{ "name": text, "cores": 0.0, "cpu_usd_month": 1.0, "net_usd_month": 0.0,
                "usd_month": 1.0, "baseline_usd_month": null, "verdict": "suspicious_process", "explanation": text,
                "functions": [{ "name": text, "location": text, "cores": 1.0, "usd_month": 1.0, "error": 0.1, "baseline_usd_month": null }],
                "traffic": [{ "class": UNKNOWN, "tx_bytes": 2048, "rx_bytes": 0, "usd_month": 0.0, "top_function": text, "top_peer": text }],
                "risks": [{ "pid": 1, "exe": text, "score": 90, "cores": 0.0, "usd_month": 1.0, "reasons": [text] }],
                "known_exes": [], "known_peers": [] }]
        }))
        .unwrap()
    }

    #[test]
    fn cheap_healthy_workloads_share_one_line_but_never_hide_a_finding() {
        let mut r = sample("big");
        for (name, verdict) in [
            ("tiny-a", Verdict::Normal),
            ("tiny-b", Verdict::Normal),
            ("tiny-bad", Verdict::SuspiciousProcess),
        ] {
            let mut w = r.workloads[0].clone();
            (w.name, w.verdict, w.usd_month) = (name.into(), verdict, 0.01);
            w.traffic.clear();
            r.workloads.push(w);
        }
        for out in [text(&r), html(&r)] {
            assert!(out.contains("2 more workloads under $0.50/month, $0.02 together"));
            assert!(!out.contains("tiny-a") && out.contains("tiny-bad"));
        }
    }

    #[test]
    fn hostile_process_names_cannot_inject_markup() {
        let r = sample("/tmp/<script>alert(1)</script>\"'\u{1b}[31m");
        assert!(!html(&r).contains("<script"));
        assert!(!text(&r).contains('\u{1b}'), "terminal escape leaked");
    }

    #[test]
    fn every_report_says_how_far_to_trust_it() {
        let mut r = sample("x");
        r.quality.lost.insert("network_bytes".into(), 512);
        r.quality.overhead.level = Level::EstimatedNetwork;
        for out in [text(&r), html(&r)] {
            assert!(out.contains("0.50% of the node"), "{out}");
            assert!(out.contains("512 network bytes"));
            assert!(out.contains("estimated from 1 call in 8"));
            assert!(out.contains("zone is unknown"));
        }
        assert!(html(&r).contains("are not exact"));
        assert!(
            !text(&r).contains("$0.00  unknown-zone"),
            "an unknown price is not zero"
        );
    }
}
