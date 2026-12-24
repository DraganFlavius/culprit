// SPDX-License-Identifier: Apache-2.0
//! Prices, network classes, risk policy. No price is hard-coded: the engine
//! refuses to run without a price sheet, so a report can never show made-up money.

use std::{net::IpAddr, path::Path};

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::net::{contains, parse_cidr};

/// Private ranges. Inside them an address nobody declared is *unknown*, never
/// "internet": a wrong price is worse than a missing one.
const PRIVATE: [&str; 6] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "fc00::/7",
];

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub node: Node,
    pub internet: Rate,
    #[serde(default, rename = "class")]
    declared: Vec<Class>,
    #[serde(default)]
    pub kubernetes: Kubernetes,
    #[serde(default)]
    pub agent: Agent,
    #[serde(default)]
    pub risk: Risk,
    #[serde(default)]
    pub clickhouse: Option<ClickHouse>,
    #[serde(default)]
    pub otlp: Option<Otlp>,
    /// (class, CIDR) learned from the cluster at run time.
    #[serde(skip)]
    learned: Vec<(u16, String)>,
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Node {
    /// What this node really costs per hour (spot, savings plan or on-demand).
    pub hourly_usd: f64,
    /// The part of `hourly_usd` that pays for one GiB of memory. Zero: CPU stands
    /// for the whole price.
    #[serde(default)]
    pub memory_usd_per_gib_hour: f64,
    pub label: String,
    /// Copied to every exported row. The zone is learned from Kubernetes.
    #[serde(default)]
    pub cluster: String,
    #[serde(default)]
    pub zone: String,
}

#[derive(Deserialize, Debug, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    pub tx_usd_per_gb: f64,
    pub rx_usd_per_gb: f64,
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Class {
    pub name: String,
    #[serde(default)]
    pub cidrs: Vec<String>,
    pub tx_usd_per_gb: f64,
    pub rx_usd_per_gb: f64,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Kubernetes {
    /// Virtual Service ranges. Only needed when a declared class covers them.
    pub service_cidrs: Vec<String>,
    /// Classes that nodes in our own zone, and in other zones, belong to.
    pub same_zone_class: Option<String>,
    pub cross_zone_class: Option<String>,
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct Agent {
    /// Percent of the node's CPU the agent may use before it sheds detail.
    pub budget_percent: f64,
    pub hz: u64,
    pub window_seconds: u64,
    /// Windows observed before a workload is compared with its own past.
    pub learn_windows: u32,
    /// Consecutive windows a cost change must last before it is reported.
    pub confirm_windows: u32,
    /// After so many days at another level, that level is normal. Zero: never.
    pub accept_after_days: u32,
    /// Read the method tables in a JVM's memory. Without them Java functions
    /// have no names; everything else about a Java workload stays the same.
    pub java_names: bool,
    /// Bring the top of a sampled thread's stack along to find callers. Without
    /// it only code with frame pointers is attributed correctly.
    pub copy_stacks: bool,
}

impl Default for Agent {
    fn default() -> Self {
        Self {
            budget_percent: 1.0,
            hz: 49,
            window_seconds: 60,
            learn_windows: 60,
            confirm_windows: 3,
            accept_after_days: 7,
            java_names: true,
            copy_stacks: true,
        }
    }
}

/// The password comes from CLICKHOUSE_PASSWORD, never from this file.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct ClickHouse {
    pub url: String,
    /// One row per workload and window.
    pub table: String,
    /// One row per function, workload and window. Not exported when absent.
    #[serde(default)]
    pub functions_table: Option<String>,
    #[serde(default = "default_user")]
    pub user: String,
    #[serde(default = "default_spool")]
    pub spool_mib: u64,
    /// Certificates to trust besides the public ones, as PEM.
    #[serde(default)]
    pub ca: String,
}

/// Secrets come from OTEL_EXPORTER_OTLP_HEADERS, never from this file.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Otlp {
    /// Without "/v1/metrics" at the end.
    pub url: String,
    /// Many functions make many series. Costs per workload are always sent.
    #[serde(default = "yes")]
    pub functions: bool,
    #[serde(default = "default_spool")]
    pub spool_mib: u64,
    #[serde(default)]
    pub ca: String,
}
fn yes() -> bool {
    true
}
fn default_user() -> String {
    "default".into()
}
fn default_spool() -> u64 {
    64
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct Risk {
    pub sensitive_paths: Vec<String>,
    pub writable_dirs: Vec<String>,
    pub mining_ports: Vec<u16>,
    pub metadata_addrs: Vec<String>,
    /// Workloads whose job is to look suspicious (Cilium, Falco). Exact names, or
    /// a prefix ending in `*`. Their cost is still reported.
    pub trusted_workloads: Vec<String>,
}

impl Risk {
    pub fn trusts(&self, workload: &str) -> bool {
        self.trusted_workloads
            .iter()
            .any(|t| match t.strip_suffix('*') {
                Some(prefix) => workload.starts_with(prefix),
                None => t == workload,
            })
    }
}

impl Default for Risk {
    fn default() -> Self {
        let own = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
        Self {
            sensitive_paths: own(&[
                "/etc/shadow",
                "/var/run/secrets/kubernetes.io/serviceaccount/token",
                "/run/secrets/kubernetes.io/serviceaccount/token",
                "/root/.aws/credentials",
            ]),
            writable_dirs: own(&["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"]),
            mining_ports: vec![3333, 4444, 5555, 7777, 14433, 14444, 45700],
            metadata_addrs: own(&["169.254.169.254", "fd00:ec2::254"]),
            trusted_workloads: vec![],
        }
    }
}

pub const LOOPBACK: &str = "loopback";
pub const UNKNOWN: &str = "unknown-zone";

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read price sheet {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("price sheet {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut c: Self = toml::from_str(text)?;
        let mut rates = vec![
            c.internet.tx_usd_per_gb,
            c.internet.rx_usd_per_gb,
            c.node.hourly_usd,
            c.node.memory_usd_per_gib_hour,
        ];
        rates.extend(
            c.declared
                .iter()
                .flat_map(|c| [c.tx_usd_per_gb, c.rx_usd_per_gb]),
        );
        anyhow::ensure!(
            rates.iter().all(|r| r.is_finite() && *r >= 0.0),
            "prices must be finite and non-negative"
        );
        anyhow::ensure!((1..=999).contains(&c.agent.hz), "agent.hz must be 1..=999");
        anyhow::ensure!(
            c.agent.window_seconds >= 5,
            "agent.window_seconds must be at least 5"
        );
        anyhow::ensure!(
            c.agent.budget_percent > 0.0 && c.agent.budget_percent <= 100.0,
            "agent.budget_percent must be in (0, 100]"
        );
        let urls = [
            c.clickhouse.as_ref().map(|t| &t.url),
            c.otlp.as_ref().map(|t| &t.url),
        ];
        for url in urls.into_iter().flatten() {
            let ok = reqwest::Url::parse(url).is_ok_and(|u| u.scheme().starts_with("http"));
            anyhow::ensure!(ok, "export needs an address like http://host:port");
        }
        if let Some(ch) = &c.clickhouse {
            let ok = |ch: char| ch.is_ascii_alphanumeric() || ch == '_' || ch == '.';
            anyhow::ensure!(
                !ch.table.is_empty() && ch.table.chars().all(ok),
                "clickhouse.table may contain only letters, digits, _ and ."
            );
        }
        let free = |name: &str, cidrs: &[&str]| Class {
            name: name.into(),
            cidrs: cidrs.iter().map(|s| s.to_string()).collect(),
            tx_usd_per_gb: 0.0,
            rx_usd_per_gb: 0.0,
        };
        // Class 0 is whatever no CIDR matched: the public internet.
        c.declared.insert(
            0,
            Class {
                tx_usd_per_gb: c.internet.tx_usd_per_gb,
                rx_usd_per_gb: c.internet.rx_usd_per_gb,
                ..free("internet", &[])
            },
        );
        c.declared.push(free(LOOPBACK, &["127.0.0.0/8", "::1/128"]));
        c.declared.push(free(UNKNOWN, &PRIVATE));
        let mut names: Vec<_> = c.declared.iter().map(|c| c.name.as_str()).collect();
        names.sort_unstable();
        anyhow::ensure!(
            names.windows(2).all(|w| w[0] != w[1]),
            "class names must be unique"
        );
        let k = &c.kubernetes;
        for name in [&k.same_zone_class, &k.cross_zone_class]
            .into_iter()
            .flatten()
        {
            anyhow::ensure!(
                c.class_id(name).is_some(),
                "[kubernetes] names unknown class {name}"
            );
        }
        for (_, cidr) in c.cidrs() {
            parse_cidr(cidr)?;
        }
        Ok(c)
    }

    pub fn classes(&self) -> &[Class] {
        &self.declared
    }

    pub fn class_id(&self, name: &str) -> Option<u16> {
        self.declared
            .iter()
            .position(|c| c.name == name)
            .map(|i| i as u16)
    }

    pub fn unknown_zone(&self) -> u16 {
        (self.declared.len() - 1) as u16
    }

    /// Replaces everything learned before.
    pub fn learn_cidrs(&mut self, cidrs: Vec<(u16, String)>) {
        self.learned = cidrs;
    }

    /// Adds to what is known; a range that changed hands gets its new class.
    pub fn learn_more_cidrs(&mut self, cidrs: Vec<(u16, String)>) {
        self.learned
            .retain(|(_, old)| !cidrs.iter().any(|(_, new)| new == old));
        self.learned.extend(cidrs);
    }

    /// Weakest first: an identical prefix later in the list wins.
    pub fn cidrs(&self) -> impl Iterator<Item = (u16, &str)> {
        let unknown = self.unknown_zone();
        let class = move |i: usize| {
            self.declared[i]
                .cidrs
                .iter()
                .map(move |n| (i as u16, n.as_str()))
        };
        class(usize::from(unknown))
            .chain(self.learned.iter().map(|(c, n)| (*c, n.as_str())))
            .chain((0..usize::from(unknown)).flat_map(class))
            .chain(
                self.kubernetes
                    .service_cidrs
                    .iter()
                    .map(move |n| (unknown, n.as_str())),
            )
    }

    /// Longest-prefix match, same answer as the kernel's trie.
    pub fn class_of(&self, ip: IpAddr) -> u16 {
        self.cidrs()
            .enumerate()
            .filter_map(|(order, (class, n))| {
                let cidr = parse_cidr(n).ok()?;
                contains(cidr, ip).then_some((cidr.1, order, class))
            })
            .max()
            .map_or(0, |(_, _, class)| class)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str =
        "[node]\nhourly_usd=0.1\nlabel='x'\n[internet]\ntx_usd_per_gb=0.09\nrx_usd_per_gb=0.0\n";

    fn class(name: &str, cidr: &str) -> String {
        format!(
            "[[class]]\nname='{name}'\ncidrs=['{cidr}']\ntx_usd_per_gb=0.01\nrx_usd_per_gb=0.01\n"
        )
    }

    fn name(c: &Config, ip: &str) -> String {
        c.classes()[usize::from(c.class_of(ip.parse().unwrap()))]
            .name
            .clone()
    }

    #[test]
    fn lookup_prefers_the_longest_prefix() {
        let t = format!(
            "{BASE}{}{}",
            class("vpc", "10.0.0.0/8"),
            class("same-az", "10.0.1.0/24")
        );
        let c = Config::parse(&t).unwrap();
        assert_eq!(name(&c, "10.0.1.9"), "same-az");
        assert_eq!(name(&c, "10.0.9.9"), "vpc");
        assert_eq!(name(&c, "203.0.113.50"), "internet");
        assert_eq!(name(&c, "127.0.0.1"), "loopback");
    }

    #[test]
    fn an_undeclared_private_address_is_never_billed_as_internet() {
        let c = Config::parse(&format!("{BASE}{}", class("same-az", "10.0.1.0/24"))).unwrap();
        for ip in [
            "10.96.0.20",
            "172.20.0.1",
            "192.168.7.7",
            "100.64.1.1",
            "fd12::1",
        ] {
            assert_eq!(name(&c, ip), UNKNOWN, "{ip}");
        }
    }

    #[test]
    fn service_range_wins_over_a_class_that_covers_it() {
        let t = format!(
            "{BASE}{}[kubernetes]\nservice_cidrs=['10.96.0.0/12']\n",
            class("vpc", "10.0.0.0/8")
        );
        let c = Config::parse(&t).unwrap();
        assert_eq!(name(&c, "10.96.0.20"), UNKNOWN);
        assert_eq!(name(&c, "10.1.0.20"), "vpc");
    }

    #[test]
    fn what_the_operator_declares_beats_what_the_cluster_says() {
        let mut c = Config::parse(&format!(
            "{BASE}{}{}",
            class("a", "10.0.1.0/24"),
            class("b", "10.0.2.0/24")
        ))
        .unwrap();
        c.learn_cidrs(vec![(2, "10.0.1.0/24".into()), (1, "10.0.3.0/24".into())]);
        assert_eq!(name(&c, "10.0.1.1"), "a");
        assert_eq!(name(&c, "10.0.3.1"), "a");
        // A node left, and its range now belongs to one in the other zone.
        c.learn_more_cidrs(vec![(2, "10.0.3.0/24".into()), (2, "10.0.4.0/24".into())]);
        assert_eq!(name(&c, "10.0.3.1"), "b");
        assert_eq!(name(&c, "10.0.4.1"), "b");
        assert_eq!(name(&c, "10.0.1.1"), "a");
    }

    #[test]
    fn bad_sheets_are_rejected() {
        for bad in [
            "[node]\nhourly_usd=0.1\nlabel='x'".to_string(),
            BASE.replace("0.1\n", "-1.0\n"),
            format!("{BASE}[kubernetes]\nsame_zone_class='nope'\n"),
            format!("{BASE}{}", class("internet", "1.0.0.0/8")),
            format!("{BASE}{}", class("x", "10.0.0.0/99")),
            format!("{BASE}[clickhouse]\nurl='http://x'\ntable='t; DROP'\n"),
            format!("{BASE}[otlp]\nurl='collector:4318'\n"),
            format!("{BASE}[otlp]\nurl='http://collector:4318'\npassword='x'\n"),
        ] {
            assert!(Config::parse(&bad).is_err(), "accepted: {bad}");
        }
    }
}
