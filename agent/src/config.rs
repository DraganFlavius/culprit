// SPDX-License-Identifier: Apache-2.0
//! Prices, network classes, risk policy. No price is hard-coded: the engine
//! refuses to run without a price sheet, so a report can never show made-up money.

use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    path::Path,
};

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
    /// Zero: only `types` say.
    #[serde(default)]
    pub hourly_usd: f64,
    /// The part of `hourly_usd` that pays for one GiB of memory. Zero: CPU stands
    /// for the whole price.
    #[serde(default)]
    pub memory_usd_per_gib_hour: f64,
    #[serde(default)]
    pub label: String,
    #[serde(default, rename = "type")]
    types: Vec<NodeType>,
    /// Copied to every exported row. The zone is learned from Kubernetes.
    #[serde(default)]
    pub cluster: String,
    #[serde(default)]
    pub zone: String,
}

/// The price of the nodes that have all of these labels.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
struct NodeType {
    labels: BTreeMap<String, String>,
    hourly_usd: f64,
    #[serde(default)]
    memory_usd_per_gib_hour: f64,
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
    /// Zone -> its subnets. For databases and other peers outside the cluster, and
    /// for large clusters, whose pods then need not be looked up.
    pub zone_cidrs: BTreeMap<String, Vec<String>>,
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

/// Where a file really is, as the kernel says it. `/var/run` is a link to `/run` in most
/// images. Kubernetes keeps what it mounts in a directory with a date and links to it:
/// `serviceaccount/..2026_12_25_08_30_00.1234/token`.
fn place(path: &str) -> String {
    let path = path
        .strip_prefix("/var")
        .filter(|p| p.starts_with("/run/"))
        .unwrap_or(path);
    let parts = path
        .split('/')
        .filter(|p| !p.is_empty() && !p.starts_with(".."));
    parts.flat_map(|p| ["/", p]).collect()
}

impl Risk {
    /// The sensitive path that `opened` is, under the name it has in the price sheet.
    pub fn sensitive(&self, opened: &str) -> Option<&String> {
        let opened = place(opened);
        self.sensitive_paths.iter().find(|p| place(p) == opened)
    }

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
                "/root/.aws/credentials",
            ]),
            writable_dirs: own(&["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"]),
            mining_ports: vec![3333, 4444, 5555, 7777, 14433, 14444, 45700],
            metadata_addrs: own(&["169.254.169.254", "fd00:ec2::254"]),
            trusted_workloads: vec![],
        }
    }
}

/// The class of whatever no range matches.
pub const INTERNET: u16 = 0;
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
        for t in &c.node.types {
            anyhow::ensure!(!t.labels.is_empty(), "a [[node.type]] needs labels");
            anyhow::ensure!(t.hourly_usd > 0.0, "a [[node.type]] needs hourly_usd");
            rates.extend([t.hourly_usd, t.memory_usd_per_gib_hour]);
        }
        anyhow::ensure!(
            c.node.hourly_usd != 0.0 || !c.node.types.is_empty(),
            "node.hourly_usd is missing: what does a node cost?"
        );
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
        for path in &c.risk.sensitive_paths {
            anyhow::ensure!(
                path.starts_with('/') && !path.ends_with('/') && path.len() < 128,
                "risk.sensitive_paths takes files with their whole path: {path}"
            );
        }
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
        anyhow::ensure!(
            k.zone_cidrs.is_empty()
                || (k.same_zone_class.is_some() && k.cross_zone_class.is_some()),
            "kubernetes.zone_cidrs needs same_zone_class and cross_zone_class"
        );
        let subnets = k.zone_cidrs.values().flatten().map(String::as_str);
        for cidr in c.cidrs().map(|(_, cidr)| cidr).chain(subnets) {
            parse_cidr(cidr)?;
        }
        Ok(c)
    }

    /// For whoever wrote the sheet: how it was understood.
    pub fn summary(&self) -> String {
        let mut out = String::new();
        let node = |usd: f64, gib: f64, who: &str| {
            let memory = match gib {
                0.0 => String::new(),
                gib => format!(", of it ${gib} per GiB of memory"),
            };
            format!("${usd} an hour{memory}: {who}\n")
        };
        for t in &self.node.types {
            let labels: Vec<String> = t.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
            let who = format!("nodes with {}", labels.join(" and "));
            out += &node(t.hourly_usd, t.memory_usd_per_gib_hour, &who);
        }
        out += &match (self.node.hourly_usd, self.priced_by_label()) {
            (0.0, _) => "any other node is refused\n".into(),
            (usd, true) => node(usd, self.node.memory_usd_per_gib_hour, "every other node"),
            (usd, false) => node(usd, self.node.memory_usd_per_gib_hour, "every node"),
        };
        for c in &self.declared {
            let ranges = match c.cidrs.len() {
                _ if c.name == "internet" => "every other public address".into(),
                0 => "learned from the cluster".into(),
                n => format!("{n} ranges"),
            };
            out += &format!(
                "${} out, ${} in per GB: {}, {ranges}\n",
                c.tx_usd_per_gb, c.rx_usd_per_gb, c.name
            );
        }
        for (zone, subnets) in &self.kubernetes.zone_cidrs {
            out += &format!("zone {zone}: {}\n", subnets.join(", "));
        }
        out
    }

    /// Whether the price depends on the labels of a node.
    pub fn priced_by_label(&self) -> bool {
        !self.node.types.is_empty()
    }

    /// Settles what this node costs. The first type that fits counts. Says so if none
    /// does and the general price stands in.
    pub fn choose_price(&mut self, labels: &HashMap<String, String>) -> Result<Option<String>> {
        let told = |keys: &[&str]| -> Vec<String> {
            let found = keys.iter().filter_map(|k| Some((k, labels.get(*k)?)));
            found.map(|(k, v)| format!("{k}={v}")).collect()
        };
        let fits = |t: &&NodeType| t.labels.iter().all(|(k, v)| labels.get(k) == Some(v));
        if let Some(t) = self.node.types.iter().find(fits) {
            self.node.hourly_usd = t.hourly_usd;
            self.node.memory_usd_per_gib_hour = t.memory_usd_per_gib_hour;
            self.node.label = t.labels.values().cloned().collect::<Vec<_>>().join(", ");
            return Ok(None);
        }
        // What the price of a machine depends on, in the words of each provider.
        let facts = told(&[
            "node.kubernetes.io/instance-type",
            "karpenter.sh/capacity-type",
            "eks.amazonaws.com/capacityType",
            "cloud.google.com/gke-spot",
            "kubernetes.azure.com/scalesetpriority",
            "topology.kubernetes.io/region",
        ])
        .join(", ");
        anyhow::ensure!(
            self.node.hourly_usd > 0.0,
            "no price for this node: add a [[node.type]] for {facts}, or a general hourly_usd to [node]"
        );
        Ok(Some(format!(
            "no [[node.type]] fits this node ({facts}); the general price is used"
        )))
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
    fn a_sensitive_file_is_known_wherever_the_kernel_finds_it() {
        let mut risk = Risk::default();
        risk.sensitive_paths.push("/etc/shop/api-key".into());
        let known = |p: &str| risk.sensitive(p).cloned().unwrap_or_default();
        let token = "/var/run/secrets/kubernetes.io/serviceaccount/token";
        assert_eq!(known(token), token);
        let dated = "/run/secrets/kubernetes.io/serviceaccount/..2026_12_25_08_30_00.1234/token";
        assert_eq!(known(dated), token);
        assert_eq!(known(&format!("/var{dated}")), token);
        assert_eq!(known("/etc/shadow"), "/etc/shadow");
        assert_eq!(known("/etc/shop/..2026/api-key"), "/etc/shop/api-key");
        for other in [
            "/srv/token",
            "/host/etc/shadow",
            "/etc/shadow/x",
            "/var/etc/shadow",
            "",
        ] {
            assert_eq!(known(other), "", "{other}");
        }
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
        c.learn_cidrs(vec![(2, "10.0.3.0/24".into())]);
        assert_eq!(name(&c, "10.0.3.1"), "b");
        assert_eq!(name(&c, "10.0.1.1"), "a");
    }

    #[test]
    fn nodes_have_the_price_of_their_type() {
        let sheet = |general: &str| {
            format!(
                "[node]\n{general}\n[[node.type]]\nlabels={{type='m7i.large', capacity='spot'}}\nhourly_usd=0.04\nmemory_usd_per_gib_hour=0.001\n\
                 [[node.type]]\nlabels={{type='m7i.large'}}\nhourly_usd=0.10\n[internet]\ntx_usd_per_gb=0.09\nrx_usd_per_gb=0.0\n"
            )
        };
        let labels = |v: &[(&str, &str)]| {
            v.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<HashMap<_, _>>()
        };
        let mut c = Config::parse(&sheet("")).unwrap();
        assert!(c.priced_by_label());
        let spot = labels(&[("type", "m7i.large"), ("capacity", "spot"), ("other", "x")]);
        assert_eq!(c.choose_price(&spot).unwrap(), None);
        assert_eq!(
            (c.node.hourly_usd, c.node.memory_usd_per_gib_hour),
            (0.04, 0.001)
        );
        assert_eq!(c.node.label, "spot, m7i.large");

        let mut c = Config::parse(&sheet("")).unwrap();
        c.choose_price(&labels(&[("type", "m7i.large")])).unwrap();
        assert_eq!(
            (c.node.hourly_usd, c.node.memory_usd_per_gib_hour),
            (0.10, 0.0)
        );

        // An unknown type: the general price, and a word about it. Without one, no guess.
        let large = labels(&[("node.kubernetes.io/instance-type", "r8g.4xlarge")]);
        let mut c = Config::parse(&sheet("hourly_usd=0.5\nlabel='x'")).unwrap();
        assert!(c
            .choose_price(&large)
            .unwrap()
            .unwrap()
            .contains("r8g.4xlarge"));
        assert_eq!((c.node.hourly_usd, c.node.label.as_str()), (0.5, "x"));
        let refused = Config::parse(&sheet(""))
            .unwrap()
            .choose_price(&large)
            .unwrap_err();
        assert!(
            refused.to_string().contains("instance-type=r8g.4xlarge"),
            "{refused}"
        );
    }

    #[test]
    fn the_example_is_valid_with_everything_in_it_switched_on() {
        let sheet = include_str!("../../config/prices.example.toml");
        assert!(!Config::parse(sheet).unwrap().priced_by_label());
        let on = |l: &str| {
            let option = l.strip_prefix("# ")?;
            let key = option.split_once(" = ").map(|(k, _)| k);
            let is = option.starts_with('[')
                || key.is_some_and(|k| {
                    k.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                });
            is.then(|| option.to_string())
        };
        let all: Vec<String> = sheet.lines().map(|l| on(l).unwrap_or(l.into())).collect();
        let c = Config::parse(&all.join("\n")).unwrap();
        assert!(c.priced_by_label() && c.otlp.is_some() && c.clickhouse.is_some());
        let told = c.summary();
        assert!(
            told.contains("instance-type=r7g.xlarge") && told.contains("every other node"),
            "{told}"
        );
        assert!(told.contains("zone us-east-1b: 10.0.32.0/19"), "{told}");
    }

    #[test]
    fn bad_sheets_are_rejected() {
        for bad in [
            "[node]\nhourly_usd=0.1\nlabel='x'".to_string(),
            BASE.replace("0.1\n", "-1.0\n"),
            format!("{BASE}[kubernetes]\nsame_zone_class='nope'\n"),
            format!("{BASE}[kubernetes.zone_cidrs]\na=['10.0.0.0/19']\n"),
            format!("{BASE}[[node.type]]\nlabels={{}}\nhourly_usd=1.0\n"),
            format!("{BASE}[[node.type]]\nlabels={{a='b'}}\nhourly_usd=0.0\n"),
            BASE.replace("hourly_usd=0.1\n", ""),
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
