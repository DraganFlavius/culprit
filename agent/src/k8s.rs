// SPDX-License-Identifier: Apache-2.0
//! Names, labels and zones from the Kubernetes API, all answered from the API
//! server's cache. Every agent lists the pods of its own node each minute, and all
//! nodes when it starts and a few times a day, in a thread of its own.
//!
//! Which zone a pod is in follows from its node. On some clusters the pods of a node
//! have addresses from the range that the node object names, and knowing the nodes is
//! enough. On others that range is empty (Amazon EKS) or not the one in use (Calico
//! and Cilium with address pools of their own). There the pods are looked up one by
//! one as they show up in traffic, so the load follows the peers of a node, not the
//! size of the cluster. If the API is down the agent keeps measuring and shows pod
//! UIDs until it is back.

use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    fs,
    io::BufReader,
    net::IpAddr,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use reqwest::{blocking::Client, Certificate};
use serde::{de::DeserializeOwned, Deserialize};

use crate::net::{contains, parse_cidr};

const SA: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const REFRESH: Duration = Duration::from_secs(60);
/// Lower bound between lookups caused by a pod we have not seen yet.
const MIN_GAP: Duration = Duration::from_secs(5);
/// A deleted node's range can be given to a new one elsewhere.
const NODES_REFRESH: Duration = Duration::from_secs(6 * 3600);
/// And a deleted pod's address to another pod, much sooner.
const ADDRESS_REFRESH: Duration = Duration::from_secs(1800);
/// An address the cluster does not know is asked about again after this long.
const STRANGER: Duration = Duration::from_secs(600);
/// Addresses looked up after one window; the others wait for the next.
const MAX_LOOKUPS: usize = 8;
/// An API that did not answer is left alone for this long: waiting for it again
/// and again would keep us from emptying the kernel's buffers.
const PAUSE: Duration = Duration::from_secs(30);
const ANSWER: Duration = Duration::from_secs(5);
/// Thousands of nodes are a hundred megabytes, read in a thread of their own.
const LONG_ANSWER: Duration = Duration::from_secs(120);

/// The parts of the API's objects that we use. The rest is skipped while reading, so
/// a large answer never stands in memory.
mod api {
    use super::*;

    #[derive(Deserialize)]
    pub struct List<T> {
        pub items: Option<Vec<T>>,
    }

    #[derive(Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    pub struct Meta {
        pub name: String,
        pub namespace: String,
        pub uid: String,
        pub labels: HashMap<String, String>,
        pub annotations: HashMap<String, String>,
        pub owner_references: Vec<Owner>,
    }

    #[derive(Deserialize)]
    pub struct Owner {
        pub kind: String,
        pub name: String,
    }

    #[derive(Deserialize, Default)]
    #[serde(default)]
    pub struct Pod {
        pub metadata: Meta,
        pub spec: PodSpec,
        pub status: PodStatus,
    }

    #[derive(Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    pub struct PodSpec {
        pub node_name: String,
        pub host_network: bool,
    }

    #[derive(Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    pub struct PodStatus {
        pub phase: String,
        #[serde(rename = "podIPs")]
        pub pod_ips: Vec<PodIp>,
        pub init_container_statuses: Vec<Container>,
        pub container_statuses: Vec<Container>,
        pub ephemeral_container_statuses: Vec<Container>,
    }

    #[derive(Deserialize)]
    pub struct PodIp {
        pub ip: String,
    }

    #[derive(Deserialize)]
    pub struct Container {
        pub name: String,
        #[serde(rename = "containerID", default)]
        pub id: String,
    }

    #[derive(Deserialize, Default)]
    #[serde(default)]
    pub struct Node {
        pub metadata: NodeMeta,
        pub spec: NodeSpec,
        pub status: NodeStatus,
    }

    /// Without annotations: network plugins put kilobytes there.
    #[derive(Deserialize, Default)]
    #[serde(default)]
    pub struct NodeMeta {
        pub name: String,
        pub labels: HashMap<String, String>,
    }

    #[derive(Deserialize, Default)]
    #[serde(default)]
    pub struct NodeSpec {
        #[serde(rename = "podCIDRs")]
        pub pod_cidrs: Vec<String>,
    }

    #[derive(Deserialize, Default)]
    #[serde(default)]
    pub struct NodeStatus {
        pub addresses: Vec<Address>,
    }

    #[derive(Deserialize)]
    pub struct Address {
        pub r#type: String,
        pub address: String,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pod {
    pub namespace: String,
    pub name: String,
    /// Deployment, DaemonSet, CronJob ...: what survives a rollout.
    pub owner: String,
    /// container id -> container name
    pub containers: HashMap<String, String>,
    /// Its own ones, not those of a node whose network it shares.
    addresses: Vec<IpAddr>,
}

/// What a node tells about where its pods are.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Place {
    zone: Option<String>,
    addresses: Vec<IpAddr>,
    pod_cidrs: Vec<String>,
}

#[derive(Clone)]
struct Api {
    http: Client,
    base: String,
    credentials: String,
}

pub struct Cluster {
    api: Api,
    node: String,
    pods: HashMap<String, Pod>,
    asked: Option<Instant>,
    /// Pods and containers the API did not know, and when we asked. Stops a stale cgroup from
    /// causing a request every few seconds for ever.
    absent: HashMap<String, Instant>,
    /// By name, our own among them.
    nodes: HashMap<String, Place>,
    listed: Option<Instant>,
    listing: Option<JoinHandle<Result<HashMap<String, Place>>>>,
    /// Whether pods here have addresses from the range their node names. Until a pod
    /// shows it, that is not assumed.
    ranges_hold: Option<bool>,
    /// Pods found one by one: the node, and when we asked.
    located: HashMap<IpAddr, (String, Instant)>,
    asked_about: HashMap<IpAddr, Instant>,
    changed: bool,
    failed: Cell<Option<Instant>>,
    pub status: String,
}

/// Address ranges as the cluster sees them, relative to our own node.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Zones {
    pub own: Option<String>,
    pub same: Vec<String>,
    pub cross: Vec<String>,
}

impl Api {
    fn list<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, &str)],
        patience: Duration,
    ) -> Result<Vec<T>> {
        // Read every time: the kubelet rotates this token.
        let token =
            fs::read_to_string(format!("{}/token", self.credentials)).context("read token")?;
        let answer = self
            .http
            .get(format!("{}{path}", self.base))
            .query(query)
            .query(&[("resourceVersion", "0")])
            .bearer_auth(token.trim())
            .timeout(patience)
            .send()?
            .error_for_status()?;
        let list: api::List<T> = serde_json::from_reader(BufReader::with_capacity(1 << 16, answer))
            .with_context(|| format!("read {path}"))?;
        Ok(list.items.unwrap_or_default())
    }

    fn nodes(&self) -> Result<HashMap<String, Place>> {
        let nodes: Vec<api::Node> = self.list("/api/v1/nodes", &[], LONG_ANSWER)?;
        Ok(nodes.into_iter().map(place).collect())
    }
}

impl Cluster {
    /// `None` outside Kubernetes.
    pub fn connect() -> Option<Result<Self>> {
        let node = std::env::var("NODE_NAME").ok()?;
        let host = std::env::var("KUBERNETES_SERVICE_HOST").ok()?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".into());
        Some(Self::open(node, &host, &port))
    }

    fn open(node: String, host: &str, port: &str) -> Result<Self> {
        let ca = fs::read(format!("{SA}/ca.crt")).context("read service account CA")?;
        let http = Client::builder()
            .connect_timeout(ANSWER)
            .tls_built_in_root_certs(false)
            .add_root_certificate(Certificate::from_pem(&ca)?)
            .build()?;
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.into()
        };
        let api = Api {
            http,
            base: format!("https://{host}:{port}"),
            credentials: SA.into(),
        };
        Ok(Self::new(api, node))
    }

    fn new(api: Api, node: String) -> Self {
        Self {
            api,
            node,
            pods: HashMap::new(),
            asked: None,
            absent: HashMap::new(),
            nodes: HashMap::new(),
            listed: None,
            listing: None,
            ranges_hold: None,
            located: HashMap::new(),
            asked_about: HashMap::new(),
            changed: false,
            failed: Cell::new(None),
            status: String::new(),
        }
    }

    fn list<T: DeserializeOwned>(&self, path: &str, query: &[(&str, &str)]) -> Result<Vec<T>> {
        let failed = self.failed.get();
        anyhow::ensure!(
            failed.is_none_or(|t| t.elapsed() >= PAUSE),
            "waiting after a failed request"
        );
        let answer = self.api.list(path, query, ANSWER);
        self.failed.set(answer.is_err().then(Instant::now));
        answer
    }

    /// The labels of our own node: they say what it costs and where it is.
    pub fn own_labels(&mut self) -> Result<HashMap<String, String>> {
        self.failed.set(None); // whoever asks this waits for the answer
        let found = self.fetch(&self.node.clone())?;
        found.with_context(|| format!("the API knows no node {}", self.node))
    }

    /// Takes in one node and returns its labels.
    fn fetch(&mut self, name: &str) -> Result<Option<HashMap<String, String>>> {
        let selector = format!("metadata.name={name}");
        let nodes: Vec<api::Node> =
            self.list("/api/v1/nodes", &[("fieldSelector", selector.as_str())])?;
        let Some(node) = nodes.into_iter().next() else {
            return Ok(None);
        };
        let labels = node.metadata.labels.clone();
        let (name, new) = place(node);
        // What it was given may have belonged to a node that is gone.
        for old in self.nodes.values_mut() {
            old.pod_cidrs.retain(|c| !new.pod_cidrs.contains(c));
            old.addresses.retain(|a| !new.addresses.contains(a));
        }
        self.nodes.insert(name, new);
        self.changed = true;
        Ok(Some(labels))
    }

    /// Waits until all nodes are known. For the start, when nothing is measured yet.
    pub fn list_nodes(&mut self) -> Result<()> {
        let nodes = self.api.nodes();
        self.take_nodes(nodes)
    }

    fn take_nodes(&mut self, nodes: Result<HashMap<String, Place>>) -> Result<()> {
        self.failed.set(nodes.is_err().then(Instant::now));
        self.nodes = nodes.context("list nodes")?;
        self.listed = Some(Instant::now());
        self.changed = true;
        Ok(())
    }

    fn own_zone(&self) -> Option<&str> {
        self.nodes.get(&self.node)?.zone.as_deref()
    }

    /// Whether we already asked about this address. Until then its traffic has no
    /// price only because we have not looked.
    pub fn asked_about(&self, ip: IpAddr) -> bool {
        // Without a zone of our own no address can be placed, now or later.
        self.asked_about.contains_key(&ip) || (self.listed.is_some() && self.own_zone().is_none())
    }

    /// Keeps up with the cluster. `unplaced` are addresses that got traffic and have
    /// no zone, the most important first; `seen` are all that got any.
    pub fn update(&mut self, unplaced: &[IpAddr], seen: &HashSet<IpAddr>) -> Result<()> {
        if self.listing.as_ref().is_some_and(JoinHandle::is_finished) {
            if let Some(Ok(nodes)) = self.listing.take().map(JoinHandle::join) {
                self.take_nodes(nodes)?;
            }
        }
        let due = self.listed.is_none_or(|t| t.elapsed() >= NODES_REFRESH);
        let quiet = self.failed.get().is_none_or(|t| t.elapsed() >= PAUSE);
        if due && quiet && self.listing.is_none() {
            let api = self.api.clone();
            self.listing = Some(thread::spawn(move || api.nodes()));
        }
        self.judge_ranges();
        self.asked_about.retain(|_, t| t.elapsed() < STRANGER);
        if self.own_zone().is_none() {
            return Ok(());
        }
        // An address without traffic is forgotten, one with traffic confirmed.
        let old = |t: &Instant| t.elapsed() >= ADDRESS_REFRESH;
        let before = self.located.len();
        self.located
            .retain(|ip, (_, asked)| !old(asked) || seen.contains(ip));
        self.changed |= self.located.len() != before;
        let again: Vec<IpAddr> = self
            .located
            .iter()
            .filter(|(_, (_, asked))| old(asked))
            .map(|(ip, _)| *ip)
            .collect();

        let mut learned: Vec<String> = Vec::new();
        let mut asked = 0;
        for ip in unplaced.iter().chain(&again).copied() {
            let covered = |c: &String| parse_cidr(c).is_ok_and(|c| contains(c, ip));
            if self.asked_about.contains_key(&ip) || learned.iter().any(covered) {
                continue;
            }
            if asked == MAX_LOOKUPS {
                break;
            }
            asked += 1;
            self.asked_about.insert(ip, Instant::now());
            let selector = format!("status.podIP={ip}");
            let pods: Vec<api::Pod> =
                self.list("/api/v1/pods", &[("fieldSelector", selector.as_str())])?;
            self.changed |= self.located.remove(&ip).is_some();
            let Some(node) = running_on(pods) else {
                continue;
            };
            if !self.nodes.contains_key(&node) && self.fetch(&node)?.is_none() {
                continue;
            }
            let place = &self.nodes[&node];
            if self.ranges_hold == Some(true) && place.pod_cidrs.iter().any(covered) {
                learned.extend(place.pod_cidrs.iter().cloned());
            } else if !place.addresses.contains(&ip) {
                self.located.insert(ip, (node, Instant::now()));
                self.changed = true;
            }
        }
        Ok(())
    }

    /// Our own pods show whether the ranges in the node objects are the real ones.
    fn judge_ranges(&mut self) {
        let Some(own) = self.nodes.get(&self.node) else {
            return;
        };
        let ranges: Vec<_> = own
            .pod_cidrs
            .iter()
            .filter_map(|c| parse_cidr(c).ok())
            .collect();
        let now = holds(&ranges, self.pods.values().flat_map(|p| &p.addresses));
        if now.is_some() && now != self.ranges_hold {
            self.ranges_hold = now;
            self.changed = true;
        }
    }

    /// Whether `zones` would give another answer than last time.
    pub fn changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }

    /// All address ranges whose zone is known.
    pub fn zones(&self) -> Zones {
        let mut z = Zones {
            own: self.own_zone().map(String::from),
            ..Default::default()
        };
        let Some(own) = &z.own else { return z };
        let single = |ip: &IpAddr| format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 });
        let mut add = |place: &Place, ranges: &mut dyn Iterator<Item = String>| {
            // A node without a zone label stays unknown rather than guessed.
            match &place.zone {
                Some(zone) if zone == own => z.same.extend(ranges),
                Some(_) => z.cross.extend(ranges),
                None => {}
            }
        };
        for place in self.nodes.values() {
            add(place, &mut place.addresses.iter().map(single));
            if self.ranges_hold == Some(true) {
                add(place, &mut place.pod_cidrs.iter().cloned());
            }
        }
        for (ip, (node, _)) in &self.located {
            if let Some(place) = self.nodes.get(node) {
                add(place, &mut std::iter::once(single(ip)));
            }
        }
        z
    }

    /// For the report: how the zones of pods are known.
    pub fn how(&self) -> String {
        let nodes = self.nodes.len();
        match self.ranges_hold {
            Some(true) => format!("pod ranges of {nodes} nodes"),
            _ => format!(
                "{nodes} nodes, {} pods looked up one by one",
                self.located.len()
            ),
        }
    }

    /// Refreshes when stale. Losing the API never drops names we already know.
    /// Returns whether the API was asked.
    pub fn refresh(&mut self, missing: bool) -> bool {
        let gap = if missing { MIN_GAP } else { REFRESH };
        if self.asked.is_some_and(|t| t.elapsed() < gap) {
            return false;
        }
        self.asked = Some(Instant::now());
        let selector = format!("spec.nodeName={}", self.node);
        match self.list("/api/v1/pods", &[("fieldSelector", selector.as_str())]) {
            Ok(items) => {
                self.pods = items.into_iter().map(pod).collect();
                self.status = format!("{} pods on {}", self.pods.len(), self.node);
            }
            Err(e) => self.status = format!("API unreachable, names may be stale: {e:#}"),
        }
        true
    }

    /// The pod, and the container's name once the kubelet has reported it. After a
    /// rollout the pod appears first and its containers a moment later.
    pub fn find(&mut self, uid: &str, container: &str) -> Option<(&Pod, Option<&str>)> {
        let known = |pods: &HashMap<String, Pod>| {
            pods.get(uid)
                .is_some_and(|p| container.is_empty() || p.containers.contains_key(container))
        };
        if !known(&self.pods) {
            self.absent.retain(|_, t| t.elapsed() < REFRESH);
            // A sandbox container never gets a name; ask about it once a minute.
            let key = if container.is_empty() { uid } else { container };
            if !self.absent.contains_key(key) && self.refresh(true) && !known(&self.pods) {
                self.absent.insert(key.into(), Instant::now());
            }
        }
        let pod = self.pods.get(uid)?;
        Some((pod, pod.containers.get(container).map(String::as_str)))
    }
}

fn pod(p: api::Pod) -> (String, Pod) {
    let s = p.status;
    let containers = [
        s.init_container_statuses,
        s.container_statuses,
        s.ephemeral_container_statuses,
    ]
    .into_iter()
    .flatten()
    .filter(|c| !c.id.is_empty())
    .map(|c| {
        let id = c.id.rsplit_once("//").map_or(c.id.as_str(), |(_, id)| id);
        (id.to_string(), c.name)
    })
    .collect();
    // The kubelet starts some pods from files, a control plane for example. The API
    // only mirrors those, under another uid; the cgroup has the original one.
    let original = p.metadata.annotations.get("kubernetes.io/config.mirror");
    let uid = original.unwrap_or(&p.metadata.uid).clone();
    // An address outlives the pod in the API when a job is done.
    let own = !p.spec.host_network && !over(&s.phase);
    let addresses = s.pod_ips.iter().filter(|_| own);
    let addresses = addresses.filter_map(|i| i.ip.parse().ok()).collect();
    let pod = Pod {
        owner: owner(&p.metadata).unwrap_or_else(|| p.metadata.name.clone()),
        namespace: p.metadata.namespace,
        name: p.metadata.name,
        containers,
        addresses,
    };
    (uid, pod)
}

fn over(phase: &str) -> bool {
    matches!(phase, "Succeeded" | "Failed")
}

/// The node of the pod that has an address now.
fn running_on(pods: Vec<api::Pod>) -> Option<String> {
    pods.into_iter()
        .find(|p| !over(&p.status.phase) && !p.spec.node_name.is_empty())
        .map(|p| p.spec.node_name)
}

fn owner(meta: &api::Meta) -> Option<String> {
    let o = meta.owner_references.first()?;
    let name = o.name.as_str();
    let short = match o.kind.as_str() {
        "ReplicaSet" => meta
            .labels
            .get("pod-template-hash")
            .and_then(|h| name.strip_suffix(h.as_str())?.strip_suffix('-')),
        "Job" => name
            .rsplit_once('-')
            .filter(|(_, n)| n.len() >= 8 && n.bytes().all(|b| b.is_ascii_digit()))
            .map(|(n, _)| n),
        _ => None,
    };
    Some(short.unwrap_or(name).to_string())
}

fn place(node: api::Node) -> (String, Place) {
    let mut labels = node.metadata.labels;
    let addresses = node.status.addresses.into_iter();
    let place = Place {
        zone: labels.remove("topology.kubernetes.io/zone"),
        addresses: addresses
            .filter(|a| a.r#type == "InternalIP")
            .filter_map(|a| a.address.parse().ok())
            .collect(),
        pod_cidrs: node.spec.pod_cidrs,
    };
    (node.metadata.name, place)
}

/// Whether these pods have addresses from these ranges. `None` if nobody can tell:
/// there is no range or no pod of its address family.
fn holds<'a>(ranges: &[([u8; 16], u32)], pods: impl Iterator<Item = &'a IpAddr>) -> Option<bool> {
    let family =
        |r: &([u8; 16], u32), ip: &IpAddr| crate::net::address(&r.0).is_ipv4() == ip.is_ipv4();
    pods.filter(|ip| ranges.iter().any(|r| family(r, ip)))
        .map(|ip| ranges.iter().any(|r| contains(*r, *ip)))
        .reduce(|all, one| all && one)
}

#[cfg(test)]
mod tests {
    use std::{
        io::{BufRead, Write},
        net::TcpListener,
        sync::{Arc, Mutex},
    };

    use serde_json::{json, Value};

    use super::*;

    fn read<T: DeserializeOwned>(v: Value) -> T {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn a_rollout_keeps_the_workload_name() {
        let make = |hash: &str| {
            json!({"metadata": {"uid": "u", "name": format!("api-{hash}-x7k2p"), "namespace": "shop",
                "labels": {"pod-template-hash": hash},
                "ownerReferences": [{"kind": "ReplicaSet", "name": format!("api-{hash}")}]},
              "status": {"containerStatuses": [{"name": "web", "containerID": "containerd://abc"}, {"name": "starting"}]}})
        };
        let (_, a) = pod(read(make("6d4cf56db6")));
        let (_, b) = pod(read(make("7f9b8c6d5f")));
        assert_eq!((a.owner.as_str(), b.owner.as_str()), ("api", "api"));
        assert_eq!(a.containers, HashMap::from([("abc".into(), "web".into())]));

        let mut mirrored = make("6d4cf56db6");
        let hash = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
        mirrored["metadata"]["annotations"] = json!({"kubernetes.io/config.mirror": hash});
        assert_eq!(pod(read(mirrored)).0, hash, "the uid its cgroup has");
    }

    #[test]
    fn owners_of_every_kind() {
        let o = |kind: &str, name: &str| {
            owner(&read(
                json!({"ownerReferences": [{"kind": kind, "name": name}]}),
            ))
            .unwrap()
        };
        assert_eq!(o("DaemonSet", "cilium"), "cilium");
        assert_eq!(o("Job", "backup-28473120"), "backup");
        assert_eq!(o("Job", "migrate-v2"), "migrate-v2");
        assert_eq!(o("ReplicaSet", "bare-rs"), "bare-rs");
        assert!(owner(&api::Meta::default()).is_none());
    }

    #[test]
    fn ranges_count_only_if_pods_are_in_them() {
        let range = |c: &str| parse_cidr(c).unwrap();
        let ips = |v: &[&str]| {
            v.iter()
                .map(|i| i.parse().unwrap())
                .collect::<Vec<IpAddr>>()
        };
        let flannel = [range("10.244.0.0/24")];
        assert_eq!(holds(&flannel, ips(&["10.244.0.7"]).iter()), Some(true));
        assert_eq!(
            holds(&flannel, ips(&["10.244.0.7", "192.168.3.4"]).iter()),
            Some(false)
        );
        assert_eq!(holds(&flannel, ips(&["fd00::7"]).iter()), None);
        assert_eq!(holds(&flannel, [].iter()), None);
        assert_eq!(holds(&[], ips(&["10.0.44.7"]).iter()), None);
    }

    /// An API server that knows some objects and writes down what it was asked.
    struct Fake {
        cluster: Cluster,
        objects: Arc<Mutex<(Vec<Value>, Vec<Value>)>>,
        asked: Arc<Mutex<Vec<String>>>,
        dir: std::path::PathBuf,
    }

    impl Fake {
        fn new(name: &str, nodes: Vec<Value>, pods: Vec<Value>) -> Self {
            let dir =
                std::env::temp_dir().join(format!("culprit-api-{name}-{}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("token"), "t0ken\n").unwrap();
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let api = Api {
                http: Client::builder().connect_timeout(ANSWER).build().unwrap(),
                base: format!("http://{}", server.local_addr().unwrap()),
                credentials: dir.to_str().unwrap().into(),
            };
            let objects = Arc::new(Mutex::new((nodes, pods)));
            let asked = Arc::new(Mutex::new(Vec::new()));
            let (known, log) = (objects.clone(), asked.clone());
            thread::spawn(move || {
                for stream in server.incoming() {
                    let mut stream = stream.unwrap();
                    let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                    let request = lines.next().unwrap().unwrap();
                    let head: Vec<String> = lines
                        .map_while(Result::ok)
                        .take_while(|l| !l.is_empty())
                        .collect();
                    assert!(head
                        .iter()
                        .any(|l| l.eq_ignore_ascii_case("authorization: bearer t0ken")));
                    let url = request
                        .split(' ')
                        .nth(1)
                        .unwrap()
                        .replace("%3D", "=")
                        .replace("%3A", ":");
                    let known = known.lock().unwrap();
                    let from = if url.contains("/nodes") {
                        &known.0
                    } else {
                        &known.1
                    };
                    let filter = url
                        .split("fieldSelector=")
                        .nth(1)
                        .map(|f| f.split('&').next().unwrap());
                    let items: Vec<&Value> = from
                        .iter()
                        .filter(|o| match filter.and_then(|f| f.split_once('=')) {
                            None => true,
                            Some(("metadata.name", n)) => o["metadata"]["name"] == n,
                            Some(("spec.nodeName", n)) => o["spec"]["nodeName"] == n,
                            Some(("status.podIP", ip)) => o["status"]["podIP"] == ip,
                            other => panic!("{other:?}"),
                        })
                        .collect();
                    let body = json!({"kind": "List", "items": items}).to_string();
                    log.lock()
                        .unwrap()
                        .push(url.split("&resourceVersion").next().unwrap().into());
                    let length = body.len();
                    let _ = write!(stream, "HTTP/1.1 200 OK\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}");
                }
            });
            let mut cluster = Cluster::new(api, "a".into());
            assert!(cluster.refresh(false));
            cluster.list_nodes().unwrap();
            Self {
                cluster,
                objects,
                asked,
                dir,
            }
        }

        /// One window in which these addresses got traffic.
        fn window(&mut self, unplaced: &[&str]) -> Zones {
            let ips: Vec<IpAddr> = unplaced.iter().map(|i| i.parse().unwrap()).collect();
            self.asked.lock().unwrap().clear();
            self.cluster
                .update(&ips, &ips.iter().copied().collect())
                .unwrap();
            let mut z = self.cluster.zones();
            z.same.sort();
            z.cross.sort();
            z
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn node(name: &str, zone: Option<&str>, cidrs: &[&str], ip: &str) -> Value {
        let mut n = json!({"metadata": {"name": name, "labels": {}, "annotations": {"big": "x"}},
            "status": {"addresses": [{"type": "Hostname", "address": name}, {"type": "InternalIP", "address": ip}],
                "images": [{"names": ["a", "b"], "sizeBytes": 1}]}});
        if let Some(z) = zone {
            n["metadata"]["labels"]["topology.kubernetes.io/zone"] = json!(z);
        }
        if !cidrs.is_empty() {
            n["spec"] = json!({ "podCIDRs": cidrs });
        }
        n
    }

    fn at(name: &str, node: &str, ip: &str, phase: &str) -> Value {
        json!({"metadata": {"name": name, "namespace": "shop", "uid": name}, "spec": {"nodeName": node},
            "status": {"phase": phase, "podIP": ip, "podIPs": [{"ip": ip}]}})
    }

    #[test]
    fn zones_are_relative_to_our_node_and_never_guessed() {
        let mut f = Fake::new(
            "ranges",
            vec![
                node("a", Some("eu-1a"), &["10.244.0.0/24"], "10.0.1.5"),
                node("b", Some("eu-1b"), &["10.244.1.0/24"], "10.0.2.5"),
                node("c", None, &["10.244.2.0/24"], "10.0.3.5"),
            ],
            vec![at("mine", "a", "10.244.0.7", "Running")],
        );
        let z = f.window(&["10.244.2.9"]);
        assert_eq!(z.own.as_deref(), Some("eu-1a"));
        assert_eq!(z.same, ["10.0.1.5/32", "10.244.0.0/24"]);
        assert_eq!(z.cross, ["10.0.2.5/32", "10.244.1.0/24"]);
        assert!(f.cluster.asked_about("10.244.2.9".parse().unwrap()));

        // A node joins later: one pod of it is looked up, and its whole range known.
        f.objects
            .lock()
            .unwrap()
            .0
            .push(node("d", Some("eu-1b"), &["10.244.7.0/24"], "10.0.2.6"));
        f.objects
            .lock()
            .unwrap()
            .1
            .push(at("new", "d", "10.244.7.10", "Running"));
        let z = f.window(&["10.244.7.10", "10.244.7.11"]);
        assert!(
            z.cross.contains(&"10.244.7.0/24".into()) && z.cross.contains(&"10.0.2.6/32".into())
        );
        assert_eq!(
            f.asked(),
            [
                "/api/v1/pods?fieldSelector=status.podIP=10.244.7.10",
                "/api/v1/nodes?fieldSelector=metadata.name=d"
            ]
        );
        assert!(f.cluster.changed() && !f.cluster.changed());
        assert_eq!(
            f.cluster.own_labels().unwrap()["topology.kubernetes.io/zone"],
            "eu-1a"
        );
    }

    #[test]
    fn pods_are_looked_up_where_the_node_does_not_say_their_range() {
        // EKS leaves the range empty; Calico has one of its own and ignores it, even
        // if another node's range happens to contain the address.
        for (name, ranges) in [
            ("eks", ["", ""]),
            ("calico", ["10.0.64.0/24", "10.0.0.0/24"]),
        ] {
            let cidrs = |r: &'static str| if r.is_empty() { vec![] } else { vec![r] };
            let mut f = Fake::new(
                name,
                vec![
                    node("a", Some("eu-1a"), &cidrs(ranges[0]), "10.0.0.5"),
                    node("b", Some("eu-1b"), &cidrs(ranges[1]), "10.0.32.5"),
                ],
                vec![
                    at("mine", "a", "10.0.0.7", "Running"),
                    at("neighbour", "a", "10.0.0.8", "Running"),
                    at("yesterday", "a", "10.0.32.9", "Succeeded"),
                    at("theirs", "b", "10.0.32.9", "Running"),
                ],
            );
            let z = f.window(&["10.0.32.9", "10.0.0.8", "10.0.99.99"]);
            assert_eq!(z.same, ["10.0.0.5/32", "10.0.0.8/32"], "{name}");
            assert_eq!(z.cross, ["10.0.32.5/32", "10.0.32.9/32"], "{name}");
            assert_eq!(f.asked().len(), 3, "{name}: nodes are known already");
            f.window(&["10.0.99.99"]);
            assert!(
                f.asked().is_empty(),
                "{name}: a stranger is not asked about each time"
            );
            assert!(f.cluster.how().contains("2 pods looked up"));
        }
    }

    #[test]
    fn an_address_that_moved_is_noticed_and_an_unused_one_forgotten() {
        let nodes = vec![
            node("a", Some("eu-1a"), &[], "10.0.0.5"),
            node("b", Some("eu-1b"), &[], "10.0.32.5"),
        ];
        let pods = vec![
            at("x", "a", "10.9.0.1", "Running"),
            at("y", "a", "10.9.0.2", "Running"),
        ];
        let mut f = Fake::new("moved", nodes, pods);
        assert_eq!(f.window(&["10.9.0.1", "10.9.0.2"]).same.len(), 3);
        f.objects.lock().unwrap().1 = vec![at("z", "b", "10.9.0.1", "Running")];
        // Half an hour later only one of them still gets traffic.
        let Some(then) = Instant::now().checked_sub(ADDRESS_REFRESH) else {
            return; // this machine has not been up for that long
        };
        for (_, asked) in f.cluster.located.values_mut() {
            *asked = then;
        }
        f.cluster.asked_about.clear();
        f.asked.lock().unwrap().clear();
        let seen: HashSet<IpAddr> = ["10.9.0.1".parse().unwrap()].into();
        f.cluster.update(&[], &seen).unwrap();
        let z = f.cluster.zones();
        assert_eq!(z.same, ["10.0.0.5/32"]);
        assert!(z.cross.contains(&"10.9.0.1/32".into()));
        assert_eq!(f.asked().len(), 1);
    }

    #[test]
    fn a_large_cluster_costs_few_requests() {
        let nodes = (0..3000).map(|i| {
            let (hi, lo) = (i / 250, i % 250);
            node(
                &format!("n{i}"),
                Some(["eu-1a", "eu-1b"][i % 2]),
                &[],
                &format!("10.{hi}.{lo}.1"),
            )
        });
        let nodes: Vec<Value> = std::iter::once(node("a", Some("eu-1a"), &[], "10.99.0.1"))
            .chain(nodes)
            .collect();
        let mut f = Fake::new("large", nodes, vec![]);
        let strangers: Vec<String> = (0..100).map(|i| format!("10.200.0.{i}")).collect();
        let strangers: Vec<&str> = strangers.iter().map(String::as_str).collect();
        let z = f.window(&strangers);
        assert_eq!((z.same.len(), z.cross.len()), (1501, 1500));
        assert_eq!(f.asked().len(), MAX_LOOKUPS);
    }
}
