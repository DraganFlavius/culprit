// SPDX-License-Identifier: Apache-2.0
//! Names and zones from the Kubernetes API. Two small list calls, both answered
//! from the API server's cache, and only pods of this node. If the API is down the
//! agent keeps measuring and shows pod UIDs until it is back.

use std::{
    collections::HashMap,
    fs,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use reqwest::{blocking::Client, Certificate};
use serde_json::Value;

const SA: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const REFRESH: Duration = Duration::from_secs(60);
/// Lower bound between lookups caused by a pod we have not seen yet.
const MIN_GAP: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pod {
    pub namespace: String,
    pub name: String,
    /// Deployment, DaemonSet, CronJob ...: what survives a rollout.
    pub owner: String,
    /// container id -> container name
    pub containers: HashMap<String, String>,
}

pub struct Cluster {
    http: Client,
    base: String,
    node: String,
    pods: HashMap<String, Pod>,
    asked: Option<Instant>,
    /// Pods and containers the API did not know, and when we asked. Stops a stale cgroup from
    /// causing a request every few seconds for ever.
    absent: HashMap<String, Instant>,
    pub status: String,
}

/// Zones as the cluster sees them, relative to our own node.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Zones {
    pub own: Option<String>,
    pub same: Vec<String>,
    pub cross: Vec<String>,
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
            .timeout(Duration::from_secs(10))
            .tls_built_in_root_certs(false)
            .add_root_certificate(Certificate::from_pem(&ca)?)
            .build()?;
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.into()
        };
        Ok(Self {
            http,
            base: format!("https://{host}:{port}"),
            node,
            pods: HashMap::new(),
            asked: None,
            absent: HashMap::new(),
            status: String::new(),
        })
    }

    fn list(&self, path: &str, query: &[(&str, &str)]) -> Result<Vec<Value>> {
        // Read every time: the kubelet rotates this token.
        let token = fs::read_to_string(format!("{SA}/token")).context("read token")?;
        let mut body: Value = self
            .http
            .get(format!("{}{path}", self.base))
            .query(query)
            .query(&[("resourceVersion", "0")])
            .bearer_auth(token.trim())
            .send()?
            .error_for_status()?
            .json()?;
        match body["items"].take() {
            Value::Array(v) => Ok(v),
            _ => Ok(vec![]),
        }
    }

    pub fn zones(&self) -> Result<Zones> {
        Ok(zones(&self.list("/api/v1/nodes", &[])?, &self.node))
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
        match self.list("/api/v1/pods", &[("fieldSelector", &selector)]) {
            Ok(items) => {
                self.pods = items.iter().filter_map(pod).collect();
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

fn text<'a>(v: &'a Value, path: &str) -> Option<&'a str> {
    v.pointer(path)?.as_str()
}

fn pod(v: &Value) -> Option<(String, Pod)> {
    let name = text(v, "/metadata/name")?.to_string();
    let mut containers = HashMap::new();
    for list in [
        "initContainerStatuses",
        "containerStatuses",
        "ephemeralContainerStatuses",
    ] {
        for c in v["status"][list].as_array().into_iter().flatten() {
            if let (Some(id), Some(n)) = (text(c, "/containerID"), text(c, "/name")) {
                let id = id.rsplit_once("//").map_or(id, |(_, id)| id);
                containers.insert(id.to_string(), n.to_string());
            }
        }
    }
    Some((
        text(v, "/metadata/uid")?.to_string(),
        Pod {
            namespace: text(v, "/metadata/namespace")?.to_string(),
            owner: owner(v).unwrap_or_else(|| name.clone()),
            name,
            containers,
        },
    ))
}

fn owner(v: &Value) -> Option<String> {
    let o = v
        .pointer("/metadata/ownerReferences")?
        .as_array()?
        .first()?;
    let name = text(o, "/name")?;
    let short = match text(o, "/kind")? {
        "ReplicaSet" => text(v, "/metadata/labels/pod-template-hash")
            .and_then(|h| name.strip_suffix(h)?.strip_suffix('-')),
        "Job" => name
            .rsplit_once('-')
            .filter(|(_, n)| n.len() >= 8 && n.bytes().all(|b| b.is_ascii_digit()))
            .map(|(n, _)| n),
        _ => None,
    };
    Some(short.unwrap_or(name).to_string())
}

fn zones(nodes: &[Value], me: &str) -> Zones {
    let zone = |n: &Value| {
        n["metadata"]["labels"]["topology.kubernetes.io/zone"]
            .as_str()
            .map(String::from)
    };
    let own = nodes
        .iter()
        .find(|n| text(n, "/metadata/name") == Some(me))
        .and_then(zone);
    let mut z = Zones {
        own: own.clone(),
        ..Default::default()
    };
    let Some(own) = own else { return z };
    for n in nodes {
        // A node without a zone label stays unknown rather than guessed.
        let Some(theirs) = zone(n) else { continue };
        let list = if theirs == own {
            &mut z.same
        } else {
            &mut z.cross
        };
        for c in n["spec"]["podCIDRs"].as_array().into_iter().flatten() {
            list.extend(c.as_str().map(String::from));
        }
        for a in n["status"]["addresses"].as_array().into_iter().flatten() {
            if text(a, "/type") == Some("InternalIP") {
                if let Some(ip) = text(a, "/address") {
                    list.push(format!("{ip}/{}", if ip.contains(':') { 128 } else { 32 }));
                }
            }
        }
    }
    z
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_rollout_keeps_the_workload_name() {
        let make = |hash: &str| {
            json!({"metadata": {"uid": "u", "name": format!("api-{hash}-x7k2p"), "namespace": "shop",
                "labels": {"pod-template-hash": hash},
                "ownerReferences": [{"kind": "ReplicaSet", "name": format!("api-{hash}")}]},
              "status": {"containerStatuses": [{"name": "web", "containerID": "containerd://abc"}]}})
        };
        let (_, a) = pod(&make("6d4cf56db6")).unwrap();
        let (_, b) = pod(&make("7f9b8c6d5f")).unwrap();
        assert_eq!((a.owner.as_str(), b.owner.as_str()), ("api", "api"));
        assert_eq!(a.containers["abc"], "web");
    }

    #[test]
    fn owners_of_every_kind() {
        let o = |kind: &str, name: &str| {
            owner(&json!({"metadata": {"ownerReferences": [{"kind": kind, "name": name}]}}))
                .unwrap()
        };
        assert_eq!(o("DaemonSet", "cilium"), "cilium");
        assert_eq!(o("Job", "backup-28473120"), "backup");
        assert_eq!(o("Job", "migrate-v2"), "migrate-v2");
        assert_eq!(o("ReplicaSet", "bare-rs"), "bare-rs");
        assert!(owner(&json!({"metadata": {}})).is_none());
    }

    #[test]
    fn zones_are_relative_to_our_node_and_never_guessed() {
        let node = |name: &str, zone: Option<&str>, cidr: &str, ip: &str| {
            let mut n = json!({"metadata": {"name": name, "labels": {}}, "spec": {"podCIDRs": [cidr]},
                "status": {"addresses": [{"type": "Hostname", "address": name}, {"type": "InternalIP", "address": ip}]}});
            if let Some(z) = zone {
                n["metadata"]["labels"]["topology.kubernetes.io/zone"] = json!(z);
            }
            n
        };
        let nodes = [
            node("a", Some("eu-1a"), "10.244.0.0/24", "10.0.1.5"),
            node("b", Some("eu-1b"), "10.244.1.0/24", "10.0.2.5"),
            node("c", None, "10.244.2.0/24", "10.0.3.5"),
        ];
        let z = zones(&nodes, "a");
        assert_eq!(z.same, ["10.244.0.0/24", "10.0.1.5/32"]);
        assert_eq!(z.cross, ["10.244.1.0/24", "10.0.2.5/32"]);
        assert_eq!(zones(&nodes, "c"), Zones::default());
    }
}
