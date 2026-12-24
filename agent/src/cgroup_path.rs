// SPDX-License-Identifier: Apache-2.0
// From Neuromesh, apps/agent-ebpf-sensor/src/identity_correlator/path_parse.rs.
//! Parse Kubernetes cgroup path layouts (cgroupfs + systemd drivers).
//!
//! Exact formats (design report / kubelet):
//! - **cgroupfs:** `.../kubepods/[burstable|besteffort/]pod<UID>/<container_id>`
//!   Guaranteed QoS often omits the middle QoS directory.
//! - **systemd:** `.../kubepods.slice/kubepods-<qos>.slice/kubepods-<qos>-pod<UID>.slice/...`
//!   Pod UID hyphens are replaced with underscores in the path.
//!   The last part names the runtime as well: `cri-containerd-<container_id>.scope`.
//! - A kubelet with a cgroup root of its own (kind) puts its name in front of both.
//!
//! Pure string parsing — unit-testable on any OS.

use std::path::Path;

/// Which kubelet cgroup driver layout produced the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupPathStyle {
    Cgroupfs,
    Systemd,
}

/// Parsed pod identity from a host cgroup path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCgroupPath {
    /// Pod UID in canonical dashed form (`xxxxxxxx-xxxx-...`).
    pub pod_uid: String,
    /// As the Kubernetes API says it, without the name of the runtime. `None` for
    /// the pod itself and for a runtime's helper beside the container.
    pub container_id: Option<String>,
    pub qos: Option<String>,
    pub style: CgroupPathStyle,
}

/// Normalize a pod UID from either dashed or systemd-underscore form.
pub fn normalize_pod_uid(raw: &str) -> String {
    raw.replace('_', "-")
}

/// Extract pod UID + optional container id from a cgroup filesystem path.
///
/// Returns `None` when the path is not a recognizable Kubernetes pod cgroup.
pub fn parse_cgroup_path(path: &str) -> Option<ParsedCgroupPath> {
    let normalized = path.replace('\\', "/");
    if let Some(p) = parse_systemd(&normalized) {
        return Some(p);
    }
    parse_cgroupfs(&normalized)
}

fn path_components(path: &str) -> Vec<&str> {
    Path::new(path)
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .filter(|s| !s.is_empty() && *s != "/")
        .collect()
}

fn parse_cgroupfs(path: &str) -> Option<ParsedCgroupPath> {
    let comps = path_components(path);
    let kubepods_idx = comps.iter().position(|c| *c == "kubepods")?;

    // After kubepods: either podUID, or qos/podUID, then optional container id.
    let rest = &comps[kubepods_idx + 1..];
    if rest.is_empty() {
        return None;
    }

    let (qos, pod_comp, container_id) = if rest[0].starts_with("pod") {
        (None, rest[0], rest.get(1).copied())
    } else if rest.len() >= 2 && rest[1].starts_with("pod") {
        (Some(rest[0].to_string()), rest[1], rest.get(2).copied())
    } else {
        return None;
    };

    let uid_raw = pod_comp.strip_prefix("pod")?;
    if uid_raw.is_empty() {
        return None;
    }

    Some(ParsedCgroupPath {
        pod_uid: normalize_pod_uid(uid_raw),
        container_id: container_id
            .filter(|c| !c.starts_with("pod"))
            .and_then(container_id_of),
        qos,
        style: CgroupPathStyle::Cgroupfs,
    })
}

fn parse_systemd(path: &str) -> Option<ParsedCgroupPath> {
    let comps = path_components(path);
    comps.iter().find(|c| c.ends_with("kubepods.slice"))?;

    // Look for a component matching kubepods-<qos>-pod<UID>.slice or
    // kubepods-pod<UID>.slice (guaranteed).
    let mut qos: Option<String> = None;
    let mut pod_uid: Option<String> = None;
    let mut container_id: Option<String> = None;

    for comp in &comps {
        if let Some(uid) = extract_systemd_pod_uid(comp) {
            // kubepods-burstable-podUID.slice → qos from prefix
            qos = extract_systemd_qos(comp);
            pod_uid = Some(uid);
            continue;
        }
        if pod_uid.is_some() {
            // What comes below belongs to the container: it may run systemd itself.
            container_id = comp.strip_suffix(".scope").and_then(container_id_of);
            break;
        }
    }

    let pod_uid = pod_uid?;
    Some(ParsedCgroupPath {
        pod_uid,
        container_id,
        qos,
        style: CgroupPathStyle::Systemd,
    })
}

/// "cri-containerd-<id>", "docker-<id>", "crio-<id>" or just "<id>". An id has no
/// hyphen. conmon is CRI-O's helper, one beside each container.
fn container_id_of(name: &str) -> Option<String> {
    let (runtime, id) = name.rsplit_once('-').unwrap_or(("", name));
    (!id.is_empty() && !runtime.ends_with("conmon")).then(|| id.to_string())
}

fn extract_systemd_qos(comp: &str) -> Option<String> {
    // kubepods-burstable-pod….slice or kubepods-besteffort-pod….slice
    let base = comp.strip_suffix(".slice")?;
    let (_, rest) = base.split_once("kubepods-")?;
    if rest.starts_with("pod") {
        return None; // guaranteed: kubepods-podUID.slice
    }
    let qos = rest.split("-pod").next()?;
    if qos == "burstable" || qos == "besteffort" {
        Some(qos.to_string())
    } else {
        None
    }
}

fn extract_systemd_pod_uid(comp: &str) -> Option<String> {
    let base = comp.strip_suffix(".slice")?;
    // Find "-pod" marker (UID uses underscores).
    let idx = base.find("-pod")?;
    let uid_raw = &base[idx + 4..];
    if uid_raw.is_empty() || uid_raw.contains("kubepods") {
        return None;
    }
    // Must look like a UUID with underscores (36 chars dashed → 36 with _)
    // or at least contain underscores typical of systemd encoding.
    Some(normalize_pod_uid(uid_raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroupfs_burstable_with_container() {
        let p = parse_cgroup_path(
            "/sys/fs/cgroup/kubepods/burstable/podc52a7741-f290-4dde-b6e4-34e623dbc69e/81591f675f72",
        )
        .expect("parse");
        assert_eq!(p.pod_uid, "c52a7741-f290-4dde-b6e4-34e623dbc69e");
        assert_eq!(p.container_id.as_deref(), Some("81591f675f72"));
        assert_eq!(p.qos.as_deref(), Some("burstable"));
        assert_eq!(p.style, CgroupPathStyle::Cgroupfs);
    }

    #[test]
    fn cgroupfs_guaranteed_no_qos_dir() {
        let p = parse_cgroup_path(
            "/sys/fs/cgroup/kubepods/podaaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/deadbeef",
        )
        .expect("parse");
        assert_eq!(p.pod_uid, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        assert!(p.qos.is_none());
        assert_eq!(p.style, CgroupPathStyle::Cgroupfs);
    }

    #[test]
    fn systemd_burstable_pod_slice() {
        let p = parse_cgroup_path(
            "/sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podc52a7741_f290_4dde_b6e4_34e623dbc69e.slice/cri-containerd-abc123.scope",
        )
        .expect("parse");
        assert_eq!(p.pod_uid, "c52a7741-f290-4dde-b6e4-34e623dbc69e");
        assert_eq!(p.qos.as_deref(), Some("burstable"));
        assert_eq!(p.style, CgroupPathStyle::Systemd);
        assert_eq!(p.container_id.as_deref(), Some("abc123"));
    }

    #[test]
    fn container_ids_are_those_of_the_api() {
        const SLICE: &str = "/sys/fs/cgroup/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod1_2.slice";
        const PLAIN: &str = "/sys/fs/cgroup/kubepods/besteffort/pod1-2";
        const KIND: &str = "/sys/fs/cgroup/system.slice/docker-77.scope/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/kubelet-kubepods-burstable-pod1_2.slice";
        for (root, name, id) in [
            (SLICE, "/cri-containerd-9f.scope", Some("9f")),
            (SLICE, "/docker-9f.scope", Some("9f")),
            (SLICE, "/crio-9f.scope", Some("9f")),
            (SLICE, "/crio-conmon-9f.scope", None),
            (SLICE, "", None),
            // A container with a systemd, or a crun, of its own inside.
            (SLICE, "/cri-containerd-9f.scope/init.scope", Some("9f")),
            (SLICE, "/crio-9f.scope/container", Some("9f")),
            (PLAIN, "/9f", Some("9f")),
            (PLAIN, "/crio-9f", Some("9f")),
            (PLAIN, "/crio-conmon-9f", None),
            (PLAIN, "", None),
            (KIND, "/cri-containerd-9f.scope", Some("9f")),
        ] {
            let p = parse_cgroup_path(&format!("{root}{name}")).unwrap();
            assert_eq!(p.pod_uid, "1-2", "{root}{name}");
            assert_eq!(p.container_id.as_deref(), id, "{root}{name}");
        }
    }

    #[test]
    fn systemd_guaranteed_pod_slice() {
        let p = parse_cgroup_path(
            "/sys/fs/cgroup/kubepods.slice/kubepods-podaaaaaaaa_bbbb_cccc_dddd_eeeeeeeeeeee.slice/cri-o-xyz.scope",
        )
        .expect("parse");
        assert_eq!(p.pod_uid, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        assert!(p.qos.is_none());
        assert_eq!(p.style, CgroupPathStyle::Systemd);
    }

    #[test]
    fn non_k8s_path_returns_none() {
        assert!(parse_cgroup_path("/sys/fs/cgroup/neuromesh-slice2a/allow").is_none());
        assert!(parse_cgroup_path("/sys/fs/cgroup/system.slice/foo.service").is_none());
    }

    #[test]
    fn normalize_underscores() {
        assert_eq!(
            normalize_pod_uid("c52a7741_f290_4dde_b6e4_34e623dbc69e"),
            "c52a7741-f290-4dde-b6e4-34e623dbc69e"
        );
    }
}
