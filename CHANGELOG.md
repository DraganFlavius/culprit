# Changelog

What changed for whoever runs culprit. The newest version comes first.

## 0.3.0

For managed and mixed clusters.

- **Traffic between zones has a price on EKS too**, and with Calico or Cilium in address pools of their own. Before, those pods stayed `unknown-zone`, or could be placed in the wrong zone if their addresses overlapped with another node's range.
- **Nodes with different prices** in one release: `[[node.type]]` picks a price by label, for instance types and spot.
- **Subnets by zone** with `[kubernetes.zone_cidrs]`: databases and caches outside the cluster get the right price from every node.
- **`deploy/price-sheet.py`** writes the price sheet of a cluster on AWS. `culprit check` says how a sheet is understood, `culprit show` prints the last report of a node.
- **A Grafana dashboard and Prometheus alerts**, in `deploy/grafana` and `deploy/prometheus`.
- **A CPU limit on the agent** no longer changes the price of a core.
- **Clusters of thousands of nodes:** the list of nodes is read in small pieces and in the background. Tested with 5,000.
- **Memory has a limit** where proxies talk to ever new addresses and jobs have ever new names.
- **No alarm for the first container after a quiet hour.** Newer versions of runc load small eBPF programs of their own.
- **Opened secrets are known by where they are**, not by the name that was asked for: a relative path, a link or `/proc/PID/root` no longer hides them, and looking for a file that does not exist no longer counts. `risk.sensitive_paths` takes the real place of a file, after links; `/var/run` and the dated directories of Kubernetes volumes are taken care of.
- **The agent is billed once.** In a window in which no sample hit it, which happens because it uses so little, it appeared as itself and once more as its own pod.
- **`(ended pods)`** replaces names such as `kubepods.slice/kubepods-besteffort.slice` for what pods used in their last seconds, and is never reported as a regression.
- **Loaded eBPF programs** are read from the kernel's copy of the request, so the type can no longer be hidden.
- **Chart:** leaves out Windows, Fargate and virtual nodes, brings the quota that GKE asks for and the role binding that OpenShift asks for, and mounts one host path less.

Upgrade with `helm upgrade`. Price sheets for 0.2.0 stay valid. If you set `affinity` yourself, compare it with the new default.

## 0.2.0

The first public release.

- **Cost in dollars** of CPU, memory and network, per container and per function, at the prices you enter. CPU and bytes are exact, functions are sampled and show their error. Traffic is billed by where it really goes, also behind a Kubernetes Service.
- **What changed and why:** a function that got more expensive, traffic that moved to a dearer route, memory that grew. More requests with the same mix of functions are not called a regression.
- **Attacks beside the bill:** programs from odd places, opened tokens, queries of the cloud's metadata service, mining pools, loaded eBPF. Each score lists its reasons.
- **Function names** for Go and Java as they are, for C, C++ and Rust with their symbol table, and for Node.js, Python 3.12+ and .NET 8+ after setting one environment variable.
- **Reports** as JSON and HTML, findings as JSON lines, export to ClickHouse and OpenTelemetry.
- **Runs on** Kubernetes 1.25 and later with Linux 5.15 and later or RHEL 9, on x86, and on ARM from Linux 6.0. Without privileged mode or `CAP_SYS_ADMIN`, below 1% of the node, with SELinux enforcing.
- **Signed:** image, chart and binaries. [SECURITY.md](https://github.com/DraganFlavius/culprit/blob/main/SECURITY.md) shows how to verify them.

Not tested yet on managed services such as EKS, GKE or AKS. The full list of limits is in the [README](https://github.com/DraganFlavius/culprit#known-limits).

```sh
helm install culprit oci://ghcr.io/draganflavius/charts/culprit --version 0.2.0 \
  -n culprit --create-namespace --set-file config=prices.toml
```
