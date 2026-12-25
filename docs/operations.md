# Operations

For whoever runs culprit on a cluster.

## Before you install

- BTF, cgroup v2 and Linux 5.15 or later or RHEL 9; on ARM, 6.0 or later. `ls /sys/kernel/btf/vmlinux` and `stat -fc %T /sys/fs/cgroup` (must say `cgroup2fs`) tell.
- A price sheet with your own rates. On AWS [`deploy/price-sheet.py`](../deploy/price-sheet.py) writes one with list prices; else start from [`config/prices.example.toml`](../config/prices.example.toml) and see [pricing.md](pricing.md). `culprit check --prices prices.toml` says how it is understood, without root and on any machine: `docker run --rm -v "$PWD:/w" ghcr.io/draganflavius/culprit:VERSION check --prices /w/prices.toml`.
- A namespace that admits `hostPID`, `hostNetwork`, `hostPath` and the six capabilities listed in [`SECURITY.md`](../SECURITY.md). With Pod Security admission that is the level `privileged`, although the container itself is not privileged.

## By platform

| | What to know |
|---|---|
| Amazon EKS | Fargate runs no node agents, the chart leaves it out. From some hundred nodes on, or with IPv6, list your subnets under `[kubernetes.zone_cidrs]`; the price sheet tool does. If `quality.hidden_processes` is above zero on Bottlerocket, set `seLinuxOptions.type` to `super_t` |
| Google GKE | Standard clusters. The chart brings the quota that GKE wants for critical pods. Autopilot does not admit node agents of this kind |
| Azure AKS | Virtual nodes are left out. Check whether you pay for traffic between zones; if not, set both rates of that class to 0 |
| OpenShift | The chart lets its service account use the security context `privileged`, when it sees that API. Not tried on a real one yet |
| Windows nodes | are left out |

## Roll out

1. Install on a few nodes first: `--set nodeSelector.pool=test`.
2. For the first hour (`learn_windows`) it only learns. After that, findings appear in the log.
3. Look at one report: `kubectl -n culprit exec ds/culprit -- /culprit show --state /var/lib/culprit` prints the last window of a node, `--json` all of it. `/var/lib/culprit/report.html` on the node is the same for a browser.
4. Compare the total with your bill for that node. If it is off, the prices are.
5. Remove the `nodeSelector`.

## What you get, and who should get it

`kubectl -n culprit logs ds/culprit` prints one JSON line when a finding opens or closes:

| `to` | Meaning | Send it to |
|---|---|---|
| `suspicious_process` | a process looks like an attack; reported at once | whoever is on call for security |
| `code_regression` | the same work costs more CPU; the function is named | the team that owns the workload |
| `costly_traffic` | more dollars for traffic; class and function are named | the team that owns the workload |
| `memory_growth` | the workload holds more memory than normal | the team that owns the workload |
| `normal` | it is over, or has become the new normal | the same |

With OpenTelemetry the same lines arrive as log records with a severity, see [export.md](export.md). Costs do not page anyone: they are confirmed for three windows and can wait for the morning.

**A finding is not wrong but not wanted?** Network plugins (Cilium, Calico, the AWS and GKE ones, Antrea, OVN) are expected to load eBPF. Any other workload whose job is to look suspicious, a security sensor for example, belongs in `[risk] trusted_workloads`. A release that is meant to cost more becomes normal after a week (`accept_after_days`).

## Is it healthy?

Kubernetes asks the agent once a minute whether it still measures, and restarts it if not. Beyond that:

| Look at | Alarming if |
|---|---|
| `culprit.agent.overhead` or `quality.overhead` in the report | above `budget_percent` for long |
| `quality.overhead.level` | not `full`: it sheds detail to stay in its budget |
| `quality.lost`, `quality.export_lost_rows` | anything: data is missing, and which |
| `quality.hidden_processes` | anything: AppArmor or SELinux confines the agent, and it cannot look into these processes |
| no data from a node that exists | the pod does not run there |

## Upgrade, roll back, remove

- **Upgrade** with `helm upgrade`. Nodes follow in steps of 10% (`updateStrategy`). What is normal, open findings and rows not yet sent stay on the node, so nothing is learned or reported twice. Counting pauses for the seconds in which the pod is replaced.
- **Roll back** with `helm rollback`.
- **Remove** with `helm uninstall culprit -n culprit`. Its programs leave the kernel with the process; nothing is pinned. `/var/lib/culprit` stays on the nodes until you delete it.

## Size

One pod per node: 20m CPU and 128 MiB requested, 384 MiB at most. The limit covers the helper that reads symbols, which may use 256 MiB for very large programs. Expect well below 1% of the node, measured in [overhead.md](overhead.md). On disk it needs a few megabytes and up to `spool_mib` per export while the other side is down.

The Kubernetes API is asked for the pods of the own node once a minute, for all nodes when an agent starts and every six hours, and for at most eight addresses a minute that got traffic and are in no known range. All answers come from the API server's cache. CI runs one agent in a cluster of 5,000 nodes and 15,000 pods. New versions reach 10% of the nodes at a time, which also spreads the lists.

What the agent remembers has a limit: 2,000 workloads per node, 256 internet destinations per process. A weekly test runs it for hours with thousands of jobs that all have another name.

## When something is wrong

| You see | Reason and remedy |
|---|---|
| `config is required` | `--set-file config=prices.toml` is missing |
| `no price for this node: add a [[node.type]] for ...` | the cluster got a kind of node that the sheet does not know. Add it, or a general `hourly_usd` under `[node]` that stands in and is named in the report |
| the pod is rejected | the namespace does not admit it, see above |
| `memory has a price, but this node's cgroups do not account for memory` | enable the memory controller or remove `memory_usd_per_gib_hour` |
| functions without names | [languages.md](languages.md) says what each language needs |
| `reading "..." ended the helper` | that program's debug information is broken, or made to be. Its functions have names but no lines. If nobody you know built it, look at it |
| much traffic is `unknown-zone` | a private range that Kubernetes does not know, such as a database: add it to a `[[class]]` |
| `export to ...: ... retrying` | the other side is down or refuses the password. Nothing is lost while the spool has room |
| `... is damaged; starting anew` | the node lost power while a file was written. That workload history is learned again |

Reporting a bug: add the log and `report.json`. It holds names of workloads, programs and functions, no arguments and no content. For a security problem use the private way in [`SECURITY.md`](../SECURITY.md).
