# Security

Report a vulnerability privately to the repository owner. Do not open an issue with details.

## What the agent can do on a node

It is a trusted node component: with the access below, whoever controls the agent can read other processes on the node. Treat its image and config like those of the kubelet.

| Access | Why |
|---|---|
| `BPF`, `PERFMON` | load probes, sample CPU |
| `NET_ADMIN` | read the connection table; the agent never changes network settings |
| `SYS_PTRACE`, `DAC_READ_SEARCH`, `CHECKPOINT_RESTORE` | read executables of other processes to name their functions |
| `hostPID`, `hostNetwork` | see the node's processes and address translations |
| Kubernetes API: `list` pods and nodes | names and zones |

Not used: privileged mode, `CAP_SYS_ADMIN`, any write to the Kubernetes API, any listening port.

## What it records

| Recorded | Never read |
|---|---|
| workload, pod and program names | packet payloads, URLs, headers |
| function names and source lines | function arguments, memory contents |
| byte counts per destination class | environment variables |
| destination IP addresses and ports | contents of the files it reports as opened |
| paths of a fixed list of sensitive files, when opened | command-line arguments |

A destination IP address can be personal data under GDPR. It appears in `report.json`, `report.html` and in the text of a finding.

## Where it goes

Reports stay in the state directory on the node. Data leaves the node only for the Kubernetes API server and, if configured, your ClickHouse. There is no telemetry.
