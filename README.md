# culprit

One eBPF agent per Kubernetes node that names the culprit behind a cloud cost change: **code, traffic or an attacker.**

```
shop/checkout/api     code_regression      checkout::auth_worker::verify_token at checkout.rs:28 explains all of the $21.53/month increase
shop/reports-worker   costly_traffic       cross-az traffic, sent by export_batch explains all of the $51.02/month increase
shop/web/web          suspicious_process   /tmp/.kworker-upd (pid 2235) costs $13.58/month and scores 100/100
```

That is output from the tests in this repository, at the example prices.

Profilers, cost tools and runtime security usually run as three agents that disagree about what a workload is. culprit measures CPU, network and suspicious behaviour once, per container and per function, and puts them on the same line in dollars. Nothing leaves your infrastructure.

> **Pre-release.** Read-only: it observes and never blocks. Read [what it cannot do yet](#known-limits) before relying on it.

## Try it

On one Linux machine, as root. Building needs Rust, `clang` and `libbpf-dev`.

```sh
cargo build --release
cp config/prices.example.toml prices.toml      # put your real rates in

sudo target/release/culprit report --prices prices.toml --seconds 60 --out before
sudo target/release/culprit report --prices prices.toml --seconds 60 --baseline before/report.json --out after
```

`report` looks once and writes `report.json` and `report.html`. `daemon` repeats every window, learns each workload's normal, prints changes as JSON lines and can export to your own ClickHouse or OpenTelemetry collector, and through it to Prometheus, Kafka, S3 and others ([docs/export.md](docs/export.md)).

On Kubernetes, for x86 and ARM nodes. On AWS, [`deploy/price-sheet.py`](deploy/price-sheet.py) writes the price sheet of your cluster: kinds of nodes, spot prices, the subnets of each zone.

```sh
deploy/price-sheet.py > prices.toml            # or start from config/prices.example.toml
helm install culprit oci://ghcr.io/draganflavius/charts/culprit --version 0.3.0 \
  -n culprit --create-namespace --set-file config=prices.toml
```

The chart names the image by its digest, and both are signed: [SECURITY.md](SECURITY.md) shows how to verify them. To build your own, use the `Dockerfile` and set `image.repository`.

For Grafana and Prometheus there are [a dashboard and alerts](docs/export.md#grafana). Here with the numbers of a made-up shop:

[![The bill by workload, function and destination, and what changed since last week](docs/dashboard.png)](docs/export.md#grafana)

The agent needs neither privileged mode nor `CAP_SYS_ADMIN`, and refuses to start without your prices. [SECURITY.md](SECURITY.md) lists what it can access and what it records, [docs/operations.md](docs/operations.md) how to roll it out, watch and remove it.

## How far to trust the numbers

| Number | Source | Accuracy |
|---|---|---|
| CPU per workload | cgroup v2 accounting | exact |
| Memory per workload | cgroup v2, working set read every 5 s | average of what was read |
| TCP bytes per workload and zone | what the kernel accepted, per socket | exact at socket level |
| Zone of a Kubernetes Service | the pod that NAT chose, not the virtual address | exact |
| CPU and network per function | samples split the exact totals | sampled, error shown |
| Share of idle capacity | the node's price over the cores in use | exact split of the price you entered |
| Risk score | sum of named signals, each shown | explainable rules |

Every report also states what the agent itself cost and what it lost. More in [docs/pricing.md](docs/pricing.md), [docs/architecture.md](docs/architecture.md) and [docs/overhead.md](docs/overhead.md).

## Languages

| Language | What you must do for costs per function |
|---|---|
| Go 1.16+, Java 8+ | nothing |
| C, C++, Rust | keep the symbol table; frame pointers are not needed |
| Node | `NODE_OPTIONS=--perf-basic-prof` |
| Python 3.12+ | `PYTHONPERFSUPPORT=1` |
| .NET 8+ | `DOTNET_PerfMapEnabled=3` |

How it works, what each setting costs, and what to do when a name is missing: [docs/languages.md](docs/languages.md).

## Known limits

- **Not run yet on a managed service** such as EKS, GKE or AKS. What is known to be different there is tested on clusters made for it: Amazon Linux 2023 nodes, pods with addresses that their node does not mention, nodes with different prices, quotas for critical pods. The test on EKS itself is [ready](e2e/cloud/README.md). GKE Autopilot admits no agents that look at the whole node.
- Needs BTF, cgroup v2 and Linux 5.15 or later or RHEL 9; on ARM, 6.0 or later. Tested end to end on the kernels of Ubuntu 22.04 and 24.04 (5.15, 6.8), RHEL 9 (as built by AlmaLinux, with SELinux enforcing) and Amazon Linux 2023 (6.1, 6.12) on x86, and with Linux 7.0 on x86 and ARM; on Kubernetes 1.25 and 1.37, and with 5,000 nodes.
- Ruby and PHP code is not split into functions yet, and Node, Python and .NET need the setting above. The cost per workload is exact in every language.
- Memory is priced per workload, not per function, and only when your price sheet says what a GiB costs. Without that, CPU stands for the whole price of a node.
- NAT gateways, load balancers and the import of cloud invoices are not modelled.
- Bytes exclude TCP/IP headers and retransmits. Received UDP is not counted. A socket's last bytes, up to 64 KiB, are reported when it next moves data or closes: late, not lost.
- Service resolution follows kernel NAT (kube-proxy iptables and nftables). Cilium in place of kube-proxy is tested as well. IPVS is picked up from the connection table with a delay.
- A pod whose zone does not follow from its node's address range (EKS, Calico, Cilium), and a node that joins later, are looked up when the first traffic to them shows; what was sent until then, usually for a minute, is listed as `unknown-zone`. Eight addresses are looked up per minute, the largest first. `[kubernetes.zone_cidrs]` makes that unnecessary.
- In clusters whose pods have public IPv6 addresses, pods look like the internet until the subnets are listed under `[kubernetes.zone_cidrs]`.
- More traffic with the same mix of functions is taken for more work, not a regression. A workload without traffic gives no such hint: if its work has a daily rhythm, learn over a full day.
- Sensitive files are known by where they are, so relative paths and links hide nothing. A program that may change its root directory or mount can still give a file another place, and evades that one signal.
- An idle core still costs money: a cheaper function lowers the bill only when requests or node count go down.

## Open core

Everything in this repository is open source and complete on its own: the probes, the agent, the baseline and the verdicts, reports, the exports and the Helm chart. **What is open here stays open.** The agent has no licence key, no telemetry and no feature that asks for a paid product.

Commercial additions, if any, will be separate products that read the exported data: many clusters in one place, reconciliation with cloud invoices, audit reports.

## Contribute

[CONTRIBUTING.md](CONTRIBUTING.md) shows how to build and test. Report vulnerabilities [privately](SECURITY.md).

Licensed under [Apache-2.0](LICENSE). The eBPF programs are `GPL-2.0-only OR BSD-2-Clause`, at your choice, because the kernel requires a GPL-compatible licence for them.
