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

On Kubernetes, for x86 and ARM nodes:

```sh
helm install culprit oci://ghcr.io/draganflavius/charts/culprit --version 0.2.0 \
  -n culprit --create-namespace --set-file config=prices.toml
```

The chart names the image by its digest, and both are signed: [SECURITY.md](SECURITY.md) shows how to verify them. To build your own, use the `Dockerfile` and set `image.repository`.

It needs neither privileged mode nor `CAP_SYS_ADMIN`, and refuses to start without your prices. [SECURITY.md](SECURITY.md) lists what it can access and what it records, [docs/operations.md](docs/operations.md) how to roll it out, watch and remove it.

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

- Tested end to end on x86_64 with the stock kernels of Ubuntu 22.04 and 24.04 (5.15 and 6.8) and of RHEL 9 (5.14 with newer eBPF, as built by AlmaLinux), and on x86 and ARM with Linux 7.0. On Kubernetes with upstream components on x86, and with k3s under systemd: version 1.36 on x86 and ARM, 1.25 on x86, and a RHEL 9 node (AlmaLinux) with SELinux enforcing; not yet on a managed service such as EKS, GKE or AKS. Needs BTF, cgroup v2 and Linux 5.15 or later or RHEL 9; on ARM, 6.0 or later.
- Ruby and PHP code is not split into functions yet, and Node, Python and .NET need the setting above. The cost per workload is exact in every language.
- Memory is priced per workload, not per function, and only when your price sheet says what a GiB costs. Without that, CPU stands for the whole price of a node.
- NAT gateways, load balancers and the import of cloud invoices are not modelled.
- Bytes exclude TCP/IP headers and retransmits. Received UDP is not counted. A socket's last bytes, up to 64 KiB, are reported when it next moves data or closes: late, not lost.
- Service resolution follows kernel NAT (kube-proxy iptables and nftables). Cilium in place of kube-proxy is tested as well. IPVS is picked up from the connection table with a delay.
- A node that joins later is recognised by the first traffic to one of its pods, within a minute; what was sent until then is listed as `unknown-zone`.
- More traffic with the same mix of functions is taken for more work, not a regression. A workload without traffic gives no such hint: if its work has a daily rhythm, learn over a full day.
- Sensitive files are matched by absolute path, so a relative path or symlink evades that one signal. The type of a loaded eBPF program is read from the caller's memory, so a process that swaps it at the right moment evades that one.
- An idle core still costs money: a cheaper function lowers the bill only when requests or node count go down.

## Open core

Everything in this repository is open source and complete on its own: the probes, the agent, the baseline and the verdicts, reports, the exports and the Helm chart. **What is open here stays open.** The agent has no licence key, no telemetry and no feature that asks for a paid product.

Commercial additions, if any, will be separate products that read the exported data: many clusters in one place, reconciliation with cloud invoices, audit reports.

## Contribute

[CONTRIBUTING.md](CONTRIBUTING.md) shows how to build and test. Report vulnerabilities [privately](SECURITY.md).

Licensed under [Apache-2.0](LICENSE). The eBPF programs are `GPL-2.0-only OR BSD-2-Clause`, at your choice, because the kernel requires a GPL-compatible licence for them.
