# culprit

One eBPF agent per node that answers one question for every workload: **why does it cost this much, and is the reason code, traffic or an attacker?**

```
shop/checkout/api     code_regression      checkout::auth_worker::verify_token at checkout.rs:28 explains all of the $21.53/month increase
shop/reports-worker   costly_traffic       cross-az traffic, sent by export_batch explains all of the $51.02/month increase
shop/web/web          suspicious_process   /tmp/.kworker-upd (pid 2235) costs $13.58/month and scores 100/100
```

That is output from the tests in this repository, at the example prices.

Pre-release. Read-only: it observes and never blocks.

## Run

On one machine, as root. Building needs `clang` and `libbpf-dev`.

```sh
cargo build --release
cp config/prices.example.toml prices.toml      # put your real rates in

sudo target/release/culprit report --prices prices.toml --seconds 60 --out before
sudo target/release/culprit report --prices prices.toml --seconds 60 --baseline before/report.json --out after
```

`report` looks once and writes `report.json` and `report.html`. `daemon` repeats every window, learns each workload's normal, prints changes as JSON lines and can export to ClickHouse (`deploy/clickhouse.sql`).

On Kubernetes, with an image from the `Dockerfile` pushed to your registry:

```sh
helm install culprit deploy/helm/culprit -n culprit --create-namespace \
  --set image.repository=registry.example.com/culprit --set-file config=prices.toml
```

It needs neither privileged mode nor `CAP_SYS_ADMIN`. [SECURITY.md](SECURITY.md) lists what it can access and what it records.

## Layout

| Path | What |
|---|---|
| `common/` | The kernel/user-space contract. Rust structs and the C header come from one definition; hidden padding does not compile. |
| `ebpf/` | Probes, in C: reading kernel structs portably needs CO-RE, which stable rustc cannot emit. |
| `agent/` | Loader, collector, prices, verdicts, reports, Kubernetes names, export. |
| `deploy/` | Helm chart and ClickHouse schema. |
| `e2e/vm/` | End-to-end test on a stock Ubuntu 24.04 kernel in QEMU, with assertions. |
| `e2e/k8s/` | The same on a real Kubernetes node, installed from the image and the chart. |

## How the numbers are made

| Number | Source | Accuracy |
|---|---|---|
| CPU per workload | cgroup v2 `cpu.stat` | exact |
| CPU per function | 49 Hz samples split the exact total | sampled, error shown |
| TCP bytes per workload and zone | return value of `tcp_sendmsg`, argument of `tcp_cleanup_rbuf` | exact at socket level |
| Zone of a Kubernetes Service | the backend NAT chose, caught in `nf_nat_setup_info` | exact |
| Function and peer behind the bytes | one stack per 64 KiB | sampled |
| Network dollars per function | those samples split the exact total | sampled, error shown; traffic too small to sample stays on its own line |
| Share of idle capacity | the node's price divided over the cores in use | exact split of the price you configured |
| Risk score | sum of named signals; 60 raises the alarm | explainable rules |

**No clear() race.** Every aggregate key carries an epoch. The daemon flips the epoch, waits, then reads and deletes keys no probe writes any more.

**Reconciling with the invoice.** For every window, CPU plus idle share over all exported rows is the price of the node, and a workload's functions add up to the workload. The view `culprit.daily` sums it per day. The price itself is yours: enter what you really pay, not the list price.

**Services.** An application connects to a virtual address; the zone, and the price, belong to the pod behind it. The agent sees the translation when the first packet picks a backend, and imports connections that were open before it started. A private address it cannot place is listed as `unknown-zone` and never priced.

**Alarms.** A cost change must last three windows in a row, so a rollout or a cron job alarms nobody. An attack is reported at once.

**Budget.** The agent times its own probes and sheds detail when it exceeds `budget_percent`: fewer stacks, then estimated network, then no network. CPU and security stay on. Every report states the measured overhead, the level, and what was lost. Estimated traffic never raises a cost alarm.

## Known limits

- Tested on x86_64 with stock Ubuntu kernels 5.15 and 6.8, and on WSL2 6.18. Needs 5.15 or later with BTF and cgroup v2. On ARM the kernel has the probes it uses only since 6.0, and nothing is tested there yet.
- Overhead was measured on one laptop (8 threads, virtualised). Normal load costs 0.1% to 1.1% of a 2-vCPU node, depending on the run. A CPU-bound neighbour shows no measurable slowdown. A flood of 350,000 to 570,000 sends of 1 KiB per second loses about 13% to 24%, with a wide spread between runs. `e2e/workloads/overhead.sh` measures it on your own host.
- CPU stands for the whole price of a node; memory is not priced separately, so memory-heavy workloads look too cheap.
- Functions need symbols and frame pointers. Stripped binaries, including most released Go ones, show as `[unresolved]`; so do Python, Java and Node for now. Their cost per workload is still exact.
- A socket's last bytes, up to 64 KiB, are reported when it next moves data or closes. They are late, not lost.
- Bytes exclude TCP/IP headers and retransmits. Received UDP is not counted.
- Service resolution follows kernel NAT (kube-proxy iptables and nftables). IPVS is picked up from the connection table with a delay; Cilium's own load balancing is untested.
- NAT gateways, load balancers and AWS CUR import are not modelled.
- Zones are learned when the agent starts; nodes added later need a restart, or their CIDR in the price sheet.
- Export goes to ClickHouse only; no Kafka or S3 yet.
- The baseline is an average of the learning period, so a strong daily rhythm can look like a regression. Learn over a full day where that matters.
- Sensitive files are matched by absolute path, so a relative path or symlink evades that one signal.
- An idle core still costs money: a cheaper function lowers the bill only when requests or node count go down.

## Develop

```sh
cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings
```

End to end, on any machine with Docker (`e2e/all.sh`): a stock Ubuntu kernel in a VM, a real Kubernetes node, and the overhead of the agent.

```sh
docker build -t culprit:e2e . && docker save culprit:e2e -o agent-image.tar
docker run --rm --privileged --pid=host --cgroupns=host -v "$PWD:/src" ubuntu:24.04 /src/e2e/all.sh
```

CI runs the same on every pull request.
