# Architecture

```mermaid
flowchart LR
  subgraph kernel [Kernel, ebpf/]
    cpu[CPU and traffic samples]
    net[TCP and UDP bytes per socket]
    nat[Address translation]
    sig[exec, connect, open, bpf]
    maps[(Aggregating maps)]
    net --> maps
    nat --> net
  end
  subgraph agent [Agent, agent/]
    collect[Collect per window]
    price[Price and compare with the baseline]
    collect --> price
  end
  maps -- drained every 5 s --> collect
  cpu -- ring buffer --> collect
  sig -- ring buffer --> collect
  k8s[Kubernetes API: names, zones] --> collect
  cg[cgroup v2: exact CPU] --> collect
  price --> html[report.json, report.html]
  price --> log[Changes as JSON lines]
  price -. optional .-> ch[(Your ClickHouse)]
  price -. optional .-> otel[Your OpenTelemetry collector]
```

| Path | What |
|---|---|
| `common/` | The kernel/user-space contract. Rust structs and the C header come from one definition; hidden padding does not compile. |
| `ebpf/` | The probes, in C: reading kernel structs portably needs CO-RE relocations, which stable rustc cannot emit. |
| `agent/` | Loader, collector, prices, verdicts, reports, Kubernetes names, export. |
| `deploy/` | Helm chart and ClickHouse schema. |
| `e2e/` | Tests on real kernels and a real Kubernetes node. |

## Decisions worth knowing

**Aggregate in the kernel what can be added up.** Bytes are summed in maps whose size is bounded by processes and traffic classes, never by ports or addresses. Only security signals and samples travel as events. Samples have a fixed rate per core: 49 a second for CPU and at most 40 for traffic, however busy the node is.

**Find callers in user space.** Most programs keep no frame pointers. Stepping through their stacks needs large tables for every binary and library in use. They do not belong in kernel memory, so a sample carries the top of the stack instead, and the agent looks up the few instructions that really occur.

**No race when draining.** Every aggregate key carries an epoch. The agent flips the epoch, waits, then reads and deletes keys no probe writes any more. Clearing a live map would lose what arrives in between.

**Count what the kernel accepted.** Bytes come from the return value of `tcp_sendmsg`. Its size argument is only what the application offered, and a non-blocking writer offers the same bytes again on every retry.

**Price the pod, not the Service.** An application connects to a virtual address. The agent watches NAT choose the backend and imports connections that were open before it started. A private address it cannot place is listed as `unknown-zone` and never priced.

**Load the API server by peers, not by cluster size.** An agent lists its own pods each minute and all nodes when it starts, then a few times a day. The address range in a node object says where that node's pods are, but only if the pods of the own node are in theirs: EKS leaves it empty, Calico and Cilium may use other addresses. Whatever it does not explain is looked up once per address, when it gets traffic, and confirmed every half hour. A failed request pauses all others for half a minute, so a slow API server never delays the measuring for long.

**Stay inside a budget.** The agent times its own probes. Above `budget_percent` it sheds detail in steps: fewer stacks, then estimated network, then no network. CPU and security stay on. Estimated traffic never raises a cost alarm.

**Name functions without touching the program.** No agent inside the process, no signal, no pause. Go's names come from the table its runtime needs anyway, Java's from the structures the JVM publishes for its own debugger, the rest from files. All of it is untrusted input: every read may fail, every loop and buffer has a limit, and paths are opened inside the container's own root.

**Read symbols in a process of its own.** The library that reads symbols and DWARF maps files into memory and trusts the sizes they state. A file cut short at the wrong moment, or 16 KB that claim to unpack to 32 TB, end the process that reads them. So a helper without any rights reads them. It gets open files, not paths, and when one ends it, only that file has fewer details.

**More work is not a regression.** When a workload sends and receives three times as much and spends its CPU on the same functions in the same proportions, three times the cost is expected, and only what goes beyond it is judged. More bytes one way only, or another mix of functions, is a change in the program. If the budget did not allow to count the traffic, the report says that the question is open instead of accusing the program.

**Follow what lasts.** A new level of cost, higher or lower, is the normal one after a week (`accept_after_days`). So a release that is meant to cost more does not stay red forever, and a fix sets the bar lower. An attack never becomes normal.

**Alarm rarely.** A cost change must last three windows, so a rollout or a cron job alarms nobody. An attack is reported at once. Work done by the container runtime and by the host itself is never called a regression, and what every container start does (runc in memory, a filter for devices) is no attack.

**Lose nothing silently.** A failed map insert is counted and shown. Exports go to disk first, survive an outage of the database, and are sent before the agent exits.
