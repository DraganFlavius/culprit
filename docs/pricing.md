# From measurements to dollars

You enter prices; the agent never invents them. Use what you really pay (spot, savings plans, negotiated rates), not the list price.

One sheet serves a whole cluster. `[[node.type]]` gives nodes a price by their Kubernetes labels, such as `node.kubernetes.io/instance-type` and the label for spot; the first entry that fits counts. A node that fits none has the general price of `[node]`, or is refused if there is none.

## CPU

```
core_hour          = node_hourly_usd / vCPUs
workload_cpu_usd   = cpu_seconds / 3600 × core_hour
function_cpu_usd   = workload_cpu_usd × function_samples / workload_samples
```

`cpu_seconds` is the kernel's own accounting for the cgroup, so the workload is exact. Samples only decide how it splits between functions. The error shown is the 95% sampling error.

## Memory

Priced when the sheet has `memory_usd_per_gib_hour`. That amount comes out of `hourly_usd`, so the node still costs what you pay:

```
core_hour           = (node_hourly_usd − node_GiB × memory_usd_per_gib_hour) / vCPUs
workload_memory_usd = average_GiB × hours × memory_usd_per_gib_hour
```

Providers do not publish the split. Derive it from two instance types that differ only in memory: the difference in price divided by the difference in GiB.

`average_GiB` is what the kubelet calls the working set: the memory of the cgroup without file cache that was not used lately. It is read every five seconds and weighed by time. Memory is billed per workload, not per function.

A workload whose memory cost grew by 40% and $0.50 a month gets the verdict `memory_growth`, judged on its own so that a leak in a busy program is not hidden by its CPU bill.

## Idle capacity

A node costs the same when nobody uses it. Each workload gets a share in proportion to what it used, separately for cores and for memory:

```
idle_usd = cpu_usd    × (node_vCPUs / used_vCPUs − 1)
         + memory_usd × (node_GiB / used_GiB − 1)
```

The kernel's own memory belongs to no workload and counts as idle. For every window, `cpu_usd + memory_usd + idle_usd` over all exported rows is the price of the node. Two rows make that complete: `(culprit)` for the agent itself and `(small workloads)` for everything too small to list. `(ended pods)` is what pods used in their last seconds, between the last reading and their end; readings are five seconds apart. The tests check this sum.

## Network

```
class_usd          = sent_GiB × tx_usd_per_gb + received_GiB × rx_usd_per_gb
function_net_usd   = class_usd × function_bytes_sampled / class_bytes_sampled
```

The class (same zone, cross zone, cross region, internet or your own) comes from the destination address and the CIDRs in your price sheet. On Kubernetes, node zones are learned from `topology.kubernetes.io/zone`, and pods are where their node is. `[kubernetes.zone_cidrs]` says in which zone each subnet is, for databases and other peers that are not in the cluster; every node then judges from its own zone.

Traffic to a cloud's own services often goes to public addresses and costs nothing or less, S3 in the same region for example. Give their ranges a class; `deploy/price-sheet.py` does that for S3 and DynamoDB.

Cross-zone traffic is billed in both directions, and each node reports its own half.

One sample is taken per 64 KiB, at most 40 a second and core. Traffic too small for a sample stays on its own line, `[not sampled]`, so functions always add up to their workload.

## Comparing with the invoice

`deploy/clickhouse.sql` creates `culprit.windows`, `culprit.functions` and the view `culprit.daily`. Columns ending in `_usd`, `_seconds` and `_bytes` can be summed. Columns ending in `_usd_month` are rates and must not be.

What the invoice contains and culprit does not: disks, load balancers, NAT gateways, TCP/IP headers and retransmits, support and tax.
