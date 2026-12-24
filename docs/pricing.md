# From measurements to dollars

You enter prices; the agent never invents them. Use what you really pay (spot, savings plans, negotiated rates), not the list price.

## CPU

```
core_hour          = node_hourly_usd / vCPUs
workload_cpu_usd   = cpu_seconds / 3600 × core_hour
function_cpu_usd   = workload_cpu_usd × function_samples / workload_samples
```

`cpu_seconds` is the kernel's own accounting for the cgroup, so the workload is exact. Samples only decide how it splits between functions. The error shown is the 95% sampling error.

## Idle capacity

A node costs the same when nobody uses it. Each workload gets a share in proportion to the cores it used:

```
idle_usd = cpu_usd × (node_vCPUs / used_vCPUs − 1)
```

For every window, `cpu_usd + idle_usd` over all exported rows is the price of the node. Two rows make that complete: `(culprit)` for the agent itself and `(small workloads)` for everything too small to list. The tests check this sum.

## Network

```
class_usd          = sent_GiB × tx_usd_per_gb + received_GiB × rx_usd_per_gb
function_net_usd   = class_usd × function_bytes_sampled / class_bytes_sampled
```

The class (same zone, cross zone, cross region, internet or your own) comes from the destination address and the CIDRs in your price sheet. On Kubernetes, node zones are learned from `topology.kubernetes.io/zone`. Cross-zone traffic is billed in both directions, and each node reports its own half.

One sample is taken per 64 KiB, at most 40 a second and core. Traffic too small for a sample stays on its own line, `[not sampled]`, so functions always add up to their workload.

## Comparing with the invoice

`deploy/clickhouse.sql` creates `culprit.windows`, `culprit.functions` and the view `culprit.daily`. Columns ending in `_usd`, `_seconds` and `_bytes` can be summed. Columns ending in `_usd_month` are rates and must not be.

What the invoice contains and culprit does not: memory priced separately, disks, load balancers, NAT gateways, TCP/IP headers and retransmits, support and tax.
