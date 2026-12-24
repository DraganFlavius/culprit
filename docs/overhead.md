# Overhead

Two questions, two measurements.

**What does the agent consume?** It accounts for itself: every probe is timed (one call in 64), the daemon's CPU comes from the kernel, and each report prints the sum as a percentage of the node, next to the budget.

**What do its neighbours lose?** `e2e/workloads/overhead.sh` runs three loads with and without the agent, back to back, and compares each pair:

1. a loop that only computes;
2. 10,000 requests a second, 1 KiB in and 4 KiB out, over four connections, watching the median and the 99th percentile of latency;
3. a flood of 1 KiB sends as fast as one core can, the worst case for a probe on every send.

It prints the median of eight pairs and the range, because a laptop or a shared runner drifts more than the agent costs. Run it on your own hardware:

```sh
gcc -O2 -o loads e2e/workloads/loads.c
sudo env "PATH=$PWD:$PWD/target/release:$PATH" PRICES=config/prices.example.toml sh e2e/workloads/overhead.sh
```

Settings: 49 CPU samples a second and core, one traffic sample per 64 KiB but at most 40 a second and core, 60-second windows.

## Results

### GitHub-hosted runner, 24 December 2026

4 vCPUs, Linux 7.0, commit `b9691b9`. Every pull request repeats this; the numbers are in the summary of its `end-to-end` job.

| With the agent | Exact counting | With the 1% budget, 20 s into a flood |
|---|---|---|
| CPU loop, speed | −0.1% (−0.3 to +0.2) | 0.0% (−0.1 to +0.0) |
| 10,000 requests/s, median latency, 33 µs without | +1.2% (−0.9 to +3.9) | −0.7% (−4.6 to +2.8) |
| 10,000 requests/s, 99th percentile, 46 µs without | +7.1% (−1.8 to +22.9) | +1.1% (−9.1 to +8.0) |
| Flood of 1.8 million sends/s, speed | **−3.5%** (−8.2 to −1.4) | −1.2% (−3.2 to +1.3) |

Medians of eight pairs, with the range. Every range for latency includes zero. The flood is the one load that clearly pays, until the budget makes the agent count less exactly.

The agent itself used 0.04% to 0.12% of a 2-vCPU node under the normal load of the tests, and at most 85 MiB of memory with the helper that reads symbols, on a machine where everything a CI runner does is running. The buffer for samples adds 512 KiB per core in the kernel, 2 MiB at least.

### Laptop, 23 December 2026, an earlier version

Intel Core i5-8350U, 8 threads, Windows 11 with WSL2 (Linux 6.18). Single pairs ranged from about −37% to +23%, so read these as an order of magnitude.

| Measured | Result |
|---|---|
| The agent under normal load, three test runs | 0.1% to 1.1% of a 2-vCPU node |
| Peak memory of the agent on the Kubernetes node | 65 MiB |
| CPU loop, speed | no measurable change (medians +0.5%, +0.2%, −1.7%) |
| Flood of 1 KiB sends, speed, exact counting | −12.9%, −13.6%, −15.3% |
| The same with the 1% budget, after 20 s | −23.2%, −23.9%, −9.8% |

The budget did not help there. It is a share of the whole node, and one flooding core on eight threads can feel the probes while the node stays within 1%. A busy proxy that sends hundreds of thousands of small messages a second may notice. Measure before you deploy there.
