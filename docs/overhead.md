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

Settings: 49 Hz CPU sampling, one stack per 64 KiB of traffic, 60-second windows.

## Results

Machine: Intel Core i5-8350U, 8 threads, Windows 11 with WSL2 (Linux 6.18). The node tests ran in a 2-vCPU virtual machine on it. This is one virtualised laptop, not a server.

| Measured | Result |
|---|---|
| The agent under normal load, three test runs | 0.1% to 1.1% of the 2-vCPU node |
| Peak memory of the agent on the Kubernetes node | 65 MiB |
| CPU loop, speed | no measurable change (medians +0.5%, +0.2%, −1.7%) |
| Flood of 1 KiB sends, speed, exact counting | −12.9%, −13.6%, −15.3% |
| The same with the 1% budget, after 20 s | −23.2%, −23.9%, −9.8% |

Single pairs in these runs ranged from about −37% to +23%, so read the medians as an order of magnitude.

The budget is a share of the whole node. One flooding core on an eight-thread machine can therefore feel the probes while the node stays within 1%, and the budget does not protect it. A busy proxy that sends hundreds of thousands of small messages a second would notice. Measure before you deploy there.
