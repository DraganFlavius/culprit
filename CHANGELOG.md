# Changelog

What changed for whoever runs culprit. The newest version comes first.

## 0.2.0

The first public release.

- **Cost in dollars** of CPU, memory and network, per container and per function, at the prices you enter. CPU and bytes are exact, functions are sampled and show their error. Traffic is billed by where it really goes, also behind a Kubernetes Service.
- **What changed and why:** a function that got more expensive, traffic that moved to a dearer route, memory that grew. More requests with the same mix of functions are not called a regression.
- **Attacks beside the bill:** programs from odd places, opened tokens, queries of the cloud's metadata service, mining pools, loaded eBPF. Each score lists its reasons.
- **Function names** for Go and Java as they are, for C, C++ and Rust with their symbol table, and for Node.js, Python 3.12+ and .NET 8+ after setting one environment variable.
- **Reports** as JSON and HTML, findings as JSON lines, export to ClickHouse and OpenTelemetry.
- **Runs on** Kubernetes 1.25 and later with Linux 5.15 and later or RHEL 9, on x86, and on ARM from Linux 6.0. Without privileged mode or `CAP_SYS_ADMIN`, below 1% of the node, with SELinux enforcing.
- **Signed:** image, chart and binaries. [SECURITY.md](https://github.com/DraganFlavius/culprit/blob/main/SECURITY.md) shows how to verify them.

Not tested yet on managed services such as EKS, GKE or AKS. The full list of limits is in the [README](https://github.com/DraganFlavius/culprit#known-limits).

```sh
helm install culprit oci://ghcr.io/draganflavius/charts/culprit --version 0.2.0 \
  -n culprit --create-namespace --set-file config=prices.toml
```
