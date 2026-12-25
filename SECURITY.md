# Security

## Report a vulnerability

Use [private vulnerability reporting](https://github.com/DraganFlavius/culprit/security/advisories/new). Please do not open a public issue. This is a one-person project: expect a first answer within days, not hours. Fixes go to the latest release only.

## Verify a release

Images and the chart are signed in GitHub Actions with a short-lived certificate, so there is no key to leak. Check that they were built from this repository:

```sh
cosign verify ghcr.io/draganflavius/culprit:VERSION \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/DraganFlavius/culprit/.github/workflows/release.yml@refs/tags/vVERSION
```

`SHA256SUMS`, attached to each release, covers the binaries and the chart. It is signed the same way:

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/DraganFlavius/culprit/.github/workflows/release.yml@refs/tags/vVERSION
```

The image exists for x86 and ARM, and carries an SBOM and build provenance.

## What the agent can do on a node

It is a trusted node component: with the access below, whoever controls the agent can read other processes on the node. Treat its image and config like those of the kubelet.

| Access | Why |
|---|---|
| `BPF`, `PERFMON` | load probes, sample CPU |
| `NET_ADMIN` | read the connection table; the agent never changes network settings |
| `SYS_PTRACE`, `DAC_READ_SEARCH`, `CHECKPOINT_RESTORE` | read executables of other processes, `/tmp/perf-PID.map` files and a JVM's method tables, to name functions |
| `hostPID`, `hostNetwork` | see the node's processes and address translations |
| AppArmor `Unconfined`, SELinux `spc_t` | look at programs of the host and of privileged pods; the default profiles allow only containers like itself. The seccomp profile stays the runtime's default |
| Kubernetes API: `list` pods and nodes | names, zones, and the labels that say what a node costs; pods of its own node, and single pods elsewhere by address |

Not used: privileged mode, `CAP_SYS_ADMIN`, any write to the Kubernetes API, any listening port.

**A container cannot stop the agent with a broken program.** Naming functions means reading files that belong to others.

- Symbols and debug information are read by a separate process without capabilities. Its system calls are limited to reading what it is given; it cannot start programs, open connections or write files. It may use 256 MiB of memory and 10 seconds per file. If a file ends it, that file goes without source lines, or without names, and measuring continues. The agent's log names the file.
- The other readers (Go's tables, frame tables, a JVM's structures, perf maps) are written in safe Rust, read with a limit on every size and loop, and are tested with inputs damaged at random.

## What it records

| Recorded | Never read |
|---|---|
| workload, pod and program names | packet payloads, URLs, headers |
| function names and source lines | the heap of any process |
| byte counts per destination class | environment variables |
| destination IP addresses and ports | contents of the files it reports as opened |
| paths of a fixed list of sensitive files, when opened | command-line arguments |

**Stacks.** To find out which function called which, every sample brings the top 2 KiB of the running thread's stack, and for some processes another 8 KiB, into the agent's memory. It can hold anything the program keeps in local variables. The agent uses only the return addresses in it; it never stores, logs or sends the rest, and the next samples overwrite it. `copy_stacks = false` under `[agent]` turns this off, at the price described in [docs/languages.md](docs/languages.md).

Java is the one language whose names exist only in memory. For it the agent reads the JVM's own tables of compiled methods (class, method, file and line), never the heap or a stack, and never writes. `java_names = false` under `[agent]` turns that off.

A destination IP address can be personal data under GDPR. It appears in `report.json`, `report.html` and in the text of a finding.

## Where it goes

Reports stay in the state directory on the node. Data leaves the node only for the Kubernetes API server and, if configured, your ClickHouse or OpenTelemetry collector. There is no telemetry.
