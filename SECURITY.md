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
| `SYS_PTRACE`, `DAC_READ_SEARCH`, `CHECKPOINT_RESTORE` | read executables of other processes to name their functions |
| `hostPID`, `hostNetwork` | see the node's processes and address translations |
| Kubernetes API: `list` pods and nodes | names and zones |

Not used: privileged mode, `CAP_SYS_ADMIN`, any write to the Kubernetes API, any listening port.

## What it records

| Recorded | Never read |
|---|---|
| workload, pod and program names | packet payloads, URLs, headers |
| function names and source lines | function arguments, memory contents |
| byte counts per destination class | environment variables |
| destination IP addresses and ports | contents of the files it reports as opened |
| paths of a fixed list of sensitive files, when opened | command-line arguments |

A destination IP address can be personal data under GDPR. It appears in `report.json`, `report.html` and in the text of a finding.

## Where it goes

Reports stay in the state directory on the node. Data leaves the node only for the Kubernetes API server and, if configured, your ClickHouse. There is no telemetry.
