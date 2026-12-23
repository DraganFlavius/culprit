#!/usr/bin/env bash
# Every test, from a bare Ubuntu 24.04 container. CI and laptops run
# the same three commands; without KVM it still works, several times slower:
#   docker build -t culprit:e2e .
#   docker save culprit:e2e -o agent-image.tar
#   docker run --rm --privileged --pid=host --cgroupns=host -v "$PWD:/src" ubuntu:24.04 /src/e2e/all.sh
# On Windows, double-click e2e/all.cmd.
# Reports and logs end up in target/e2e.
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd); out=$src/target/e2e; image=$src/agent-image.tar
kubernetes=v1.33.13; helm=v3.18.6
say() { printf '\n==== %s\n' "$*"; }
[ -f "$image" ] || { echo "build the image first, see the top of $0"; exit 1; }

rm -rf "$out"; mkdir -p "$out"; exec > >(tee "$out/run.log") 2>&1
say "packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends ca-certificates curl gcc libc6-dev python3 rustup clang libbpf-dev \
  qemu-system-x86 busybox-static cpio zstd iproute2 iptables openssl e2fsprogs kmod \
  etcd-server containerd runc containernetworking-plugins >/dev/null
# A copy: the mounted folder can be slow and belongs to another user.
export WORK=/tmp/culprit-e2e CARGO_TARGET_DIR=/tmp/culprit-target
rm -rf /tmp/culprit; mkdir -p "$WORK" /tmp/culprit
tar -C "$src" --exclude=./target --exclude=./.git --exclude=./agent-image.tar -cf - . | tar -C /tmp/culprit -xf -
cd /tmp/culprit

get() { curl -fsSL --retry 3 -o "$2" "$1"; echo "$(curl -fsSL --retry 3 "$1.$3" | cut -d' ' -f1)  $2" | sha256sum -c --quiet; }
if [ -z "${K8SBIN:-}" ]; then
  say "Kubernetes $kubernetes"
  export K8SBIN=$WORK/k8sbin; mkdir -p "$K8SBIN"
  for b in kube-apiserver kube-controller-manager kube-scheduler kube-proxy kubelet kubectl; do
    get "https://dl.k8s.io/$kubernetes/bin/linux/amd64/$b" "$K8SBIN/$b" sha256
  done
  chmod +x "$K8SBIN"/*
fi
if ! command -v helm >/dev/null; then
  get "https://get.helm.sh/helm-$helm-linux-amd64.tar.gz" /tmp/helm.tar.gz sha256sum
  tar -xzf /tmp/helm.tar.gz -C /usr/local/bin --strip-components=1 linux-amd64/helm
fi

save() { # directory under target/e2e
  mkdir -p "$out/$1"
  cp -r "$WORK"/*console.log "$WORK"/result/out "$out/$1/" 2>/dev/null || true
  cp -r "$WORK/k8s-result/out" "$out/$1/kubernetes" 2>/dev/null || true
}
trap "save 6.8" EXIT
[ -w /dev/kvm ] && say "KVM is available" || say "no KVM: emulating the CPU"
export PATH="$CARGO_TARGET_DIR/release:$WORK:$PATH" PRICES=config/prices.example.toml
overhead() {
  mountpoint -q /sys/kernel/tracing || mount -t tracefs tracefs /sys/kernel/tracing
  echo "exact counting, no budget:"; sed 's/^budget_percent.*/budget_percent = 100.0/' $PRICES > /tmp/free.toml
  PRICES=/tmp/free.toml sh e2e/workloads/overhead.sh
  echo "with the 1% budget, 20 s after the flood starts:"
  WARM=20 sh e2e/workloads/overhead.sh
}
failed=()
stage() { say "$1"; bash -euo pipefail -c "$2" || failed+=("$1"); } # one failure must not hide the next
export -f overhead
stage "format, lints and unit tests" "rustc --version; cargo fmt --all --check; cargo clippy --workspace --all-targets --locked -- -D warnings; cargo test --workspace --locked"
stage "stock Ubuntu 5.15 kernel in a VM" "KERNEL=5.15 e2e/vm/run.sh"
save 5.15
stage "stock Ubuntu 6.8 kernel in a VM" e2e/vm/run.sh # last: the Kubernetes test boots this one
stage "Kubernetes node, installed from the image and the chart" "AGENT_IMAGE='$image' e2e/k8s/run.sh"
stage "overhead on this machine: $(uname -r), $(nproc) CPUs" "overhead | tee '$out/overhead.txt'"
if [ ${#failed[@]} -gt 0 ]; then printf 'FAILED: %s\n' "${failed[@]}"; exit 1; fi
say "all passed"
