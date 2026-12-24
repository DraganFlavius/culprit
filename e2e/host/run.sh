#!/bin/bash
# The incident scenario of e2e/vm on this machine's own kernel, beside everything
# else that runs here. This is how ARM is tested, where CI cannot start a VM.
# Needs Docker, root through sudo, and target/release/culprit.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=$PWD/target/host
sudo rm -rf "$out"
mkdir -p "$out/bin" "$out/out"
cp target/release/culprit "$out/bin/"
rustc -O -g -C force-frame-pointers=no -o "$out/bin/checkout" e2e/workloads/checkout.rs
gcc -O2 -g -fomit-frame-pointer -fno-optimize-sibling-calls -o "$out/bin/loads" e2e/workloads/loads.c
sed 's/^# memory_usd/memory_usd/' config/prices.example.toml > "$out/prices.toml"
sudo modprobe -a veth nf_conntrack nf_nat nf_conntrack_netlink nft_nat nft_compat xt_nat xt_tcpudp 2>/dev/null || true

# Networks and address translations stay inside this container; the kernel, its
# processes and cgroups are the machine's.
docker run --rm --privileged --pid=host --cgroupns=host -v "$out:/host" -v "$PWD/e2e:/e2e:ro" ubuntu:24.04 bash -c '
  set -e
  apt-get update -qq && apt-get install -y -qq --no-install-recommends iproute2 iptables >/dev/null
  cp /host/bin/* /bin/ && cp /host/prices.toml /prices.toml && cp /e2e/workloads/overhead.sh /overhead.sh
  mkdir -p /var/run/secrets/kubernetes.io/serviceaccount /tmp/out
  echo fake-demo-token > /var/run/secrets/kubernetes.io/serviceaccount/token
  mountpoint -q /sys/kernel/tracing || mount -t tracefs tracefs /sys/kernel/tracing
  IPTABLES=iptables QUICK=1 sh /e2e/vm/scenario.sh > /tmp/log.txt 2>&1 || true
  for p in $(cat /sys/fs/cgroup/shop/*/cgroup.procs); do kill -9 $p || true; done
  sleep 1; find /sys/fs/cgroup/shop -depth -type d -exec rmdir {} + || true
  cp -r /tmp/out/. /host/out/ && cp /tmp/log.txt /host/console.log && chmod -R a+rX /host'
grep -A40 "^### daemon exit" "$out/console.log" | head -40
python3 e2e/vm/check.py "$out/console.log" "$out/out"
