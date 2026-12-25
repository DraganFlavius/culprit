#!/bin/bash
# One agent in a cluster of thousands: this machine is a real k3s node, the others and
# their pods exist only in the API. The addresses of those pods are not in the range
# of their node, so they have to be looked up. Needs what e2e/k3s/run.sh needs.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=$PWD/target/scale bin=$PWD/target/k3s/bin
export KUBECONFIG=$out/kubeconfig PATH=$bin:$PATH NODES=${NODES:-5000} PODS=${PODS:-15000}
say() { echo "[${SECONDS}s] $*"; }
within() { # seconds command...
  local end=$((SECONDS + $1)); shift
  until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || { echo "gave up: $*"; return 1; }; sleep 2; done; }
STEP=build e2e/k3s/run.sh
rm -rf "$out"; mkdir -p "$out"; sudo rm -rf /var/lib/culprit
cleanup() {
  [ "$?" = 0 ] || { kubectl -n culprit describe pods | tail -30; kubectl -n culprit logs ds/culprit | tail; sudo journalctl -u culprit-k3s --no-pager | tail -20; } || true
  sudo systemctl stop culprit-k3s || true
  sudo pkill -9 -f "$bin/|containerd-shim-runc-v2 -namespace k8s.io" || true
  sudo ip link del farnet || true
} 2>/dev/null
trap cleanup EXIT
# The address of a pod far away. In truth it ends here.
sudo ip link add farnet type dummy
sudo ip addr add 10.200.0.7/32 dev farnet
target/k3s/shop/loads sink & disown
sudo systemd-run -q --unit=culprit-k3s -p Delegate=yes -p KillMode=process -p LimitNOFILE=1048576 "$bin/k3s" server \
  --disable traefik,servicelb,metrics-server,local-storage --cluster-cidr=100.64.0.0/10 --node-name node-a --node-label topology.kubernetes.io/zone=eu-1a --node-label pool=general \
  --kube-controller-manager-arg='controllers=*,-node-lifecycle-controller,-pod-garbage-collector-controller,-taint-eviction-controller' \
  --write-kubeconfig "$KUBECONFIG" --write-kubeconfig-mode 644
within 120 kubectl wait --for=condition=Ready node/node-a --timeout=5s
sudo "$bin/k3s" ctr images import target/k3s/images.tar >/dev/null; rm target/k3s/images.tar
within 120 kubectl -n default get serviceaccount default
kubectl proxy --port=8901 >/dev/null & disown
sleep 2
python3 e2e/scale/crowd.py
say "$NODES nodes and $PODS pods in the API"

kubectl run talker --image=shop:1 --image-pull-policy=Never --restart=Never --overrides='{"spec":{"nodeName":"node-a"}}' --command -- loads reports 9999 10.200.0.7 >/dev/null
within 120 kubectl wait --for=condition=Ready pod/talker --timeout=5s
python3 - > "$out/prices.toml" <<'P'
sheet = open("config/prices.example.toml").read().replace("window_seconds = 60", "window_seconds = 20")
print(sheet.replace('\n[internet]', '\n[[node.type]]\nlabels = { pool = "general" }\nhourly_usd = 0.2\n\n[internet]', 1).replace("hourly_usd = 0.1008", "# hourly_usd", 1))
P
start=$SECONDS
helm install culprit deploy/helm/culprit --namespace culprit --create-namespace --set-file config="$out/prices.toml" \
  --set image.repository=culprit --set image.tag=e2e --set 'nodeSelector.kubernetes\.io/hostname=node-a' >/dev/null
within 180 kubectl -n culprit exec ds/culprit -- /culprit health --state /var/lib/culprit
say "measuring $((SECONDS - start)) s after helm install"
sleep 75
kubectl -n culprit exec ds/culprit -- /culprit show --state /var/lib/culprit --json > "$out/report.json"
kubectl -n culprit get pods -l app.kubernetes.io/name=culprit -o json > "$out/pods.json"
uid=$(kubectl -n culprit get pods -l app.kubernetes.io/name=culprit --field-selector spec.nodeName=node-a -o jsonpath='{.items[0].metadata.uid}')
find /sys/fs/cgroup -path "*pod${uid//-/?}*" -name memory.peak -exec cat {} + | sort -n | tail -1 > "$out/peak"
for q in "pods?fieldSelector=status.podIP=10.200.0.7" "pods?fieldSelector=spec.nodeName=node-a" "nodes"; do
  python3 -c 'import sys, time, urllib.request as u; t = time.time(); b = len(u.urlopen(f"http://127.0.0.1:8901/api/v1/{sys.argv[1]}&resourceVersion=0".replace("nodes&", "nodes?")).read()); print(f"{sys.argv[1]}: {b / 1e6:.2f} MB in {(time.time() - t) * 1000:.0f} ms")' "$q"
done
python3 e2e/scale/check.py "$out"
