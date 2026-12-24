#!/bin/bash
# Installs the agent as an operator would, on a real Kubernetes distribution: k3s
# on this machine, under systemd. Then an incident, an upgrade and a removal.
# Needs Docker, systemd, root through sudo.
#
# CHART: the chart to install, "oci://... --version X" for a published one, whose
# image it then uses. Without it this checkout is built and installed.
# NETWORK=cilium: Cilium in place of flannel and kube-proxy, as many managed
# clusters have it.
# KUBERNETES=oldest: the oldest version that the chart accepts, on x86.
# STEP=build only fetches and builds what the test needs, STEP=test only tests with
# it: rhel.sh does the second in a virtual machine.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=$PWD/target/k3s
state=/var/lib/culprit
k3s=v1.36.0+k3s1 helm=v3.18.6 cilium=1.18.4
case $(uname -m) in
  x86_64) arch=amd64 binary=k3s sum=efa953454c8f7bf8d9d35c2dad2a76c9bdaac6860d60361629a3a2719009876b ;;
  aarch64) arch=arm64 binary=k3s-arm64 sum=5a4e4e76ddacb7997384746992439b9a75ed930d8d2b9caf1938571d416d8a0e ;;
esac
[ "${KUBERNETES:-}" != oldest ] || k3s=v1.25.16+k3s4 sum=6e35d44f6b026c30537e22c9033dd1c959b8ea9714795ce688f7baadf445eacc
export KUBECONFIG=$out/kubeconfig PATH=$out/bin:$PATH
say() { echo "[${SECONDS}s] $*"; }

if [ "${STEP:-}" != test ]; then
  sudo rm -rf "$out"
  mkdir -p "$out/bin" "$out/shop"
  curl -sfL --retry 5 --retry-all-errors -o "$out/bin/k3s" "https://github.com/k3s-io/k3s/releases/download/${k3s/+/%2B}/$binary"
  echo "$sum  $out/bin/k3s" | sha256sum -c --quiet
  chmod +x "$out/bin/k3s"
  ln -s k3s "$out/bin/kubectl"
  if ! cp "$(command -v helm)" "$out/bin/" 2>/dev/null; then
    file=helm-$helm-linux-$arch.tar.gz
    (cd "$out" && curl -sfL --retry 5 --retry-all-errors --remote-name-all "https://get.helm.sh/$file" "https://get.helm.sh/$file.sha256sum" &&
      sha256sum -c --quiet "$file.sha256sum" && tar -xzf "$file" --strip-components=1 -C bin "linux-$arch/helm")
  fi

  # The shop: small programs whose behaviour is known.
  gcc -O2 -g -static -o "$out/shop/loads" e2e/workloads/loads.c -lm # runs on the node too
  rustc -O -g -o "$out/shop/checkout" e2e/workloads/checkout.rs
  printf 'FROM debian:trixie-slim\nCOPY loads checkout /bin/\n' > "$out/shop/Dockerfile"
  docker build -q -t shop:1 "$out/shop" >/dev/null
  images=shop:1; [ -n "${CHART:-}" ] || images="$images culprit:e2e"
  [ -n "${CHART:-}" ] || docker build -q -t culprit:e2e . >/dev/null
  # shellcheck disable=SC2086 # two words, two images
  docker save -o "$out/images.tar" $images
  say "images built"
fi
[ "${STEP:-}" != build ] || exit 0
sudo rm -rf "$state"

cleanup() {
  [ "$?" = 0 ] || { kubectl get pods -A -o wide; kubectl -n culprit describe pods | tail -30; sudo journalctl -u culprit-k3s --no-pager | tail -20; } || true
  sudo systemctl stop culprit-k3s || true
  # k3s leaves its containers running when it stops.
  sudo pkill -9 -f "$out/|containerd-shim-runc-v2 -namespace k8s.io" || true
  sudo ip link del shopnet || true
} 2>/dev/null
trap cleanup EXIT
# An address of the public internet, as far as prices are concerned.
sudo ip link add shopnet type dummy
sudo ip addr add 203.0.113.50/32 dev shopnet
"$out/shop/loads" sink & disown

k3s_binary=$out/bin/k3s selinux=()
if [ "$(getenforce 2>/dev/null)" = Enforcing ]; then
  k3s_binary=/usr/local/bin/k3s selinux=(--selinux) # where its policy expects it
  sudo install -m 755 "$out/bin/k3s" $k3s_binary
  sudo restorecon $k3s_binary
fi
network=()
[ "${NETWORK:-}" != cilium ] || network=(--flannel-backend=none --disable-network-policy --disable-kube-proxy)
sudo systemd-run -q --unit=culprit-k3s -p Delegate=yes -p KillMode=process -p LimitNOFILE=1048576 "$k3s_binary" server \
  --disable traefik,servicelb,metrics-server,local-storage --node-name node-a --node-label topology.kubernetes.io/zone=eu-1a \
  "${network[@]}" "${selinux[@]}" --write-kubeconfig "$KUBECONFIG" --write-kubeconfig-mode 644
within() { # seconds command...
  local end=$((SECONDS + $1)); shift
  until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || { echo "gave up: $*"; return 1; }; sleep 2; done; }
within 120 kubectl get node node-a
if [ "${NETWORK:-}" = cilium ]; then
  helm install cilium cilium --repo https://helm.cilium.io --version $cilium --namespace kube-system --set kubeProxyReplacement=true \
    --set k8sServiceHost=127.0.0.1 --set k8sServicePort=6443 --set operator.replicas=1 --set ipam.mode=kubernetes --set envoy.enabled=false >/dev/null
fi
within 300 kubectl wait --for=condition=Ready node/node-a --timeout=5s
sudo "$k3s_binary" ctr images import "$out/images.tar" >/dev/null
rm -f "$out/images.tar"
within 120 kubectl -n default get serviceaccount default
say "Kubernetes $(kubectl version -o json | python3 -c 'import json, sys; print(json.load(sys.stdin)["serverVersion"]["gitVersion"])') on $(uname -r) $(uname -m)"

sed "s/__UNIT__/$("$out/shop/loads" calibrate)/" e2e/k3s/shop.yaml | kubectl apply -f - >/dev/null
for d in cache checkout mailer reports sessions web; do kubectl -n shop rollout status "deploy/$d" --timeout=180s >/dev/null; done
sleep 25 # its start-up is not what is normal

sed 's/^window_seconds.*/window_seconds = 20/; s/^learn_windows.*/learn_windows = 3/; s/^confirm_windows.*/confirm_windows = 2/; s/^# memory_usd/memory_usd/' \
  config/prices.example.toml > "$out/prices.toml"
image=(); chart=(deploy/helm/culprit)
if [ -n "${CHART:-}" ]; then read -ra chart <<< "$CHART"; else image=(--set image.repository=culprit --set image.tag=e2e); fi
install() { # as in README.md
  helm upgrade --install culprit "${chart[@]}" --namespace culprit --create-namespace --set-file config="$out/prices.toml" "${image[@]}" "$@" >/dev/null
  kubectl -n culprit rollout status ds/culprit --timeout=180s
}
install
learned() { sudo grep -q '"windows":3' $state/baseline.json; }
within 180 learned
sleep 45
sudo cp $state/report.json "$out/healthy.json"
say "baseline learned"

kubectl -n shop exec deploy/web -- sh -c 'cp /bin/loads /tmp/.kworker-upd; /tmp/.kworker-upd miner-sim 9999 203.0.113.50 >/dev/null 2>&1 &'
kubectl -n shop patch deploy checkout --type=json -p '[{"op":"replace","path":"/spec/template/spec/containers/0/command/1","value":"v2"}]' >/dev/null
kubectl -n shop rollout status deploy/checkout --timeout=180s >/dev/null
found() { [ "$(kubectl -n culprit logs ds/culprit | grep -cE '"to":"(code_regression|suspicious_process)".*"workload":"shop/')" -ge 2 ]; }
within 240 found || true
sleep 25
kubectl -n culprit logs ds/culprit > "$out/agent.log"
sudo cp $state/report.json "$out/incident.json"
say "incident found"

# What the container may do, and what an operator asks.
kubectl -n culprit exec ds/culprit -- /culprit health --state $state > "$out/health.txt"
for p in $(pgrep -x "culprit|culprit-symbols"); do
  echo "$(tr '\0' ' ' < "/proc/$p/cmdline" | cut -d' ' -f2) $(sed -n 's/^CapEff:\s*//p' "/proc/$p/status")"
done > "$out/caps.txt"

install --set podAnnotations.upgrade=yes
sleep 70
kubectl -n culprit logs ds/culprit > "$out/upgraded.log"
sudo cp $state/report.json "$out/upgraded.json"
kubectl -n culprit get pods -o json > "$out/pods.json"
say "upgraded"

helm uninstall culprit --namespace culprit --wait >/dev/null
within 60 sh -c '! pgrep -x "culprit|culprit-symbols"'
# Programs and maps belong to the process and end with it. Is that so?
sudo env "PATH=$PATH:/usr/sbin" bpftool prog show > "$out/programs.txt" 2>/dev/null || echo "no bpftool" > "$out/programs.txt"
[ ${#selinux[@]} = 0 ] || sudo ausearch --message avc --start boot > "$out/denied.txt" 2>/dev/null || true
say "removed"
sudo chown -R "$(id -u)" "$out"/*.json
python3 e2e/k3s/check.py "$out"
