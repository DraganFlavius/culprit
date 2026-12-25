#!/bin/bash
# Tests the agent on the cluster that kubectl points to, whoever runs it: installs the
# chart, plays an incident on two nodes, upgrades, removes everything again. Nothing
# but kubectl, helm and python3 is used, so it works where nobody can log in to a node.
#
#   SHOP_IMAGE   the demo shop, built from e2e/workloads/Dockerfile (required)
#   CHART        "oci://... --version X" for a published chart; else that of this checkout
#   HELM_ARGS    more arguments, such as --set image.repository=... --set image.tag=...
#   PRICES       a price sheet without [agent]; else config/prices.example.toml
#   PULL_SECRET  a docker config.json with access to private images
#   KEEP=yes     leaves everything in place at the end
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${SHOP_IMAGE:?the image of the demo shop}"
out=$PWD/target/cluster
rm -rf "$out"; mkdir -p "$out"
say() { echo "[${SECONDS}s] $*"; }
within() { # seconds command...
  local end=$((SECONDS + $1)); shift
  until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || { echo "gave up: $*"; return 1; }; sleep 3; done; }
agents() { kubectl -n culprit get pods -l app.kubernetes.io/name=culprit --field-selector status.phase=Running -o jsonpath='{range .items[*]}{.metadata.name} {.spec.nodeName}{"\n"}{end}'; }

# Two nodes that take pods, in two zones if there are two.
kubectl get nodes -o json > "$out/nodes.json"
read -r A B < <(python3 - "$out/nodes.json" <<'P'
import json, sys
ready = [n for n in json.load(open(sys.argv[1]))["items"]
         if n["metadata"]["labels"].get("kubernetes.io/os") == "linux" and not n["spec"].get("unschedulable")
         and any(c["type"] == "Ready" and c["status"] == "True" for c in n["status"]["conditions"])
         and n["metadata"]["labels"].get("eks.amazonaws.com/compute-type") != "fargate"]
assert len(ready) > 1, "this test needs two Linux nodes"
zone = lambda n: n["metadata"]["labels"].get("topology.kubernetes.io/zone")
other = [n for n in ready[1:] if zone(n) != zone(ready[0])] or ready[1:]
print(ready[0]["metadata"]["name"], other[0]["metadata"]["name"])
P
)
kubectl get nodes -L topology.kubernetes.io/zone,node.kubernetes.io/instance-type -o wide
say "nodes $A and $B"

cleanup() {
  status=$?
  if [ $status != 0 ]; then
    { kubectl get pods -A -o wide; kubectl -n culprit describe ds,pods; kubectl -n culprit logs -l app.kubernetes.io/name=culprit --tail=30 --prefix; kubectl -n culprit-test get events; } > "$out/failed.txt" 2>&1 || true
    tail -60 "$out/failed.txt"
  fi
  [ "${KEEP:-}" = yes ] && return
  helm uninstall culprit -n culprit --wait || true
  kubectl delete namespace culprit culprit-test --wait=false || true
  kubectl label nodes --all culprit-test- || true
} 2>/dev/null >&2
trap cleanup EXIT
prepare() { # namespace: may it run node agents, and pull private images?
  kubectl create namespace "$1" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl label namespace "$1" pod-security.kubernetes.io/enforce=privileged --overwrite >/dev/null
  if [ -n "${PULL_SECRET:-}" ]; then
    kubectl -n "$1" create secret generic pull --type=kubernetes.io/dockerconfigjson --from-file=.dockerconfigjson="$PULL_SECRET"
    within 60 kubectl -n "$1" get serviceaccount default
    kubectl -n "$1" patch serviceaccount default -p '{"imagePullSecrets":[{"name":"pull"}]}'
  fi >/dev/null
}
prepare culprit; prepare culprit-test
kubectl label node "$A" "$B" culprit-test=yes --overwrite >/dev/null

# How fast is a node? The same work must cost the same before and after the incident.
kubectl -n culprit-test delete pod calibrate --ignore-not-found >/dev/null
kubectl -n culprit-test run calibrate --image="$SHOP_IMAGE" --restart=Never --overrides="{\"spec\":{\"nodeName\":\"$A\"}}" --command -- loads calibrate >/dev/null
within 300 kubectl -n culprit-test wait --for=jsonpath='{.status.phase}'=Succeeded pod/calibrate --timeout=3s
unit=$(kubectl -n culprit-test logs calibrate); kubectl -n culprit-test delete pod calibrate >/dev/null
shop() { sed "s|__IMAGE__|$SHOP_IMAGE|; s/__UNIT__/$unit/; s/__A__/$A/; s/__B__/$B/" e2e/cluster/shop.yaml; }
shop | kubectl apply -f - >/dev/null
for d in archive cache sessions backup reports checkout web; do kubectl -n culprit-test rollout status "deploy/$d" --timeout=300s >/dev/null; done
say "shop runs, $unit rounds per millisecond"
sleep 25 # its start-up is not what is normal

# The sheet as it is, with a test's patience instead of an operator's.
awk '/^\[/ { skip = $0 == "[agent]" } !skip' "${PRICES:-config/prices.example.toml}" > "$out/prices.toml"
printf '\n[agent]\nwindow_seconds = 20\nlearn_windows = 3\nconfirm_windows = 2\n' >> "$out/prices.toml"
read -ra chart <<< "${CHART:-deploy/helm/culprit}"
read -ra more <<< "${HELM_ARGS:-}"
[ -z "${PULL_SECRET:-}" ] || more+=(--set 'imagePullSecrets[0].name=pull')
install() {
  helm upgrade --install culprit "${chart[@]}" --namespace culprit --set-file config="$out/prices.toml" "${more[@]}" "$@" >/dev/null
  kubectl -n culprit rollout status ds/culprit --timeout=300s
}
install
reports() { # name: the last report of every node
  mkdir -p "$out/$1"
  while read -r pod node; do
    kubectl -n culprit exec "$pod" -- /culprit show --state /var/lib/culprit --json < /dev/null > "$out/$1/$node.json"
  done < <(agents)
}
sleep 130 # three windows to learn from, and one to compare
reports healthy
kubectl -n culprit logs -l app.kubernetes.io/name=culprit --tail=-1 --prefix > "$out/learning.log"
say "baseline learned"

web=$(kubectl -n culprit-test get pod -l app=web -o name)
kubectl -n culprit-test exec "$web" -- sh -c 'cp /bin/loads /tmp/.kworker-upd; /tmp/.kworker-upd miner-sim 9999 203.0.113.50 >/dev/null 2>&1 &'
kubectl -n culprit-test patch deploy checkout --type=json -p '[{"op":"replace","path":"/spec/template/spec/containers/0/command/1","value":"v2"}]' >/dev/null
kubectl -n culprit-test rollout status deploy/checkout --timeout=180s >/dev/null
found() { [ "$(kubectl -n culprit logs -l app.kubernetes.io/name=culprit --tail=-1 | grep -cE '"to":"(code_regression|suspicious_process)".*"workload":"culprit-test/')" -ge 2 ]; }
within 240 found || true
sleep 25
reports incident
kubectl -n culprit logs -l app.kubernetes.io/name=culprit --tail=-1 > "$out/agent.log"
say "incident played"

install --set podAnnotations.upgrade=yes
sleep 70
reports upgraded
kubectl -n culprit logs -l app.kubernetes.io/name=culprit --tail=-1 > "$out/upgraded.log"
kubectl -n culprit get pods -o json > "$out/pods.json"
kubectl -n culprit exec ds/culprit -- /culprit show --state /var/lib/culprit | head -30
say "upgraded"

if [ "${KEEP:-}" != yes ]; then
  helm uninstall culprit --namespace culprit --wait >/dev/null
  within 60 sh -c "[ -z \"\$(kubectl -n culprit get pods -o name)\" ]"
  kubectl get clusterrole,clusterrolebinding -o name | grep -i culprit && { echo "FAIL something of the chart is left"; exit 1; }
  say "removed"
fi
python3 e2e/cluster/check.py "$out" "$A" "$B"
