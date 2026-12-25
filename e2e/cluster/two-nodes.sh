#!/bin/bash
# A cluster to run run.sh on: this machine in zone eu-1a, and in zone eu-1b a virtual
# machine with Amazon Linux 2023, the system of EKS nodes. What managed clusters do
# differently is on purpose: node prices by label, classes of priority that need a
# quota as on GKE, a CPU limit on the agent.
# NETWORK=cilium: pods get addresses from a pool that no node object mentions, and
# there is no kube-proxy.
# KERNEL=6.12: that of the nodes since EKS 1.33, in place of 6.1.
# Needs what e2e/k3s/run.sh needs, and qemu-system-x86, qemu-utils, cloud-image-utils,
# dnsmasq-base, KVM.
set -euo pipefail
cd "$(dirname "$0")/../.."
bin=$PWD/target/k3s/bin vm=$PWD/target/node-b
export KUBECONFIG=$PWD/target/k3s/kubeconfig PATH=$bin:$PATH
STEP=build e2e/k3s/run.sh
rm -rf "$vm"; mkdir -p "$vm"

# Amazon publishes the image under the name of its version, one for each kernel.
images=$(curl -fsSLI --retry 5 -o /dev/null -w '%{url_effective}' https://cdn.amazonlinux.com/al2023/os-images/latest/)kvm
disk=$(curl -fsSL --retry 5 "$images/" | grep -oE 'al2023-kvm-[^"<>/ ]*x86_64[^"<>/ ]*\.qcow2' | sort -uV | tail -1)
echo "$images/$disk"
(cd "$vm" && curl -fsSL --retry 5 --remote-name-all "$images/$disk" "$images/SHA256SUMS" && sha256sum -c --quiet --ignore-missing SHA256SUMS)
qemu-img resize -q "$vm/$disk" 30G
ssh-keygen -q -t ed25519 -N "" -f "$vm/key"
printf '#cloud-config\nssh_authorized_keys: ["%s"]\n' "$(cat "$vm/key.pub")" > "$vm/user-data"
printf 'instance-id: node-b\nlocal-hostname: node-b\n' > "$vm/meta-data"
mac=52:54:00:12:34:56 net=192.168.77
cloud-localds "$vm/seed.img" "$vm/user-data" "$vm/meta-data"

cleanup() {
  status=$?
  if [ $status != 0 ]; then
    kubectl get nodes -o wide || true; sudo journalctl -u culprit-k3s --no-pager | tail -20 || true
    in_vm sudo journalctl -u k3s-agent --no-pager -o cat 2>/dev/null | grep -v "network not ready" | cut -c1-300 | tail -60 || true; tail -20 "$vm/console.log" || true
  fi
  kill %1 2>/dev/null || true
  sudo systemctl stop culprit-k3s 2>/dev/null || true
  sudo pkill -9 -f "$bin/|containerd-shim-runc-v2 -namespace k8s.io" || true
  sudo pkill -F "$vm/dnsmasq.pid" 2>/dev/null || true
  sudo ip link del tap0 2>/dev/null || true
}
trap cleanup EXIT
sudo ip tuntap add tap0 mode tap user "$(id -un)"
sudo ip addr add $net.1/24 dev tap0; sudo ip link set tap0 up
echo 1 | sudo tee /proc/sys/net/ipv4/ip_forward >/dev/null
sudo iptables -t nat -A POSTROUTING -s $net.0/24 ! -d $net.0/24 -j MASQUERADE
sudo iptables -I FORWARD -i tap0 -j ACCEPT; sudo iptables -I FORWARD -o tap0 -j ACCEPT
sudo dnsmasq --conf-file=/dev/null --port=0 --interface=tap0 --bind-interfaces --pid-file="$vm/dnsmasq.pid" \
  --dhcp-range=$net.2,$net.2,12h --dhcp-option=option:dns-server,1.1.1.1,8.8.8.8
qemu-system-x86_64 -accel kvm -cpu host -smp 2 -m 4G -display none -serial "file:$vm/console.log" \
  -drive "file=$vm/$disk,if=virtio" -drive "file=$vm/seed.img,if=virtio,format=raw" \
  -netdev tap,id=n,ifname=tap0,script=no,downscript=no -device virtio-net-pci,netdev=n,mac=$mac &
# The machine lives for this test only, so there is no identity to check.
in_vm() { ssh -q -i "$vm/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o ServerAliveInterval=20 ec2-user@$net.2 "$@"; }
within() { # seconds command...
  local end=$((SECONDS + $1)); shift
  until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || { echo "gave up: $*"; return 1; }; sleep 3; done; }
within 180 in_vm true
if [ -n "${KERNEL:-}" ]; then
  in_vm "sudo dnf install -y -q kernel$KERNEL && sudo grubby --set-default /boot/vmlinuz-\$(rpm -q --qf '%{version}-%{release}.%{arch}' kernel$KERNEL)" >/dev/null
  in_vm sudo reboot || true
  sleep 5
  within 120 in_vm "uname -r | grep -q '^$KERNEL'"
fi
in_vm "grep PRETTY /etc/os-release; uname -r; getenforce"

# As on GKE: these priorities only where a quota allows them.
cat > "$vm/admission.yaml" <<C
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
  - name: ResourceQuota
    configuration:
      apiVersion: apiserver.config.k8s.io/v1
      kind: ResourceQuotaConfiguration
      limitedResources:
        - resource: pods
          matchScopes: [{ scopeName: PriorityClass, operator: In, values: [system-node-critical, system-cluster-critical] }]
C
server=() agent=()
if [ "${NETWORK:-}" = cilium ]; then server=(--flannel-backend=none --disable-network-policy --disable-kube-proxy); else server=(--flannel-iface tap0); fi
token=$(head -c 24 /dev/urandom | base64 | tr -dc a-zA-Z0-9)
sudo systemd-run -q --unit=culprit-k3s -p Delegate=yes -p KillMode=process -p LimitNOFILE=1048576 "$bin/k3s" server --token "$token" \
  --disable traefik,servicelb,metrics-server,local-storage --node-name node-a --node-ip $net.1 --advertise-address $net.1 --tls-san $net.1 \
  --node-label topology.kubernetes.io/zone=eu-1a --kube-apiserver-arg="admission-control-config-file=$vm/admission.yaml" \
  "${server[@]}" --write-kubeconfig "$KUBECONFIG" --write-kubeconfig-mode 644
within 120 kubectl get node node-a
kubectl apply -f - >/dev/null <<C
apiVersion: v1
kind: ResourceQuota
metadata: { name: critical-pods, namespace: kube-system }
spec: { hard: { pods: "1000" }, scopeSelector: { matchExpressions: [{ scopeName: PriorityClass, operator: In, values: [system-node-critical, system-cluster-critical] }] } }
C
in_vm "sudo install -m 755 /dev/stdin /usr/local/bin/k3s" < "$bin/k3s"
in_vm sudo systemd-run -q --unit=k3s-agent -p Delegate=yes -p KillMode=process -p LimitNOFILE=1048576 /usr/local/bin/k3s agent \
  --server https://$net.1:6443 --token "$token" --node-name node-b --node-ip $net.2 --node-label topology.kubernetes.io/zone=eu-1b --node-label pool=spot "${agent[@]}"
within 180 kubectl get node node-b
if [ "${NETWORK:-}" = cilium ]; then
  helm install cilium cilium --repo https://helm.cilium.io --version 1.18.4 --namespace kube-system --set kubeProxyReplacement=true \
    --set k8sServiceHost=$net.1 --set k8sServicePort=6443 --set operator.replicas=1 --set envoy.enabled=false \
    --set ipam.mode=cluster-pool --set 'ipam.operator.clusterPoolIPv4PodCIDRList={10.90.0.0/16}' >/dev/null
fi
within 300 kubectl wait --for=condition=Ready node/node-a node/node-b --timeout=5s
sudo "$bin/k3s" ctr images import target/k3s/images.tar >/dev/null
in_vm sudo /usr/local/bin/k3s ctr images import - < target/k3s/images.tar >/dev/null
rm target/k3s/images.tar

python3 - > "$vm/prices.toml" <<'P'
sheet = open("config/prices.example.toml").read().replace("# memory_usd_per_gib_hour = 0.004\n", "memory_usd_per_gib_hour = 0.004\n")
for cidrs in ('["10.0.1.0/24"]', '["10.0.2.0/24", "10.0.3.0/24"]'):
    assert cidrs in sheet
    sheet = sheet.replace(cidrs, "[]")  # the agent must learn the zones
node, rest = sheet.split("\n[internet]", 1)
print(node + '\n[[node.type]]\nlabels = { pool = "spot" }\nhourly_usd = 0.0374\nmemory_usd_per_gib_hour = 0.0015\n\n[internet]' + rest)
P
# The virtual machine runs on node A, in the service that starts this job, and is busier
# while the shop is.
NOT_THE_CLUSTER=$(sed -n "s|^0::/||p" /proc/self/cgroup) \
SHOP_IMAGE=shop:1 PRICES=$vm/prices.toml HELM_ARGS="--set image.repository=culprit --set image.tag=e2e --set resources.limits.cpu=500m" e2e/cluster/run.sh
