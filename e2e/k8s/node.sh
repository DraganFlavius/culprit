#!/usr/bin/bash
# One real Kubernetes node inside the VM: every component is the upstream binary.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin:/k8s HOME=/root KUBECONFIG=/etc/k8s/admin.conf
say() { echo "[$(cut -d. -f1 /proc/uptime)s] $*"; }
L=/var/log
die() { echo "FAILED: $*"; for f in $L/*.log; do echo "--- $f"; tail -6 "$f"; done; sync; poweroff -f; }
within() { # seconds command...; a broken node must say so, not hang
  local w=0 max=$1; shift
  until "$@" >/dev/null 2>&1; do sleep 2; w=$((w + 2)); [ $w -lt "$max" ] || die "gave up after ${max}s: $*"; done; }
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t tmpfs run /run; mount -t tmpfs tmp /tmp
mkdir -p /dev/pts /dev/shm; mount -t devpts devpts /dev/pts; mount -t tmpfs shm /dev/shm
mount -t cgroup2 cg /sys/fs/cgroup; mount -t bpf bpf /sys/fs/bpf; mount -t tracefs t /sys/kernel/tracing
mount --make-rshared /; hostname node-a; echo "127.0.0.1 localhost node-a" > /etc/hosts; echo "nameserver 127.0.0.1" > /etc/resolv.conf
for m in overlay veth bridge br_netfilter nf_conntrack nf_conntrack_netlink ip_tables iptable_nat iptable_filter iptable_mangle xt_comment xt_mark xt_conntrack xt_MASQUERADE xt_statistic xt_addrtype xt_nat xt_tcpudp xt_multiport ip6_tables ip6table_nat ip6table_filter ip6table_mangle nfnetlink_acct xt_nfacct; do modprobe $m || echo "no module $m"; done
echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/bridge/bridge-nf-call-iptables
ip link set lo up
# The network beyond this node: a pod in the other zone and an internet host.
mkdir -p /run/netns /var/log; ip netns add far; ip link add v0 type veth peer name v1; ip link set v1 netns far
ip addr add 10.0.1.5/24 dev v0; ip link set v0 up; ip netns exec far ip link set lo up; ip netns exec far ip link set v1 up
ip netns exec far ip addr add 10.0.1.1/24 dev v1; ip netns exec far ip addr add 10.244.9.10/32 dev v1; ip netns exec far ip addr add 10.244.7.10/32 dev v1; ip netns exec far ip addr add 203.0.113.50/32 dev v1
ip route add default via 10.0.1.1; ip netns exec far ip route add 10.244.0.0/24 via 10.0.1.5
ip netns exec far /bin/loads sink &
P=/etc/k8s/pki
etcd --data-dir /var/lib/etcd --unsafe-no-fsync >$L/etcd.log 2>&1 &
containerd >$L/containerd.log 2>&1 &
kube-apiserver --advertise-address=10.0.1.5 --etcd-servers=http://127.0.0.1:2379 --service-cluster-ip-range=10.96.0.0/16 \
  --client-ca-file=$P/ca.crt --tls-cert-file=$P/api.crt --tls-private-key-file=$P/api.key --authorization-mode=Node,RBAC \
  --service-account-issuer=https://kubernetes.default.svc --service-account-key-file=$P/sa.pub --service-account-signing-key-file=$P/sa.key \
  --kubelet-client-certificate=$P/admin.crt --kubelet-client-key=$P/admin.key --enable-admission-plugins=NodeRestriction >$L/api.log 2>&1 &
within 300 kubectl get --raw /readyz; say "API server ready"
for f in /images/*.tar; do ctr -n k8s.io images import $f >/dev/null || echo "import $f failed"; done; say "images loaded"
kube-controller-manager --kubeconfig=$KUBECONFIG --root-ca-file=$P/ca.crt --service-account-private-key-file=$P/sa.key --use-service-account-credentials --leader-elect=false >$L/kcm.log 2>&1 &
kube-scheduler --kubeconfig=$KUBECONFIG --leader-elect=false >$L/sched.log 2>&1 &
kubelet --config=/etc/k8s/kubelet.yaml --kubeconfig=$KUBECONFIG --hostname-override=node-a --node-ip=10.0.1.5 >$L/kubelet.log 2>&1 &
kube-proxy --kubeconfig=$KUBECONFIG --hostname-override=node-a --cluster-cidr=10.244.0.0/16 --proxy-mode=iptables >$L/proxy.log 2>&1 &
within 180 kubectl get node node-a
kubectl label node node-a topology.kubernetes.io/zone=eu-1a >/dev/null
kubectl patch node node-a -p '{"spec":{"podCIDR":"10.244.0.0/24","podCIDRs":["10.244.0.0/24"]}}' >/dev/null
kubectl wait --for=condition=Ready node/node-a --timeout=180s || die "node is not ready"
sed -i "s/__UNIT__/$(loads calibrate)/" /k8s/shop.yaml
kubectl apply -f /k8s/shop.yaml >/dev/null; say "shop deployed"
for d in cache reports sessions checkout web; do kubectl -n shop rollout status deploy/$d --timeout=240s; done
iptables-save -t nat | grep -E "DNAT" | head -4
sleep 40 # let the shop settle: with two learning windows, its start-up would become "normal"
kubectl create namespace culprit >/dev/null
kubectl apply -f /k8s/culprit.yaml >/dev/null
kubectl -n culprit rollout status ds/culprit --timeout=180s || { kubectl -n culprit describe pods | tail -30; tail -5 $L/kubelet.log; }
kubectl get pods -A -o wide; say "agent running"
S=/var/lib/culprit; w=0; while ! grep -q '"windows":2' $S/baseline.json 2>/dev/null && [ $w -lt 200 ]; do sleep 2; w=$((w + 2)); done
sleep 38; say "baseline learned"; mkdir -p /out; cp $S/report.json /out/healthy.json; cp $S/report.html /out/healthy.html
# A node joins. The agent has never heard of it and is not restarted.
kubectl apply -f /k8s/newcomer.yaml >/dev/null
kubectl -n shop patch pod archive --subresource=status -p '{"status":{"phase":"Running","podIP":"10.244.7.10","podIPs":[{"ip":"10.244.7.10"}]}}' >/dev/null || die "no pod on the new node"
# Three incidents: an attacker inside a pod, a bad release, and a busy night.
WEB=$(kubectl -n shop get pod -l app=web -o name)
kubectl -n shop exec $WEB -- sh -c 'cp /bin/loads /tmp/.kworker-upd; /tmp/.kworker-upd miner-sim 9999 203.0.113.50 >/dev/null 2>&1 &'
kubectl -n shop patch deploy checkout --type=json -p '[{"op":"replace","path":"/spec/template/spec/containers/0/args/1","value":"v2"}]' >/dev/null
kubectl -n shop rollout status deploy/checkout --timeout=180s; say "incident started"
sleep 150; w=0 # a slow machine needs longer to roll out and to confirm
while ! kubectl -n culprit logs ds/culprit | grep -q '"to":"code_regression".*"workload":"shop/checkout/api"' && [ $w -lt 300 ]; do sleep 5; w=$((w + 5)); done
cp $S/report.json /out/incident.json; cp $S/report.html /out/incident.html
kubectl -n culprit logs ds/culprit > /out/agent.log 2>&1
kubectl -n shop get pods -o json > /out/pods.json; iptables-save -t nat > /out/nat.txt
AGENT=$(kubectl -n culprit get pod -o name); kubectl -n culprit get $AGENT -o jsonpath='{.status.containerStatuses[0].restartCount}' > /out/restarts
for p in $(pidof culprit); do # the agent and its helper
  echo "$(tr "\000" " " < /proc/$p/cmdline | cut -d" " -f2) $(grep -E "CapEff|NoNewPrivs|Seccomp:" /proc/$p/status | tr "\n\t" "  ")"
done > /out/caps
cat /sys/fs/cgroup/kubepods/burstable/pod*/*/memory.peak 2>/dev/null | sort -n | tail -1 > /out/mempeak
cat /out/agent.log; cp $L/kubelet.log $L/proxy.log $L/api.log $L/containerd.log $L/kcm.log /out/
tar cf /dev/vdb -C / out; sync; say "=== VM DONE ==="; poweroff -f
