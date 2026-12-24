#!/usr/bin/env bash
# Runs the agent as a DaemonSet on a real single-node Kubernetes in QEMU.
# K8SBIN must hold kube-apiserver, kube-controller-manager, kube-scheduler,
# kube-proxy, kubelet and kubectl. Also needs: etcd, containerd, runc, CNI plugins,
# iptables, openssl, e2fsprogs, kmod, helm, and the kernel fetched by e2e/vm/run.sh.
# AGENT_IMAGE: `docker save` archive of the image to test, tagged culprit:e2e.
# Without it the agent built by e2e/vm/run.sh is packed on the spot.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); app=$(cd "$here/../.." && pwd); root=$app
: "${K8SBIN:?directory with Kubernetes binaries}"
work=${WORK:-$root/target/culprit-vm}; target=${CARGO_TARGET_DIR:-$root/target}; cd "$work"
kver=$(basename kernel/lib/modules/*)
rm -rf kfs; mkdir -p kfs/{bin,sbin,usr/bin,usr/sbin,usr/lib,k8s,images,etc/k8s/pki,etc/containerd,etc/cni/net.d,opt/cni/bin,proc,sys,dev,run,tmp,root,var/lib/cni,lib/x86_64-linux-gnu,lib64,lib/modules}
cp "$(command -v busybox)" kfs/bin/busybox
for a in $(busybox --list | grep -vxE 'busybox|ip|mount|umount|modprobe|nsenter|bash'); do ln -sf busybox "kfs/bin/$a"; done
cp "$K8SBIN"/{kube-apiserver,kube-controller-manager,kube-scheduler,kube-proxy,kubelet,kubectl} kfs/k8s/
for b in bash ip mount umount etcd containerd containerd-shim-runc-v2 ctr runc nsenter; do cp -L "$(command -v $b)" kfs/usr/bin/; done
cp -L "$(command -v kmod)" kfs/sbin/modprobe
cp -L "$(readlink -f "$(command -v iptables-legacy)")" kfs/usr/sbin/xtables-legacy-multi
for n in iptables iptables-save iptables-restore ip6tables ip6tables-save ip6tables-restore; do ln -sf xtables-legacy-multi kfs/usr/sbin/$n; done
cp loads kfs/bin/loads
mkdir -p kfs/usr/lib/x86_64-linux-gnu; cp -r /usr/lib/x86_64-linux-gnu/xtables kfs/usr/lib/x86_64-linux-gnu/
cp -L /usr/lib/cni/{bridge,host-local,loopback,portmap} kfs/opt/cni/bin/
for b in $(find kfs/usr kfs/sbin kfs/bin kfs/opt kfs/k8s -type f); do ldd "$b" 2>/dev/null | grep -oE '/[^ ]+' || true; done | sort -u |
  while read -r lib; do case $lib in *ld-linux*) cp -L "$lib" kfs/lib64/ ;; *) [ ! -f "$lib" ] || cp -L "$lib" kfs/lib/x86_64-linux-gnu/ ;; esac; done
cp -r "kernel/lib/modules/$kver" kfs/lib/modules/; depmod -b kfs "$kver"
# Images: pause, the demo shop and the agent itself.
printf 'int pause(void);int main(){for(;;)pause();}' | gcc -static -x c -O2 -o pause -
"$here/image.py" kfs/images/pause.tar docker.io/library/pause:1 /pause pause
"$here/image.py" kfs/images/shop.tar docker.io/library/shop:1 /bin/env "$(command -v busybox)=/bin/busybox" loads=/bin/loads checkout=/bin/checkout
if [ -n "${AGENT_IMAGE:-}" ]; then cp "$AGENT_IMAGE" kfs/images/agent.tar
else "$here/image.py" kfs/images/agent.tar docker.io/library/culprit:e2e /culprit "$target/release/culprit"; fi
cp "$here"/{shop,newcomer}.yaml kfs/k8s/; cp "$here/node.sh" kfs/init; chmod +x kfs/init
# An emulated CPU is many times slower, so the budget is raised to test accuracy;
# e2e/vm tests the governor. Prices only: no CIDR for the cluster's zones, the agent must learn them.
sed -e 's/^cidrs = \["10.0.*/cidrs = []/; s/^window_seconds.*/window_seconds = 30/; s/^learn_windows.*/learn_windows = 2/; s/^budget_percent.*/budget_percent = 15.0/; s/^# memory_usd/memory_usd/' "$app/config/prices.example.toml" > prices.toml
# node-b is only an object, so keep the DaemonSet off it.
helm template culprit "$app/deploy/helm/culprit" --namespace culprit --set-file config=prices.toml \
  --set image.repository=culprit --set image.tag=e2e --set 'nodeSelector.kubernetes\.io/hostname=node-a' > kfs/k8s/culprit.yaml
( cd kfs/etc/k8s/pki
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -subj /CN=kubernetes -days 30
  sign() { openssl req -newkey rsa:2048 -nodes -keyout "$1.key" -subj "$2" -out "$1.csr"; openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -out "$1.crt" -extfile <(printf '%s' "$3"); }
  sign api /CN=kube-apiserver "subjectAltName=IP:10.0.1.5,IP:127.0.0.1,IP:10.96.0.1,DNS:localhost,DNS:node-a"
  sign admin /O=system:masters/CN=admin "extendedKeyUsage=clientAuth"
  openssl genrsa -out sa.key 2048; openssl rsa -in sa.key -pubout -out sa.pub ) 2>/dev/null
b() { base64 -w0 "kfs/etc/k8s/pki/$1"; }
cat > kfs/etc/k8s/admin.conf <<C
{"apiVersion":"v1","kind":"Config","current-context":"x","contexts":[{"name":"x","context":{"cluster":"x","user":"x"}}],
"clusters":[{"name":"x","cluster":{"server":"https://127.0.0.1:6443","certificate-authority-data":"$(b ca.crt)"}}],
"users":[{"name":"x","user":{"client-certificate-data":"$(b admin.crt)","client-key-data":"$(b admin.key)"}}]}
C
cat > kfs/etc/k8s/kubelet.yaml <<C
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
cgroupDriver: cgroupfs
containerRuntimeEndpoint: unix:///run/containerd/containerd.sock
authentication: { anonymous: { enabled: false }, x509: { clientCAFile: /etc/k8s/pki/ca.crt } }
failSwapOn: false
evictionHard: { memory.available: 50Mi }
C
cat > kfs/etc/containerd/config.toml <<C
version = 3
[plugins.'io.containerd.cri.v1.images'.pinned_images]
  sandbox = "docker.io/library/pause:1"
[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runc]
  runtime_type = "io.containerd.runc.v2"
[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runc.options]
  SystemdCgroup = false
C
echo '{"cniVersion":"1.0.0","name":"pod","plugins":[{"type":"bridge","bridge":"cni0","isGateway":true,"ipam":{"type":"host-local","ranges":[[{"subnet":"10.244.0.0/24"}]],"routes":[{"dst":"0.0.0.0/0"}]}},{"type":"portmap","capabilities":{"portMappings":true}}]}' > kfs/etc/cni/net.d/10-pod.conflist
echo "root:x:0:0:root:/root:/bin/sh" > kfs/etc/passwd; echo "root:x:0:" > kfs/etc/group
rm -f kdisk.img; truncate -s 3G kdisk.img; mkfs.ext4 -q -F -d kfs kdisk.img; rm -f kout.img; truncate -s 64M kout.img
accel=tcg,thread=multi; [ -w /dev/kvm ] && accel=kvm
timeout "${TIMEOUT:-1500}" qemu-system-x86_64 -accel $accel -cpu max -smp 2 -m "${MEMORY:-4096}" -kernel kernel/boot/vmlinuz-* \
  -append "console=ttyS0 quiet panic=-1 nowatchdog root=/dev/vda rw init=/init" -drive file=kdisk.img,format=raw,if=virtio \
  -drive file=kout.img,format=raw,if=virtio -nographic -no-reboot -net none | sed -u 's|\r||g' | tee k8s-console.log
rm -rf k8s-result; mkdir k8s-result; tar xf kout.img -C k8s-result
python3 "$here/check.py" k8s-console.log k8s-result/out
