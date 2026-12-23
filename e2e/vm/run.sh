#!/usr/bin/env bash
# Boots a stock Ubuntu 24.04 kernel in QEMU and runs the demo end to end.
# Needs: qemu-system-x86, busybox-static, cpio, zstd, iproute2, iptables, gcc, rustc, python3.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); app=$(cd "$here/../.." && pwd); root=$app
work=${WORK:-$root/target/culprit-vm}; target=${CARGO_TARGET_DIR:-$root/target}
mkdir -p "$work"; cd "$work"
(cd "$app/agent" && cargo build --release)
(cd "$app" && rustc -O -g -C force-frame-pointers=yes -o "$work/checkout" e2e/workloads/checkout.rs) # in the project: it pins the toolchain
gcc -O2 -g -fno-omit-frame-pointer -fno-optimize-sibling-calls -Wall -o loads "$app/e2e/workloads/loads.c"
if ! ls kernel/boot/vmlinuz-* >/dev/null 2>&1; then
  image=$(apt-cache depends linux-image-generic | grep -oE 'linux-image-6\.8[^ ]*' | head -1)
  apt-get download "$image" "linux-modules-${image#linux-image-}"
  for deb in linux-*.deb; do dpkg-deb -x "$deb" kernel; done
fi
rm -rf fs; mkdir -p fs/{bin,sbin,m,usr/lib/x86_64-linux-gnu,proc,sys,dev,tmp,run,etc,lib/x86_64-linux-gnu,lib64,var/run/secrets/kubernetes.io/serviceaccount}
cp "$(command -v busybox)" fs/bin/busybox
for a in $(busybox --list | grep -vx -e busybox -e ip); do ln -sf busybox "fs/bin/$a"; done
cp "$(command -v ip)" fs/sbin/ip; cp "$(readlink -f "$(command -v iptables-legacy)")" fs/sbin/iptables-legacy
cp -r /usr/lib/x86_64-linux-gnu/xtables fs/usr/lib/x86_64-linux-gnu/
cp "$target/release/culprit" checkout loads fs/bin/
cp "$here/init" fs/init; cp "$here/scenario.sh" "$app/e2e/workloads/overhead.sh" fs/; chmod +x fs/init
cp "$app/config/prices.example.toml" fs/prices.toml
echo fake-demo-token > fs/var/run/secrets/kubernetes.io/serviceaccount/token
zstd -dqf kernel/lib/modules/*/kernel/drivers/net/veth.ko.zst -o fs/veth.ko
for m in libcrc32c nf_defrag_ipv4 nf_defrag_ipv6 nf_conntrack nf_nat x_tables ip_tables iptable_nat xt_nat xt_tcpudp nfnetlink nf_conntrack_netlink; do
  f=$(find -L kernel/lib/modules -name "$m.ko.zst"); [ -z "$f" ] || zstd -dqf "$f" -o "fs/m/$m.ko"
done
for b in fs/bin/culprit fs/bin/checkout fs/bin/loads fs/sbin/ip fs/sbin/iptables-legacy fs/usr/lib/x86_64-linux-gnu/xtables/*.so; do ldd "$b" 2>/dev/null | grep -oE '/[^ ]+'; done | sort -u |
  while read -r lib; do case $lib in *ld-linux*) cp -L "$lib" fs/lib64/ ;; *) cp -L "$lib" fs/lib/x86_64-linux-gnu/ ;; esac; done
(cd fs && find . | cpio -o -H newc --quiet | gzip -1) > initrd.gz
truncate -s 64M out.img
accel=tcg,thread=multi; [ -w /dev/kvm ] && accel=kvm
timeout 1200 qemu-system-x86_64 -accel $accel -cpu max -smp 2 -m 2048 -kernel kernel/boot/vmlinuz-* -initrd initrd.gz \
  -append "console=ttyS0 quiet panic=-1 nowatchdog" -drive file=out.img,format=raw,if=virtio -nographic -no-reboot -net none | sed -u 's|\r||g' | tee console.log
rm -rf result; mkdir result; tar xf out.img -C result
echo "reports: $work/result/out"
python3 "$here/check.py" console.log result/out
