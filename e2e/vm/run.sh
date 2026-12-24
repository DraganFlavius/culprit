#!/usr/bin/env bash
# Boots a stock kernel in QEMU and runs the demo end to end.
# Needs: qemu-system-x86, busybox-static, cpio, zstd, iproute2, iptables, gcc, rustc, python3;
# for KERNEL=rhel9 also curl, rpm2cpio and xz-utils.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); app=$(cd "$here/../.." && pwd); root=$app
work=${WORK:-$root/target/culprit-vm}; target=${CARGO_TARGET_DIR:-$root/target}
mkdir -p "$work"; cd "$work"
(cd "$app/agent" && cargo build --release)
(cd "$app" && rustc -O -g -C force-frame-pointers=no -o "$work/checkout" e2e/workloads/checkout.rs) # in the project: it pins the toolchain
gcc -O2 -g -fomit-frame-pointer -fno-optimize-sibling-calls -Wall -o loads "$app/e2e/workloads/loads.c"
# KERNEL=5.15 is the oldest supported one, from Ubuntu 22.04. Default: 6.8, from 24.04.
# rhel9 says 5.14, but Red Hat brings the eBPF of newer ones to it. AlmaLinux builds
# the same source; OpenShift 4 nodes run it too.
case ${KERNEL:=6.8} in 5.15) suite=jammy ;; 6.8) suite=noble ;; rhel9) suite="" ;; *) echo "KERNEL must be 5.15, 6.8 or rhel9"; exit 1 ;; esac
if [ "$KERNEL" = rhel9 ] && ! ls kernel-rhel9/boot/vmlinuz-* >/dev/null 2>&1; then
  mirror=https://repo.almalinux.org/almalinux/9/BaseOS/x86_64/os/Packages
  version=$(curl -fsSL --retry 5 "$mirror/" | grep -oE 'kernel-core-5\.14[^"<>]*x86_64' | sort -Vu | tail -1)
  version=${version#kernel-core-}
  mkdir -p kernel-rhel9/boot
  for package in kernel-core kernel-modules-core kernel-modules kernel-modules-extra; do
    curl -fsSL --retry 5 -o package.rpm "$mirror/$package-$version.rpm"
    (cd kernel-rhel9 && rpm2cpio ../package.rpm | cpio -idm --quiet)
    rm package.rpm
  done
  mv "kernel-rhel9/lib/modules/$version/vmlinuz" "kernel-rhel9/boot/vmlinuz-$version"
elif ! ls "kernel-$KERNEL"/boot/vmlinuz-* >/dev/null 2>&1; then
  mkdir -p apt/lists/partial apt/cache/archives/partial
  printf 'deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] http://archive.ubuntu.com/ubuntu %s main\n' $suite $suite-updates > apt/sources.list
  from() { local tool=$1; shift; "$tool" -qq -o Dir::Etc::sourcelist="$PWD/apt/sources.list" -o Dir::Etc::sourceparts=- -o Dir::State::lists="$PWD/apt/lists" -o Dir::Cache="$PWD/apt/cache" "$@"; }
  from apt-get update
  image=$(from apt-cache depends linux-image-generic | grep -oE "linux-image-${KERNEL}[^ ]*" | head -1)
  from apt-get download "$image" "linux-modules-${image#linux-image-}"
  for deb in linux-*.deb; do dpkg-deb -x "$deb" "kernel-$KERNEL"; rm "$deb"; done
fi
ln -sfn "kernel-$KERNEL" kernel
rm -rf fs; mkdir -p fs/{bin,sbin,m,usr/lib/x86_64-linux-gnu,proc,sys,dev,tmp,run,etc,lib/x86_64-linux-gnu,lib64,var/run/secrets/kubernetes.io/serviceaccount}
cp "$(command -v busybox)" fs/bin/busybox
for a in $(busybox --list | grep -vx -e busybox -e ip); do ln -sf busybox "fs/bin/$a"; done
cp "$(command -v ip)" fs/sbin/ip; cp "$(readlink -f "$(command -v iptables-legacy)")" fs/sbin/iptables-legacy
cp -r /usr/lib/x86_64-linux-gnu/xtables fs/usr/lib/x86_64-linux-gnu/
cp "$target/release/culprit" checkout loads fs/bin/
cp "$here/init" fs/init; cp "$here/scenario.sh" "$app/e2e/workloads/overhead.sh" fs/; chmod +x fs/init
sed "s/^# memory_usd/memory_usd/" "$app/config/prices.example.toml" > fs/prices.toml
echo fake-demo-token > fs/var/run/secrets/kubernetes.io/serviceaccount/token
module() { # name destination; compressed since 24.04
  local f; f=$(find -L kernel/lib/modules -name "$1.ko" -o -name "$1.ko.zst" -o -name "$1.ko.xz" | head -1)
  case $f in "") ;; *.zst) zstd -dqf "$f" -o "$2" ;; *.xz) xz -dc "$f" > "$2" ;; *) cp "$f" "$2" ;; esac
}
module veth fs/veth.ko
module virtio_blk fs/virtio_blk.ko # built in since 24.04
for m in libcrc32c nf_defrag_ipv4 nf_defrag_ipv6 nf_conntrack nf_nat x_tables ip_tables iptable_nat xt_nat xt_tcpudp nfnetlink nf_conntrack_netlink; do
  module "$m" "fs/m/$m.ko"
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
