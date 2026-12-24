#!/bin/bash
# The same test on a node of a RHEL cluster: a virtual machine with AlmaLinux 9 as it
# is installed, SELinux enforcing, and k3s with its own policy.
# Needs what run.sh needs, and qemu-system-x86, qemu-utils, cloud-image-utils, KVM.
set -euo pipefail
cd "$(dirname "$0")/../.."
vm=$PWD/target/rhel-node
images=https://repo.almalinux.org/almalinux/9/cloud/x86_64/images
disk=AlmaLinux-9-GenericCloud-latest.x86_64.qcow2
policy=k3s-selinux-1.6-1.el9.noarch.rpm

STEP=build e2e/k3s/run.sh
rm -rf "$vm"
mkdir -p "$vm"
(
  cd "$vm"
  curl -fsSL --retry 5 --remote-name-all "$images/$disk" "$images/CHECKSUM"
  sha256sum -c --quiet --ignore-missing CHECKSUM
  curl -fsSLO --retry 5 "https://github.com/k3s-io/k3s-selinux/releases/download/v1.6.stable.1/$policy"
  echo "23d0095a766b89317d2bdbe8773825987db7221e48743417930a994ca1096793  $policy" | sha256sum -c --quiet
)
qemu-img resize -q "$vm/$disk" 30G
ssh-keygen -q -t ed25519 -N "" -f "$vm/key"
printf '#cloud-config\nssh_authorized_keys: ["%s"]\n' "$(cat "$vm/key.pub")" > "$vm/user-data"
cloud-localds "$vm/seed.img" "$vm/user-data"
qemu-system-x86_64 -accel kvm -cpu host -smp "$(nproc)" -m 8G -display none -serial "file:$vm/console.log" \
  -drive "file=$vm/$disk,if=virtio" -drive "file=$vm/seed.img,if=virtio,format=raw" \
  -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22 &
trap 'kill %1 2>/dev/null' EXIT
# The machine lives for this test only, so there is no identity to check.
in_vm() { ssh -q -i "$vm/key" -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ServerAliveInterval=20 almalinux@127.0.0.1 "$@"; }
for _ in $(seq 60); do in_vm true && break; sleep 3; done
in_vm cloud-init status --wait

in_vm "cat > $policy" < "$vm/$policy"
in_vm "sudo dnf install -y -q tar bpftool audit ./$policy" >/dev/null
in_vm "rpm -q k3s-selinux && [ \"\$(getenforce)\" = Enforcing ] && grep PRETTY /etc/os-release && uname -r"
tar -c deploy config e2e target/k3s | in_vm "mkdir culprit && tar -x -C culprit"
rm target/k3s/images.tar
status=0
in_vm "cd culprit && STEP=test e2e/k3s/run.sh" || status=$?
in_vm "cd culprit/target/k3s && tar -c *.json *.txt *.log" | tar -x -C target/k3s || true
exit $status
