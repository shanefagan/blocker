#!/usr/bin/env bash
# Run a script as root in a real Fedora with SELinux enforcing (a QEMU VM: containers share the
# host's kernel, which has no SELinux here).
#
#   tools/selinux/vm.sh SCRIPT [FILE...]     the files are copied next to the script in the VM
#
# Needs qemu-system-x86, qemu-utils, cloud-image-utils and /dev/kvm. Used by CI.
set -euo pipefail
work=${WORK:-target/selinux-vm}
mkdir -p "$work"
base=https://dl.fedoraproject.org/pub/fedora/linux/releases
if [ ! -s "$work/fedora.qcow2" ]; then
    release=${FEDORA:-$(curl -fsSL "$base/" | grep -oE 'href="[0-9]+/"' | grep -oE '[0-9]+' | sort -n | tail -1)}
    images=$base/$release/Cloud/x86_64/images
    name=$(curl -fsSL "$images/" | grep -oE 'Fedora-Cloud-Base-Generic-[0-9][^"<>]*\.qcow2' | head -1)
    echo "Fedora $release: $name"
    curl -fsSL --retry 3 -o "$work/fedora.qcow2.part" "$images/$name"
    curl -fsSL "$images/$(curl -fsSL "$images/" | grep -oE 'Fedora-Cloud-[^"<>]*CHECKSUM' | head -1)" |
        grep -F "($name)" | sed -E 's/.*= //' | while read -r sum; do echo "$sum  $work/fedora.qcow2.part" | sha256sum -c -; done
    mv "$work/fedora.qcow2.part" "$work/fedora.qcow2"
fi
rm -f "$work/key" "$work/key.pub" "$work/disk.qcow2"
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
qemu-img create -q -f qcow2 -F qcow2 -b fedora.qcow2 "$work/disk.qcow2" 20G
cat > "$work/user-data" <<YAML
#cloud-config
users:
  - name: tester
    uid: 1000
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys: ["$(cat "$work/key.pub")"]
YAML
echo 'instance-id: blocker' > "$work/meta-data"
cloud-localds "$work/seed.img" "$work/user-data" "$work/meta-data"
port=${PORT:-2222}
qemu-system-x86_64 -enable-kvm -cpu host -smp "$(nproc)" -m 4096 -display none -serial "file:$work/console.log" \
    -drive "file=$work/disk.qcow2,if=virtio" -drive "file=$work/seed.img,if=virtio,format=raw" \
    -nic "user,model=virtio,hostfwd=tcp:127.0.0.1:$port-:22" -daemonize -pidfile "$work/pid"
trap 'kill "$(cat "$work/pid")" 2>/dev/null || true' EXIT
opts=(-i "$work/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)
for _ in $(seq 60); do
    ssh "${opts[@]}" -p "$port" tester@127.0.0.1 true 2>/dev/null && break
    sleep 2
done
ssh "${opts[@]}" -p "$port" tester@127.0.0.1 'cat /etc/fedora-release; getenforce'
scp -q "${opts[@]}" -P "$port" -r "$@" tester@127.0.0.1:
ssh "${opts[@]}" -p "$port" tester@127.0.0.1 "sudo bash ./$(basename "$1")"
