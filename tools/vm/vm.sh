#!/usr/bin/env bash
# Run a script as root in a real distribution (a QEMU VM: containers share the host's kernel, so
# they have neither its SELinux nor its AppArmor settings).
#
#   tools/vm/vm.sh fedora|debian-13|ubuntu-26.04 SCRIPT [FILE...]
#
# If the script leaves /home/tester/after-restart.sh and nothing failed, the VM restarts and runs that too.
# What the script leaves in /home/tester/out comes back to target/vm/DISTRO/out.
#
# lib.sh, idle.py and the files are copied next to the script in the VM. Needs qemu-system-x86, qemu-utils,
# cloud-image-utils and /dev/kvm. Used by CI.
set -euo pipefail
distro=$1
shift
work=${WORK:-target/vm/$distro}
mkdir -p "$work"
if [ ! -s "$work/base.qcow2" ]; then
    sums=sha256sum
    case $distro in
    fedora)
        base=https://dl.fedoraproject.org/pub/fedora/linux/releases
        base=$base/$(curl -fsSL "$base/" | grep -oE 'href="[0-9]+/"' | grep -oE '[0-9]+' | sort -n | tail -1)/Cloud/x86_64/images
        name=$(curl -fsSL "$base/" | grep -oE 'Fedora-Cloud-Base-Generic-[0-9][^"<>]*\.qcow2' | head -1)
        list=$(curl -fsSL "$base/" | grep -oE 'Fedora-Cloud-[^"<>]*CHECKSUM' | head -1) ;;
    debian-13)
        sums=sha512sum base=https://cloud.debian.org/images/cloud/trixie/latest
        name=$distro-genericcloud-amd64.qcow2 list=SHA512SUMS ;;
    ubuntu-*)
        base=https://cloud-images.ubuntu.com/releases/${distro#ubuntu-}/release
        name=$distro-server-cloudimg-amd64.img list=SHA256SUMS ;;
    *) echo "Don't know $distro"; exit 2 ;;
    esac
    echo "$base/$name"
    for _ in 1 2 3 4 5; do # mirrors drop connections: carry on where it stopped
        curl -fsSL --retry 3 -C - -o "$work/base.part" "$base/$name" && break
        sleep 5
    done
    sum=$(curl -fsSL "$base/$list" | grep -F "$name" | grep -oE '[0-9a-f]{64,128}' | head -1)
    echo "$sum  $work/base.part" | $sums -c -
    mv "$work/base.part" "$work/base.qcow2"
fi
rm -f "$work/key" "$work/key.pub" "$work/disk.qcow2"
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
qemu-img create -q -f qcow2 -F qcow2 -b base.qcow2 "$work/disk.qcow2" 20G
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
ssh "${opts[@]}" -p "$port" tester@127.0.0.1 '. /etc/os-release; echo "$PRETTY_NAME, $(uname -r)"; cat /sys/kernel/security/lsm; echo'
scp -q "${opts[@]}" -P "$port" -r "$(dirname "$0")"/{lib.sh,../idle.py} "$@" tester@127.0.0.1:
code=0
ssh "${opts[@]}" -p "$port" tester@127.0.0.1 "sudo timeout ${LIMIT:-900} bash ./$(basename "$1")" </dev/null || code=$?
if [ $code = 0 ] && ssh "${opts[@]}" -p "$port" tester@127.0.0.1 test -e after-restart.sh; then
    boot() { ssh "${opts[@]}" -p "$port" tester@127.0.0.1 cat /proc/sys/kernel/random/boot_id 2>/dev/null; }
    before=$(boot)
    ssh "${opts[@]}" -p "$port" tester@127.0.0.1 sudo systemctl reboot 2>/dev/null || true
    for _ in $(seq 90); do
        now=$(boot) && [ "$now" != "$before" ] && break
        sleep 2
    done
    ssh "${opts[@]}" -p "$port" tester@127.0.0.1 "sudo timeout 300 bash ./after-restart.sh" </dev/null || code=$?
fi
rm -rf "$work/out" # what a script leaves in out/, such as pictures of the screen
scp -q "${opts[@]}" -P "$port" -r tester@127.0.0.1:out "$work/" 2>/dev/null || true
exit $code
