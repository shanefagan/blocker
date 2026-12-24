#!/usr/bin/env bash
# Blocker on a real Debian or Ubuntu with AppArmor: sandboxes (Ubuntu restricts the user namespaces
# they need), rules in the kernel, and the way back. Runs in the VM vm.sh starts.
set -uo pipefail
cd "$(dirname "$0")"
. ./lib.sh
# Without a PAM session: its helper process waits for a signal the confined app isn't allowed to send
as() {
    timeout -k 5 "${LIMIT:-120}" runuser -u tester -- env -C /home/tester HOME=/home/tester LC_ALL=C.UTF-8 \
        XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "$@" 2>&1 </dev/null
}
export DEBIAN_FRONTEND=noninteractive

say "Set up"
cloud-init status --wait >/dev/null
apt-get update -q >/tmp/apt.log 2>&1
apt-get install -y -q ./blocker-core_*.deb apparmor curl libglib2.0-bin dbus-user-session xdg-utils \
    desktop-file-utils xdg-desktop-portal xdg-desktop-portal-gtk xvfb passt >>/tmp/apt.log 2>&1 ||
    { tail -20 /tmp/apt.log; exit 1; }
dpkg-query -W blocker-core apparmor bubblewrap xdg-dbus-proxy
sysctl kernel.apparmor_restrict_unprivileged_userns kernel.unprivileged_userns_clone 2>&1
aa-status 2>/dev/null | head -3
set_up_user
cp /usr/bin/curl /usr/bin/lab-fetch
menu_entry lab-fetch
fetch=(as lab-fetch -sS -m 10 -o /dev/null -w 'got %{http_code}' $url)

say "Before"
want "status sees AppArmor" "AppArmor" as blockerctl status
box=(as bwrap --ro-bind / / --unshare-user --unshare-pid --proc /proc --dev /dev)
if [ "$("${box[@]}" echo fine)" != fine ]; then
    blocked=1
    want "Blocker says that this system stops sandboxes" "Bubblewrap blocked by this system" as blockerctl status
fi


say "Rules in the kernel"
cat > /etc/apparmor.d/lab-fetch <<'AA'
abi <abi/4.0>,
include <tunables/global>
profile lab-fetch /usr/bin/lab-fetch {
  include <abstractions/base>
  include <abstractions/nameservice>
  include <abstractions/ssl_certs>
  include <abstractions/openssl>
  network,
  /usr/bin/lab-fetch mr,
  /dev/null rw,
  include if exists <local/lab-fetch>
}
AA
apparmor_parser -r /etc/apparmor.d/lab-fetch
want "the app reaches the internet" "got [1-5].." "${fetch[@]}"
policy lab-fetch 'permissions: {network: block}
enforce: [launcher, kernel]'
want "the plan has it" "lab-fetch" as blockerctl plan
want "apply" "Applied" as blockerctl apply --yes
want "no internet any more" "Could not resolve|Could not connect|Failed to connect" "${fetch[@]}"
want "permissions say so" "Network access +Blocked +Sandbox . Kernel" as blockerctl permissions org.example.lab-fetch
want "the plan is done" "[Ii]n sync" as blockerctl plan
want "monitor on" "is on, now and after" as blockerctl monitor on
sleep 3; as curl -sS -m 20 -o /dev/null $url; sleep 3
want "monitor counts" "curl|python|apt" as blockerctl traffic --days 1

if [ -n "${blocked:-}" ]; then
    say "Letting Bubblewrap make sandboxes"
    policy lab-fetch 'sandbox: every-launch
permissions: {network: block}
enforce: [launcher, kernel]'
    want "the plan has it" "Let Bubblewrap make sandboxes" as blockerctl plan
    want "apply" "Applied" as blockerctl apply --yes
    want "sandboxes work" "^fine" "${box[@]}" echo fine
    want "status says so" "Bubblewrap ready" as blockerctl status
    want "what runs in one is still restricted" "Operation not permitted|Permission denied" \
        "${box[@]}" unshare --user --map-root-user mount -t tmpfs none /mnt
    want "undo-all takes the profile away again" "bwrap-userns-restrict" as blockerctl undo-all
fi

sandboxes_and_removal apt-get -y -q remove blocker-core

say "What AppArmor denied Blocker"
journalctl -b --no-pager -o cat -g 'apparmor="DENIED"' | grep -oE '(profile|operation|name|comm)="[^"]*"' | paste -sd' ' | sed 's/ operation=/\noperation=/g' | sort | uniq -c | sort -rn | head -25
exit $failed
