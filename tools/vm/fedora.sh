#!/usr/bin/env bash
# Blocker on a real Fedora with SELinux enforcing: its SELinux layer end to end, sandboxes, and the
# way back. Runs in the VM vm.sh starts.
set -uo pipefail
cd "$(dirname "$0")"
. ./lib.sh
pack() { # pack ROOT NAME VERSION: make a package of a folder, and install it
    printf 'Name: %s\nVersion: %s\nRelease: 1\nSummary: lab\nLicense: MIT\nBuildArch: noarch\nAutoReqProv: no\n%%description\nlab\n%%install\ncp -r %s/. %%{buildroot}\n%%files\n/usr/bin/*\n/usr/share/applications/*\n' \
        "$2" "$3" "$PWD/$1" > "$2.spec"
    rpmbuild -bb --define "_topdir $PWD/rpm" --define '__brp_mangle_shebangs %{nil}' "$2.spec" &&
        rpm -U --nosignature "rpm/RPMS/noarch/$2-$3-1.noarch.rpm"
}

say "Set up"
[ "$(getenforce)" = Enforcing ] || { echo "SELinux isn't enforcing"; exit 1; }
dnf -y -q install ./blocker-core-[0-9]*.rpm firefox xdg-utils desktop-file-utils \
    xdg-desktop-portal xdg-desktop-portal-gtk xorg-x11-server-Xvfb passt rpm-build >/tmp/dnf.log 2>&1 || { tail -20 /tmp/dnf.log; exit 1; }
rpm -q blocker-core firefox selinux-policy-targeted policycoreutils
set_up_user
cp /usr/bin/curl /usr/bin/lab-fetch
printf '#!/usr/bin/sh\nexec /opt/lab/reader "$@"\n' > /usr/bin/lab-reader
mkdir -p /opt/lab && cp /usr/bin/cat /opt/lab/reader && chmod 755 /usr/bin/lab-reader /opt/lab/reader
restorecon -R /usr/bin/lab-* /opt/lab
menu_entry lab-fetch; menu_entry lab-reader
sudo -u tester sh -c 'mkdir -p ~/.ssh && echo secret > ~/.ssh/id_test'
restorecon -R /home/tester/.ssh
# (env: started by systemd itself, a program would get the domain PAM chose, not its label's)
fetch=(as env lab-fetch -sS -m 10 -o /dev/null -w 'got %{http_code}' $url)

say "Before"
want "Blocker offers SELinux" "SELinux holds no limits yet. It can for [0-9]+ app" as blockerctl selinux
want "status names it" "SELinux \(enforcing, 0 apps limited\)" as blockerctl status
want "the app reaches the internet" "got [1-5].." "${fetch[@]}"
want "the app reads SSH keys" "^secret" as env lab-reader /home/tester/.ssh/id_test
want "firefox can be limited" "Programs: .*firefox" as blockerctl selinux org.mozilla.firefox

say "Hold limits"
SECONDS=0
want "network limit applied" "lab-fetch: SELinux holds network$" as blockerctl selinux org.example.lab-fetch enforce network
echo "      ($SECONDS seconds)"
want "no internet any more" "Could not connect|Failed to connect" "${fetch[@]}"
want "ordinary programs keep it" "got [1-5].." as curl -sS -m 10 -o /dev/null -w 'got %{http_code}' $url
want "also when started in a sandbox" "Could not connect|Failed to connect" \
    as bwrap --ro-bind / / --dev /dev --proc /proc lab-fetch -sS -m 10 -o /dev/null $url
want "key limit applied to a wrapper script and its program" "lab-reader: SELinux holds keys$" \
    as blockerctl selinux org.example.lab-reader enforce keys
want "keys can't be read through the script" "Permission denied" as env lab-reader /home/tester/.ssh/id_test
want "nor by the program itself" "Permission denied" as env /opt/lab/reader /home/tester/.ssh/id_test
want "other files still can" "ID=fedora" as env lab-reader /etc/os-release
want "the app can't leave its domain" "blocker_lab_reader_[0-9a-f]+_t" as env lab-reader /proc/self/attr/current
want "system services can still run it" "got [1-5].." service lab-fetch -sS -m 10 -o /dev/null -w 'got %{http_code}' $url
want "in the domain they had" "unconfined_service_t" service lab-reader /proc/self/attr/current
want "also ones with a label of their own" "ssh_home_t" as sh -c 'rm -rf ~/lab && mkdir ~/lab && cd ~/lab &&
    HOME=~/lab env lab-reader /dev/null; rm -rf ~/.gnupg; env lab-fetch -s --create-dirs -o ~/.ssh/new/file file:///etc/os-release; ls -Zd ~/.ssh/new/file'
want "files it makes are labelled as usual" "^same$" as sh -c 'cp /usr/bin/true /tmp/a-normal; env lab-fetch -s -o /tmp/a-limited file:///etc/os-release
    [ "$(stat -c %C /tmp/a-normal | cut -d: -f3)" = "$(stat -c %C /tmp/a-limited | cut -d: -f3)" ] && echo same || stat -c "%C %n" /tmp/a-*'
want "permissions say so" "Network access +Blocked +Kernel" as blockerctl permissions org.example.lab-fetch
want "a report says that only an administrator can read the log" "only an administrator's account" \
    as blockerctl report org.example.lab-fetch
usermod -aG wheel tester  # as whoever installed Fedora is
want "for whom it has what was denied" "denied create tcp_socket" as blockerctl report org.example.lab-fetch
want "without the names of files" "^0$" as sh -c 'blockerctl report org.example.lab-reader | grep -c id_test'
want "status counts them" "SELinux \(enforcing, 2 apps limited\)" as blockerctl status

say "What SELinux denied, and what may be done about it"
# Accepts the card about lab-fetch, with everything on it ticked
accept=(as python3 -c 'from blocker import review
from blocker.backends import selinux_log
from blocker.backends.polkit import ChangeQueue
from blocker.backends.unused_apps import UnusedReport
from blocker.cli import _discover
apps, _ = _discover()
selinux_log.look(apps)
facts = review.Facts(apps, {}, {}, {}, UnusedReport(), bwrap_ok=False)
card = next(c for c in review.cards(facts) if c.kind == "kept" and c.app_id == "org.example.lab-fetch")
for item in card.items:
    item.on = True
out = review.apply([card], facts, ChangeQueue())
print(card.title, "|", card.summary, "|", "done" if out.ok else out.failed)')
want "the limit it ran into is named" "^  network +[0-9]+ times?, last today" as blockerctl selinux org.example.lab-fetch
want "with the command that lifts it" "^  blockerctl selinux org.example.lab-fetch off$" as blockerctl selinux org.example.lab-fetch
want "its permissions say so" "Network access +Blocked +Kernel +.*the app tried [0-9]+ time" as blockerctl permissions org.example.lab-fetch
want "that keys aren't logged is said" "doesn't log when keys are read" as blockerctl selinux org.example.lab-reader
want "the card says it" "lab-fetch tried to go online \| Let lab-fetch have Network access \| done" "${accept[@]}"
want "and lifts it" "got [1-5].." "${fetch[@]}"
want "nothing else is limited" "lab-fetch: SELinux holds nothing$" as blockerctl selinux org.example.lab-fetch
want "undone" "[Rr]evert" as blockerctl revert last
want "it is denied again" "Could not connect|Failed to connect" "${fetch[@]}"
echo film > /tmp/lab-film; chcon -t samba_share_t /tmp/lab-film
want "a file with a label of its own" "^film$" as env lab-fetch -sS file:///tmp/lab-film
domain=$(semodule -lfull | grep -o 'blocker_lab_fetch_[0-9a-f]*' | head -1)_t
echo "(deny $domain samba_share_t (file (open)))" > /tmp/labgap.cil
semodule -i /tmp/labgap.cil
want "a right its domain lacks" "open file:///tmp/lab-film|open file /tmp/lab-film|[Cc]ouldn't open file" as env lab-fetch -sS file:///tmp/lab-film
want "is told from the limits" "^  open file samba_share_t +1 time" as blockerctl selinux org.example.lab-fetch
want "the card lets it only log" "SELinux denies lab-fetch more than you chose \| Let SELinux only log for lab-fetch \| done" "${accept[@]}"
want "so it works" "^film$" as env lab-fetch -sS file:///tmp/lab-film
semodule -r labgap; rm /tmp/lab-film
want "back to enforcing" "[Rr]evert" as blockerctl revert last
want "with nothing amiss" "tried nothing|network" as blockerctl selinux org.example.lab-fetch

say "Log only"
want "log mode" "lab-fetch: SELinux logs network$" as blockerctl selinux org.example.lab-fetch log
want "works again" "got [1-5].." "${fetch[@]}"
want "and is logged" "denied +\{ create \}.*blocker_lab_fetch" journalctl -b --no-pager -g 'avc: +denied.*blocker_lab_fetch'
want "nothing else is denied" "^0$" sh -c "journalctl -b --no-pager -o cat -g 'avc: +denied.*scontext=[^ ]*blocker_lab' | grep -vc 'tcp_socket\|udp_socket\|ssh_home_t\|samba_share_t'"

say "Undo"
want "history can undo it" "[Rr]evert" as blockerctl revert last
want "which brings back enforcing" "lab-fetch: SELinux holds network$" as blockerctl selinux org.example.lab-fetch
want "off" "lab-fetch: SELinux holds nothing" as blockerctl selinux org.example.lab-fetch off
want "internet is back" "got [1-5].." "${fetch[@]}"
want "its label is the normal one again" "bin_t" ls -Z /usr/bin/lab-fetch

say "From a policy file"
policy lab-fetch 'permissions: {network: block}
enforce: [launcher, kernel]'
want "the plan has it" "Have SELinux hold the limits lab-fetch's policy asks for" as blockerctl plan
want "apply" "Applied" as blockerctl apply --yes
want "it holds" "lab-fetch: SELinux holds network$" as blockerctl selinux org.example.lab-fetch
want "the plan is done" "[Ii]n sync" as blockerctl plan

say "A real browser"
want "firefox limits" "SELinux holds camera, keys, usb$" as blockerctl selinux org.mozilla.firefox enforce camera keys usb
as sh -c "cd /tmp && rm -f shot.png && timeout 90 firefox --headless --screenshot /tmp/shot.png $url; ls -l /tmp/shot.png" | cat > /tmp/firefox.log
want "firefox still renders a page" "shot.png$" tail -1 /tmp/firefox.log
[ -s /tmp/shot.png ] || tail -15 /tmp/firefox.log
want "in its own domain" "firefox" sh -c 'semodule -lfull | grep blocker_firefox'

say "The rest of Blocker under SELinux"
want "monitor on" "is on, now and after" as blockerctl monitor on
sleep 3; as curl -sS -m 20 -o /dev/null $url; sleep 3
want "monitor counts" "curl|python|firefox" as blockerctl traffic --days 1
costs "and costs next to nothing" blocker-netmon 0.3 40
as blockerctl probe org.example.lab-fetch | cat > /tmp/probe.log
want "the sandbox probe passes" "PASS +keyctl" cat /tmp/probe.log
want "no probe check fails" "^0$" grep -c FAIL /tmp/probe.log
want "Blocker itself isn't denied anything" "^0$" sh -c "journalctl -b --no-pager -o cat -g 'avc: +denied' | grep -c 'comm=\"\\(blockerd\\|blocker-apply\\|blocker-netmon\\|blockerctl\\)'"

STARTUP=WARN sandboxes_and_removal dnf -y -q remove blocker-core # (only AppArmor can hold files that don't exist yet)
want "the internet is back for the limited app" "got [1-5].." "${fetch[@]}"
want "no SELinux module is left" "^0$" sh -c 'semodule -lfull | grep -c blocker_'
want "labels are the normal ones" "bin_t" ls -Z /usr/bin/lab-fetch
want "firefox has its own again" "mozilla_exec_t|bin_t" sh -c 'ls -Z /usr/lib64/firefox/firefox'

say "Every denial in this boot, by kind"
journalctl -b --no-pager -o cat -g 'avc: +denied' | sed -E 's/.*avc: *denied *//; s/ (pid|ino|dev|path|name)=[^ ]*//g; s/:s0[^ ]*//g' | sort | uniq -c | sort -rn | head -25
exit $failed
