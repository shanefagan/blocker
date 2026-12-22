#!/usr/bin/env bash
# Blocker's SELinux layer end to end, on a real Fedora with SELinux enforcing. Runs as root in the
# VM vm.sh starts, next to the .rpm files; the changes themselves are asked for as an ordinary user.
set -uo pipefail
cd "$(dirname "$0")"
failed=0
say() { printf '\n== %s\n' "$*"; }
want() { # want DESCRIPTION EXPECTED-REGEX COMMAND...
    local what=$1 expect=$2 out
    shift 2
    out=$("$@" 2>&1)
    if grep -Eq -- "$expect" <<<"$out"; then
        echo "ok    $what"
    else
        echo "FAIL  $what: expected /$expect/, got:"
        sed 's/^/      /' <<<"$out" | head -20
        failed=1
    fi
}
# As the user, in a login session of its own: that is where unconfined_t and the session bus are
as() { systemd-run -q --uid=1000 --pipe --wait -p PAMName=login -E XDG_RUNTIME_DIR=/run/user/1000 \
    -E DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus -E LC_ALL=C.UTF-8 -E HOME=/home/tester "$@" 2>&1; }

say "Set up"
[ "$(getenforce)" = Enforcing ] || { echo "SELinux isn't enforcing"; exit 1; }
dnf -y -q install ./blocker-core-[0-9]*.rpm firefox >/tmp/dnf.log 2>&1 || { tail -20 /tmp/dnf.log; exit 1; }
rpm -q blocker-core firefox selinux-policy-targeted policycoreutils
loginctl enable-linger tester
cat > /etc/polkit-1/rules.d/00-test.rules <<'JS'
polkit.addRule(function(action, subject) {
    if (action.id.indexOf("com.performativenonsense.blocker.") == 0 && subject.user == "tester") return polkit.Result.YES;
});
JS
cp /usr/bin/curl /usr/bin/lab-fetch
printf '#!/usr/bin/sh\nexec /opt/lab/reader "$@"\n' > /usr/bin/lab-reader
mkdir -p /opt/lab && cp /usr/bin/cat /opt/lab/reader && chmod 755 /usr/bin/lab-reader /opt/lab/reader
restorecon -R /usr/bin/lab-* /opt/lab
for app in lab-fetch lab-reader; do
    printf '[Desktop Entry]\nType=Application\nName=%s\nExec=%s\n' "$app" "$app" > "/usr/share/applications/org.example.$app.desktop"
done
sudo -u tester sh -c 'mkdir -p ~/.ssh && echo secret > ~/.ssh/id_test'
restorecon -R /home/tester/.ssh
sleep 2
url=https://example.com/
# (env: started by systemd itself, a program would get the domain PAM chose, not its label's)
fetch=(as env lab-fetch -sS -m 10 -o /dev/null -w 'got %{http_code}' $url)

say "Before"
want "Blocker offers SELinux" "SELinux holds no limits yet. It can for [0-9]+ app" as blockerctl selinux
want "status names it" "SELinux \(enforcing, 0 apps limited\)" as blockerctl status
want "the app reaches the internet" "got 200" "${fetch[@]}"
want "the app reads SSH keys" "^secret" as env lab-reader /home/tester/.ssh/id_test
want "firefox can be limited" "Programs: .*firefox" as blockerctl selinux org.mozilla.firefox

say "Hold limits"
SECONDS=0
want "network limit applied" "lab-fetch: SELinux holds network$" as blockerctl selinux org.example.lab-fetch enforce network
echo "      ($SECONDS seconds)"
want "no internet any more" "Could not connect|Failed to connect" "${fetch[@]}"
want "ordinary programs keep it" "got 200" as curl -sS -m 10 -o /dev/null -w 'got %{http_code}' $url
want "also when started in a sandbox" "Could not connect|Failed to connect" \
    as bwrap --ro-bind / / --dev /dev --proc /proc lab-fetch -sS -m 10 -o /dev/null $url
want "key limit applied to a wrapper script and its program" "lab-reader: SELinux holds keys$" \
    as blockerctl selinux org.example.lab-reader enforce keys
want "keys can't be read through the script" "Permission denied" as env lab-reader /home/tester/.ssh/id_test
want "nor by the program itself" "Permission denied" as env /opt/lab/reader /home/tester/.ssh/id_test
want "other files still can" "ID=fedora" as env lab-reader /etc/os-release
want "the app can't leave its domain" "blocker_lab_reader_[0-9a-f]+_t" as env lab-reader /proc/self/attr/current
want "system services can still run it" "got 200" systemd-run -q --pipe --wait lab-fetch -sS -m 10 -o /dev/null -w 'got %{http_code}' $url
want "in the domain they had" "unconfined_service_t" systemd-run -q --pipe --wait lab-reader /proc/self/attr/current
want "also ones with a label of their own" "ssh_home_t" as sh -c 'rm -rf ~/lab && mkdir ~/lab && cd ~/lab &&
    HOME=~/lab env lab-reader /dev/null; rm -rf ~/.gnupg; env lab-fetch -s --create-dirs -o ~/.ssh/new/file file:///etc/os-release; ls -Zd ~/.ssh/new/file'
want "files it makes are labelled as usual" "^same$" as sh -c 'cp /usr/bin/true /tmp/a-normal; env lab-fetch -s -o /tmp/a-limited file:///etc/os-release
    [ "$(stat -c %C /tmp/a-normal | cut -d: -f3)" = "$(stat -c %C /tmp/a-limited | cut -d: -f3)" ] && echo same || stat -c "%C %n" /tmp/a-*'
want "permissions say so" "Network access +Blocked +Kernel" as blockerctl permissions org.example.lab-fetch
want "status counts them" "SELinux \(enforcing, 2 apps limited\)" as blockerctl status

say "Log only"
want "log mode" "lab-fetch: SELinux logs network$" as blockerctl selinux org.example.lab-fetch log
want "works again" "got 200" "${fetch[@]}"
want "and is logged" "denied +\{ create \}.*blocker_lab_fetch" journalctl -b --no-pager -g 'avc: +denied.*blocker_lab_fetch'
want "nothing else is denied" "^0$" sh -c "journalctl -b --no-pager -o cat -g 'avc: +denied.*scontext=[^ ]*blocker_lab' | grep -vc 'tcp_socket\|udp_socket\|ssh_home_t'"

say "Undo"
want "history can undo it" "[Rr]evert" as blockerctl revert last
want "which brings back enforcing" "lab-fetch: SELinux holds network$" as blockerctl selinux org.example.lab-fetch
want "off" "lab-fetch: SELinux holds nothing" as blockerctl selinux org.example.lab-fetch off
want "internet is back" "got 200" "${fetch[@]}"
want "its label is the normal one again" "bin_t" ls -Z /usr/bin/lab-fetch

say "From a policy file"
sudo -u tester mkdir -p /home/tester/.config/blocker/policy.d
printf 'blocker: 1\napp: org.example.lab-fetch\npermissions: {network: block}\nenforce: [launcher, kernel]\n' |
    sudo -u tester tee /home/tester/.config/blocker/policy.d/org.example.lab-fetch.yaml >/dev/null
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
as blockerctl probe org.example.lab-fetch | cat > /tmp/probe.log
want "the sandbox probe passes" "PASS +keyctl" cat /tmp/probe.log
want "no probe check fails" "^0$" grep -c FAIL /tmp/probe.log
want "Blocker itself isn't denied anything" "^0$" sh -c "journalctl -b --no-pager -o cat -g 'avc: +denied' | grep -c 'comm=\"\\(blockerd\\|blocker-apply\\|blocker-netmon\\|blockerctl\\)'"

say "Every denial in this boot, by kind"
journalctl -b --no-pager -o cat -g 'avc: +denied' | sed -E 's/.*avc: *denied *//; s/ (pid|ino|dev|path|name)=[^ ]*//g; s/:s0[^ ]*//g' | sort | uniq -c | sort -rn | head -25
exit $failed
