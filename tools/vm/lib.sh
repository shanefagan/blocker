# Shared by the checks in this folder. They run as root in a VM vm.sh starts, next to the packages;
# the changes themselves are asked for as an ordinary user, "tester".
failed=0
url=https://example.com/
say() { printf '\n== %s\n' "$*"; }
want() { # want DESCRIPTION EXPECTED-REGEX COMMAND...
    local what=$1 expect=$2 out
    shift 2
    # (through a file: a command that outlives its time limit would hold a pipe open for ever)
    "$@" >/tmp/want.out 2>&1
    out=$(tr -d '\0' </tmp/want.out)
    if grep -Eq -- "$expect" <<<"$out"; then
        echo "ok    $what"
    else
        echo "FAIL  $what: expected /$expect/, got:"
        sed 's/^/      /' <<<"$out" | head -20
        failed=1
    fi
}
# As the user, in a login session of its own, with the session bus. A stuck command is stopped and
# what was running is shown.
as() {
    timeout -k 5 "${LIMIT:-120}" systemd-run -q --uid=1000 --pipe --wait -p PAMName=login \
        -E XDG_RUNTIME_DIR=/run/user/1000 -E DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus \
        -E LC_ALL=C.UTF-8 -E HOME=/home/tester "$@" 2>&1 </dev/null | cat  # SELinux keeps systemd from files here
    local code=${PIPESTATUS[0]}
    [ $code -ne 124 ] || { echo "stuck: $*"; ps -ef --forest | tail -25; }
    return $code
}

service() { systemd-run -q --pipe --wait "$@" 2>&1 | cat; } # as a system service

# What Blocker may use while nobody does anything with it, in % of one processor and in MB
costs() { # costs DESCRIPTION PROGRAM PERCENT MB [SECONDS]
    want "$1" "^$2 .*limit" python3 idle.py "${5:-30}" --most "$2=$3,$4"
    grep -E '% of a processor' /tmp/want.out | sed 's/^/      /'
}

set_up_user() { # a user manager that stays, and Polkit saying yes to Blocker without a password
    loginctl enable-linger tester
    mkdir -p /etc/polkit-1/rules.d
    cat > /etc/polkit-1/rules.d/00-test.rules <<'JS'
polkit.addRule(function(action, subject) {
    if (action.id.indexOf("com.performativenonsense.blocker.") == 0 && subject.user == "tester") return polkit.Result.YES;
});
JS
    systemctl try-restart polkit
    systemctl restart user@1000 # its session bus may have come with the packages
    sleep 2
}

menu_entry() { # menu_entry NAME: a system menu entry org.example.NAME that runs NAME
    printf '[Desktop Entry]\nType=Application\nName=%s\nExec=%s %%U\n' "$1" "$1" \
        > "/usr/share/applications/org.example.$1.desktop"
}

policy() { # policy NAME YAML: tester's policy for org.example.NAME
    sudo -u tester mkdir -p /home/tester/.config/blocker/policy.d
    printf 'blocker: 1\napp: org.example.%s\n%s\n' "$1" "$2" |
        sudo -u tester tee "/home/tester/.config/blocker/policy.d/org.example.$1.yaml" >/dev/null
}

# lab-where says which mount namespace it runs in: the login session's, or a sandbox's own
set_up_where() {
    printf '#!/bin/sh\n[ -r "$1" ] && [ "${1#/proc/}" != "$1" ] && exec cat "$1"\necho "lab-where $(readlink /proc/self/ns/mnt) args:$*"\n' > /usr/bin/lab-where
    chmod 755 /usr/bin/lab-where
    menu_entry lab-where
}
where() { # where COMMAND: "sandbox args:…" or "outside args:…"
    as sh -c "echo \"here \$(readlink /proc/self/ns/mnt)\"; $1" |
        awk '$1 == "here" { here = $2 } $1 == "lab-where" { $1 = ($2 == here ? "outside" : "sandbox"); $2 = ""; print; seen = 1; next }
             { rest = rest $0 "\n" } END { if (!seen) printf "%s", rest }'
}
from_menu() { where "gio launch \$HOME/.local/share/applications/org.example.lab-where.desktop /etc/os-release || true; sleep 6"; }
at_login() { # start what a desktop session starts at login, through systemd as KDE and GNOME do
    sudo -u tester mkdir -p /home/tester/.config/systemd/user
    printf '[Unit]\nWants=graphical-session.target xdg-desktop-autostart.target\nBefore=xdg-desktop-autostart.target\n' |
        sudo -u tester tee /home/tester/.config/systemd/user/lab-session.target >/dev/null
    since=$(date +%s)
    as systemctl --user stop lab-session.target xdg-desktop-autostart.target
    where "systemctl --user set-environment XDG_CURRENT_DESKTOP=KDE; systemctl --user daemon-reload
        systemctl --user start lab-session.target; sleep 6; journalctl --user -o cat --since=@$since | grep -v '^here'"
}

# A link clicked in a sandboxed app has to open in the browser outside, through the desktop portal
links() {
    say "A link clicked in a sandboxed app"
    # Without a display xdg-open looks for text browsers only, and the portal's dialogs don't start
    runuser -u tester -- Xvfb :0 -nolisten tcp >/dev/null 2>&1 &
    as systemctl --user set-environment DISPLAY=:0
    printf '#!/bin/sh\nexport DISPLAY=:0\nxdg-open "https://example.org/clicked?a=1&b=2"; echo "lab-click $?"; sleep 4\n' > /usr/bin/lab-click
    printf '#!/bin/sh\necho "$(readlink /proc/self/ns/mnt) $*" > "$HOME/clicked"\n' > /usr/bin/lab-browser
    chmod 755 /usr/bin/lab-click /usr/bin/lab-browser
    menu_entry lab-click
    menu_entry lab-browser
    echo 'MimeType=x-scheme-handler/https;x-scheme-handler/http;' >> /usr/share/applications/org.example.lab-browser.desktop
    update-desktop-database -q
    sudo -u tester sh -c 'mkdir -p ~/.config; printf "[Default Applications]\nx-scheme-handler/https=org.example.lab-browser.desktop\n" > ~/.config/mimeapps.list'
    policy lab-click 'sandbox: every-launch'
    want "apply" "Applied" as blockerctl apply --yes
    want "the click is taken" "lab-click 0" \
        as sh -c 'gio launch ~/.local/share/applications/org.example.lab-click.desktop; sleep 8'
    want "the browser gets the link" "https://example.org/clicked.a=1&b=2" cat /home/tester/clicked
    want "outside the sandbox" "$(readlink /proc/self/ns/mnt | tr -d '[]')" sh -c 'tr -d "[]" </home/tester/clicked'
    if [ ! -s /home/tester/clicked ]; then
        find /home/tester -name clicked -exec tail -n +1 {} +
        journalctl _UID=1000 -b --no-pager -o cat | grep -i 'portal\|Xvfb' | tail -20
    fi
}

# A file the sandbox hides: the monitor notices, on this kernel, and Blocker knows what to allow
missing_files() {
    say "A file that a sandbox hides"
    want "turning it on tries it out" "missing-files is on" as blockerctl settings missing-files on
    want "it stays on" "^on$" as blockerctl settings missing-files
    sudo -u tester sh -c 'mkdir -p ~/Films ~/.ssh; echo film > ~/Films/film.txt; echo key > ~/.ssh/id_lab'
    printf '#!/bin/sh\nsleep 1\ncat "$HOME/Films/film.txt" "$HOME/Films/never.txt" "$HOME/.ssh/id_lab"\nsleep 2\n' > /usr/bin/lab-look
    chmod 755 /usr/bin/lab-look
    menu_entry lab-look
    policy lab-look 'sandbox: on-demand'
    want "the app doesn't find it" "Films/film.txt: No such file" as blocker-bwrap-exec --app-id org.example.lab-look
    want "Blocker knows which folder" '"path": "/home/tester/Films".*"names": \["film.txt"\]' \
        cat /run/user/1000/blocker/missing/org.example.lab-look.json
    want "and says nothing of keys or files that never were" "^0$" \
        grep -cE 'ssh|never' /run/user/1000/blocker/missing/org.example.lab-look.json
    want "off again" "missing-files is off" as blockerctl settings missing-files off
}

find_the_reason() { # an app that closes at once in its sandbox: it is marked, and Blocker finds the limit
    say "An app that doesn't start in its sandbox"
    sudo -u tester sh -c 'mkdir -p ~/Films; echo film > ~/Films/film.txt'
    printf '#!/bin/sh\ncat "$HOME/Films/film.txt" || exit 3\nexec sleep 60\n' > /usr/bin/lab-needs
    chmod 755 /usr/bin/lab-needs
    menu_entry lab-needs
    policy lab-needs 'sandbox: every-launch'
    want "apply" "Applied" as blockerctl apply --yes
    want "it gives up" "film.txt: No such file" \
        as env WAYLAND_DISPLAY=none blocker-bwrap-exec --app-id org.example.lab-needs
    want "history says so" "lab-needs closed right after it started.*it gave up with an error" as blockerctl history
    local why=(python3 -c 'from blocker import problems
from blocker.backends import bwrap, sandbox_try
found = problems.find_reason(bwrap.load_bwrap_profile_by_id("org.example.lab-needs"), sandbox_try.start)
print(open("/proc/self/attr/current").read().strip("\0\n"), found.kind, len(found.steps), found.steps[:1], found.said)')
    want "the reason is the home folder, and only that" "found 1 .*read your home folder.*No such file" as "${why[@]}"
    local app=(./blocker_*.deb)
    if [ -e "${app[0]}" ]; then # as Blocker's window: under its AppArmor profile, which can't start sandboxes
        dpkg-deb --fsys-tarfile "${app[0]}" | tar -xO ./etc/apparmor.d/blocker > /etc/apparmor.d/blocker
        apparmor_parser -r /etc/apparmor.d/blocker
        want "under Blocker's own profile too" "^blocker.*\(enforce\) found 1 .*read your home folder" \
            as aa-exec -p blocker -- "${why[@]}"
        apparmor_parser -R /etc/apparmor.d/blocker; rm /etc/apparmor.d/blocker
    fi
    want "nothing is left running" "^none$" sh -c 'pgrep -xaf "sleep 60" || echo none'
}

startup_files() { # an app that may write your home folder can't leave something there that runs outside
    say "What runs at login"
    set_up_where
    policy lab-where 'sandbox: every-launch
permissions: {files: {home: allow}}'
    as sh -c 'cd && mkdir -p dotfiles && echo "# mine" > dotfiles/bashrc && ln -sf dotfiles/bashrc .bashrc && rm -f .bash_profile'
    as blockerctl probe org.example.lab-where > /tmp/startup.log 2>&1
    want "what is there is read-only" "PASS +startup_files" cat /tmp/startup.log
    want "what isn't there yet can't be made" "$1 +new_startup_files" cat /tmp/startup.log
    want "the probe left nothing" "No such file" ls /home/tester/.bash_profile
    [ "$1" = PASS ] && want "AppArmor's part is on top of what the app has" "blocker-sandbox" \
        as blocker-bwrap-exec --app-id org.example.lab-where -- /proc/self/attr/apparmor/current
    policy lab-where 'sandbox: every-launch'
}

internet_only() { # through pasta, with every other limit still there
    say "Internet only"
    cp /usr/bin/curl /usr/bin/lab-net
    menu_entry lab-net
    policy lab-net 'sandbox: on-demand
permissions: {network: internet-only}'
    want "the app reaches the internet" "got [1-5].." \
        as blocker-bwrap-exec --app-id org.example.lab-net -- -sS -m 20 -o /dev/null -w 'got %{http_code}' $url
    want "but not this machine" "Could not connect|Failed to connect|refused" \
        as blocker-bwrap-exec --app-id org.example.lab-net -- -sS -m 5 http://127.0.0.1:8099/
    sleep 2
    want "and what connects it is gone afterwards" "^none$" sh -c 'pgrep -a pasta || echo none'
}

# A package that says nothing about sandboxes: `pack ROOT NAME VERSION` (in each script) installs it
radio() { # radio VERSION [IMPORT]: it goes online if it can, whatever its package shows
    rm -rf radio; mkdir -p radio/usr/bin radio/usr/share/applications
    printf '#!/usr/bin/python3\nimport socket\n%s\ntry:\n    socket.create_connection(("example.com", 443), 9)\n    print("radio online")\nexcept OSError as e:\n    print("radio offline:", e)\n' "${2:-}" > radio/usr/bin/lab-radio
    chmod 755 radio/usr/bin/lab-radio
    printf '[Desktop Entry]\nType=Application\nName=Radio\nExec=lab-radio\n' > radio/usr/share/applications/org.example.lab-radio.desktop
    pack radio lab-radio "$1" >/tmp/pack.log 2>&1 || cat /tmp/pack.log
}
made_from_a_package() { # and an update that wants more than was accepted
    say "A sandbox made from a package"
    local run=(as blocker-bwrap-exec --app-id org.example.lab-radio)
    radio 1.0
    want "Blocker reads it" "doesn't get:.*Network access" sh -c "$(declare -f as); as blockerctl recommend org.example.lab-radio | tr '\n' ' '"
    want "nothing changed so far" "radio online" as lab-radio
    want "accepted" "now builds on org.example.lab-radio" as blockerctl recommend org.example.lab-radio --use
    want "what its files didn't show, it doesn't have" "radio offline" "${run[@]}"
    radio 2.0 'import urllib.request'
    want "a new version gets no more by itself" "radio offline" "${run[@]}"
    want "Blocker says what it wants" "network: allow \(urllib.request\)" as blockerctl recommend org.example.lab-radio
    want "accepted" "may now have what it wants" as blockerctl recommend org.example.lab-radio --use
    want "then it has it" "radio online" "${run[@]}"
}

sandboxes_and_removal() { # sandboxes_and_removal REMOVE-COMMAND...: a real launch, at login too, and the way back
    say "A sandboxed app, from the menu and at login"
    set_up_where
    sudo -u tester mkdir -p /home/tester/.config/autostart
    printf '[Desktop Entry]\nType=Application\nName=Where\nExec=lab-where --tray\n' |
        sudo -u tester tee /home/tester/.config/autostart/lab-where.desktop >/dev/null
    want "it starts at login before Blocker" "outside +args:--tray" at_login
    policy lab-where 'sandbox: every-launch'
    want "apply" "Applied" as blockerctl apply --yes
    want "the menu starts it in its sandbox" "sandbox +args:.*os-release" from_menu
    want "so does login" "sandbox +args:--tray" at_login
    as blockerctl probe org.example.lab-where | tee /tmp/probe.log >/dev/null
    want "the escape probe passes" "PASS" cat /tmp/probe.log
    want "in every check" "^0$" grep -c FAIL /tmp/probe.log

    links
    missing_files
    find_the_reason
    internet_only
    made_from_a_package
    # Ubuntu since 25.04 lets no program choose its AppArmor profile
    [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_unconfined 2>/dev/null)" = 1 ] && STARTUP=WARN
    startup_files "${STARTUP:-PASS}"

    say "Put everything back"
    want "undo-all lists it" "lab-where" as blockerctl undo-all
    want "undo-all" "^Done" as blockerctl undo-all --yes
    want "nothing is left" "Nothing of Blocker's" as blockerctl undo-all
    want "the limited app has its internet back" "got [1-5].." "${fetch[@]}"
    want "it starts at login as before" "outside +args:--tray" at_login
    want "there is no menu entry of Blocker's" "No such file" ls /home/tester/.local/share/applications/org.example.lab-where.desktop

    say "Remove the package with everything in effect"
    want "apply again" "Applied" as blockerctl apply --yes
    want "in the sandbox again" "sandbox +args:.*os-release" from_menu
    want "removed" "" "$@"
    want "the runner is gone" "No such file" ls /usr/bin/blocker-bwrap-exec
    want "the menu entry still starts the app" "outside +args:.*os-release" from_menu
    want "and so does login" "outside +args:--tray" at_login
}
