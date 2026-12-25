#!/usr/bin/env bash
# Blocker on GNOME and on Sway, in Fedora: its window, and sandboxed apps that behave as they do
# without a sandbox. Both desktops run without a screen. Runs in the VM vm.sh starts.
set -uo pipefail
cd "$(dirname "$0")"
. ./lib.sh
out=/home/tester/out
apps="gnome-text-editor loupe"

say "Set up"
cloud-init status --wait >/dev/null
printf 'max_parallel_downloads=10\n' >> /etc/dnf/dnf.conf
dnf -y -q install ./blocker*.rpm gnome-shell $apps nautilus xdg-desktop-portal-gnome xdg-desktop-portal-gtk \
    xdg-desktop-portal-wlr sway waybar mako grim wayland-utils jq python3-gobject at-spi2-core dconf \
    glycin-loaders gjs mesa-dri-drivers ImageMagick >/tmp/dnf.log 2>&1 || { tail -20 /tmp/dnf.log; exit 1; }
rpm -q blocker gnome-shell sway glycin-loaders
set_up_user
sudo -u tester mkdir -p $out /home/tester/Work
sudo -u tester sh -c 'echo hello > ~/Work/note.txt; magick -size 640x480 gradient:red-blue ~/Work/pic.png'

# What a screen reader sees: "app | window title, text…" for each app, as deep as it goes
cat > /usr/bin/lab-read <<'PY'
#!/usr/bin/python3
import sys, gi
gi.require_version("Atspi", "2.0")
from gi.repository import Atspi
def walk(node, depth=0):
    if node is None or depth > 25: return
    try: name = node.get_name()
    except Exception: return
    if name: print("  " * depth + name.replace("\n", " "))
    for i in range(min(node.get_child_count(), 200)): walk(node.get_child_at_index(i), depth + 1)
desk = Atspi.get_desktop(0)
for i in range(desk.get_child_count()):
    app = desk.get_child_at_index(i)
    if app and (len(sys.argv) < 2 or sys.argv[1].lower() in (app.get_name() or "").lower()): walk(app)
PY
cat > /usr/bin/lab-choose <<'PY'
#!/usr/bin/python3
# Asks for a file through the portal, and stays: the dialog goes with whoever asked
import time
from jeepney import DBusAddress, new_method_call
from jeepney.io.blocking import open_dbus_connection
portal = DBusAddress("/org/freedesktop/portal/desktop", bus_name="org.freedesktop.portal.Desktop",
                     interface="org.freedesktop.portal.FileChooser")
with open_dbus_connection(bus="SESSION") as conn:
    print(conn.send_and_get_reply(new_method_call(portal, "OpenFile", "ssa{sv}", ("", "Pick One", {})), timeout=20).body, flush=True)
    end = time.monotonic() + 25
    while (left := end - time.monotonic()) > 0:
        try:
            print(conn.receive(timeout=left).body, flush=True)  # an answer already: it failed
        except TimeoutError:
            pass
PY
cat > /usr/bin/lab-ask <<'PY'
#!/usr/bin/python3
from blocker.backends import app_link
print("answer", app_link.ask("Kate can't open film.mkv", "Its sandbox hides it.", "Look At It", wait=8))
PY
cat > /usr/bin/lab-in <<'PY'
#!/usr/bin/python3
# lab-in APP_ID COMMAND...: a command in the app's sandbox
import dataclasses, shlex, sys
from blocker.backends import bwrap, desktop_apps, sandbox_launch
prof = bwrap.load_bwrap_profile(desktop_apps.find_desktop_entry(sys.argv[1]))
with sandbox_launch.prepare_launch(dataclasses.replace(prof, exec_cmd=shlex.join(sys.argv[2:]))) as launch:
    sys.exit(launch.start().wait())
PY
chmod 755 /usr/bin/lab-*
# The portals only start in a session that says it is a graphical one
cat > /etc/systemd/user/lab-session.target <<'UNIT'
[Unit]
BindsTo=graphical-session.target
UNIT
as systemctl --user daemon-reload

here() { # here COMMAND...: as the user, in the desktop that runs now
    as env XDG_CURRENT_DESKTOP="$desktop" XDG_SESSION_TYPE=wayland WAYLAND_DISPLAY="$display" SWAYSOCK="${sock:-}" "$@"
}
start() { # start NAME COMMAND...: in the background, as here does
    local unit=lab-$1
    shift
    systemctl reset-failed "$unit" 2>/dev/null
    systemd-run -q --unit="$unit" --uid=1000 -p PAMName=login -p StandardOutput=journal -p StandardError=journal \
        -E XDG_RUNTIME_DIR=/run/user/1000 -E DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus -E LC_ALL=C.UTF-8 \
        -E HOME=/home/tester -E XDG_CURRENT_DESKTOP="$desktop" -E XDG_SESSION_TYPE=wayland \
        ${display:+-E WAYLAND_DISPLAY=$display} ${sock:+-E SWAYSOCK=$sock} "$@"
}
desktop_env() { # what the portals and apps that D-Bus starts go by
    here systemctl --user stop lab-session.target xdg-desktop-portal{,-gnome,-gtk,-wlr}.service  # another desktop's
    here systemctl --user set-environment XDG_CURRENT_DESKTOP="$desktop" XDG_SESSION_TYPE=wayland WAYLAND_DISPLAY="$display"
    here dbus-update-activation-environment XDG_CURRENT_DESKTOP="$desktop" XDG_SESSION_TYPE=wayland WAYLAND_DISPLAY="$display"
    here systemctl --user start lab-session.target
}
until_there() { # until_there REGEX SECONDS COMMAND...: the command's output once it matches, or its last
    local expect=$1 left=$2 out
    shift 2
    while :; do
        out=$("$@" 2>&1)
        grep -Eq -- "$expect" <<<"$out" && break
        [ $((left -= 2)) -gt 0 ] || break
        sleep 2
    done
    echo "$out"
}
logged() { journalctl --no-pager -o cat -u "lab-$1" | tail -"${2:-25}"; }

both() { # what has to work on every desktop
    # As turning on a screen reader does
    here gdbus call --session -d org.a11y.Bus -o /org/a11y/bus -m org.freedesktop.DBus.Properties.Set \
        org.a11y.Status IsEnabled '<true>' >/dev/null
    start blocker blocker --page apps
    want "Blocker's window lists the apps" "[0-9]+ apps · " until_there "[0-9]+ apps · " 40 here lab-read blocker
    want "nothing went wrong in it" "^0$" sh -c 'journalctl -o cat -u lab-blocker | grep -c Traceback'
    here $shot $out/$name-blocker.png >/dev/null
    costs "an open window that nobody touches costs little" blocker 3 250
    want "a second start brings up the first" "^1$" bash -c "$(declare -f as here); desktop=$desktop display=$display sock=${sock:-}; here blocker --page settings >/dev/null; pgrep -u tester -c '^blocker$'"
    here blockerctl recommend org.gnome.TextEditor --use --strict >/dev/null
    here blockerctl recommend org.gnome.Loupe --use >/dev/null
    for app in TextEditor Loupe; do
        file=/home/tester/.config/blocker/policy.d/org.gnome.$app.yaml
        grep -q '^sandbox: every-launch' $file || sudo -u tester sed -i '/^permissions/i sandbox: every-launch' $file
    done
    want "the plan applies" "Applied|[Ii]n sync" here blockerctl apply --yes
    here gapplication launch org.gnome.Loupe /home/tester/Work/pic.png >/dev/null
    want "an app that D-Bus starts shows the picture you open" "pic.png" until_there pic.png 20 here lab-read loupe
    want "without an error" "^0$" bash -c "sleep 3; $(declare -f as here); desktop=$desktop display=$display sock=${sock:-}; here lab-read loupe | grep -ci 'could not load'"
    here $shot $out/$name-loupe.png >/dev/null
    here gio launch /home/tester/.local/share/applications/org.gnome.TextEditor.desktop /home/tester/Work/note.txt >/dev/null &
    want "a screen reader can read a sandboxed app" "note.txt" until_there note.txt 20 here lab-read text-editor
    want "both run in their sandboxes" "every running instance inside its sandbox" here blockerctl status
    want "an app can save its settings" "^true" here lab-in org.gnome.TextEditor sh -c \
        'gsettings set org.gnome.TextEditor highlight-current-line true; gsettings get org.gnome.TextEditor highlight-current-line'
    want "and keeps them" "^true" here lab-in org.gnome.TextEditor gsettings get org.gnome.TextEditor highlight-current-line
    want "but not the desktop's" "^false" here gsettings get org.gnome.TextEditor highlight-current-line
    want "the probe finds no way out" "^0$" bash -c "$(declare -f as here); desktop=$desktop display=$display sock=${sock:-}; here blockerctl probe org.gnome.TextEditor | tee $out/$name-probe.txt | grep -c FAIL"
    want "screen and input are withheld" "PASS +screen_and_input" cat $out/$name-probe.txt
    here lab-in org.gnome.TextEditor lab-choose > /tmp/choose.log &
    want "the desktop's own file chooser comes up" "Pick One" until_there "Pick One" 20 here lab-read
    { cat /tmp/choose.log; journalctl --no-pager -o short-monotonic _UID=1000 | grep -iE 'portal|nautilus|graphical-session' | tail -40; } > $out/$name-chooser.log
    here $shot $out/$name-chooser.png >/dev/null
    here pkill -f 'loupe|text-editor|lab-choose' >/dev/null
    wait
}

say "GNOME"
name=gnome desktop=GNOME display=wayland-lab sock=
here gsettings set org.gnome.shell welcome-dialog-last-shown-version 999
shown=$display display=
start shell gnome-shell --headless --unsafe-mode --virtual-monitor 1440x900 --wayland-display "$shown"
display=$shown
desktop_env
shell_eval() { here gdbus call --session -d org.gnome.Shell -o /org/gnome/Shell -m org.gnome.Shell.Eval "$1"; }
want "it runs" "true, '42" until_there "true, '" 40 shell_eval '40 + 2'
shell_eval 'Main.overview.hide()' >/dev/null
cat > /usr/bin/lab-shot <<'SH'
#!/bin/sh
exec gdbus call --session -d org.gnome.Shell -o /org/gnome/Shell/Screenshot -m org.gnome.Shell.Screenshot.Screenshot false false "$1"
SH
chmod 755 /usr/bin/lab-shot
shot=lab-shot
both
want "a notification reaches the desktop" "Kate can't open film.mkv" bash -c "$(declare -f as here); desktop=$desktop display=$display sock=; here lab-ask & sleep 3; here lab-read gnome-shell; wait"
here gsettings set org.gnome.desktop.interface color-scheme prefer-dark
sleep 3
here lab-shot $out/gnome-dark.png >/dev/null
want "Blocker goes dark with GNOME" "^0?\.[0-4]" magick $out/gnome-dark.png -alpha off -gravity center -crop 300x300+0+0 -colorspace gray -format '%[fx:mean]' info:
logged shell 15 > $out/gnome-shell.log
systemctl stop lab-blocker lab-shell
sleep 2

say "Sway"
sudo -u tester rm -rf /home/tester/.config/blocker/policy.d
here blockerctl apply --yes >/dev/null
name=sway desktop=sway display= sock=
printf 'output HEADLESS-1 resolution 1440x900\nbar {\n swaybar_command waybar\n}\nexec mako\n' > /etc/lab-sway
start sway env WLR_BACKENDS=headless WLR_LIBINPUT_NO_DEVICES=1 WLR_RENDERER=pixman sway -c /etc/lab-sway
sleep 5
display=$(basename "$(ls /run/user/1000/wayland-? | head -1)") sock=$(ls /run/user/1000/sway-ipc.* | head -1)
desktop_env
want "it runs" "sway" here swaymsg -t get_version
here blockerctl settings background on
want "the network monitor is on" "is on, now and after" here blockerctl monitor on
shot=grim
both
listening() { ss -xH state connected | grep -c /run/blocker-netmon/socket; }
want "Blocker's window follows the monitor" "^[1-9]" until_there "^[1-9]" 20 listening
here swaymsg workspace 2 >/dev/null
want "but not when it can't be seen" "^0$" until_there "^0$" 20 listening
costs "one on another workspace costs next to nothing" blocker 0.3 250
costs "and the monitor rests with it" blocker-netmon 0.3 40
here swaymsg workspace 1 >/dev/null
want "and again once it can" "^[1-9]" until_there "^[1-9]" 20 listening
want "Blocker's icon is in the tray" "StatusNotifierItem" here gdbus call --session -d org.kde.StatusNotifierWatcher \
    -o /StatusNotifierWatcher -m org.freedesktop.DBus.Properties.Get org.kde.StatusNotifierWatcher RegisteredStatusNotifierItems
here swaymsg '[app_id=blocker] kill' >/dev/null
sleep 2
want "closing its window leaves it there" "active" systemctl is-active lab-blocker
sleep 5
costs "in the tray it costs next to nothing" blocker 0.3 160
want "an app without a sandbox can take a picture of the screen" "^0$" bash -c "$(declare -f as here); desktop=$desktop display=$display sock=$sock; here grim /tmp/x.png; echo \$?"
want "one in a sandbox can't" "screencopy|screen-?copy|capture" here lab-in org.gnome.TextEditor grim /tmp/x.png
logged sway 15 > $out/sway.log
exit $failed
