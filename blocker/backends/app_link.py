"""Asking on the desktop, and bringing the Blocker window up from outside it (no Qt here)."""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path

from blocker import APP_ID
from blocker.backends.portal_files import runtime_dir

_NOTIFICATIONS = "org.freedesktop.Notifications"
ASK_FOR_S = 1800


def socket_path() -> Path:
    """Where an open Blocker listens for what to show (ui/single.py)."""
    return runtime_dir() / "blocker" / "app.sock"


def app_command() -> list[str] | None:
    """The Blocker app, or None where only blocker-core is installed."""
    exe = shutil.which("blocker")
    return [exe] if exe else None


def show_in_open_app(page: str = "", what: str = "", activation: str = "", *, quiet: bool = False) -> bool:
    """Bring up a Blocker that is open or in the background, or with `quiet` only find out whether there
    is one. False when there is none."""
    with contextlib.suppress(OSError, ValueError), socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        sock.connect(str(socket_path()))
        asked = {} if quiet else {"page": page, "show": what, "token": activation}
        sock.sendall(json.dumps(asked).encode() + b"\n")
        return sock.recv(16).startswith(b"ok")
    return False


def show(page: str = "", what: str = "", activation: str = "") -> None:
    """Bring Blocker up with something to look at; start it when it isn't open."""
    if show_in_open_app(page, what, activation) or (cmd := app_command()) is None:
        return
    cmd += [*(["--page", page] if page else []), *(["--show", what] if what else [])]
    if systemd_run := shutil.which("systemd-run"):  # in a unit of its own, not in the app's that asks
        unit = f"app-{APP_ID}-{secrets.token_hex(4)}.scope"
        cmd = [systemd_run, "--user", "--scope", "--quiet", "--collect", f"--unit={unit}", "--", *cmd]
    env = {**os.environ, "XDG_ACTIVATION_TOKEN": activation} if activation else None
    quiet = subprocess.DEVNULL
    subprocess.Popen(cmd, env=env, start_new_session=True, stdin=quiet, stdout=quiet, stderr=quiet)


def ask(title: str, text: str, button: str, wait: float = ASK_FOR_S) -> str | None:
    """Show a notification with one button, and wait for it. Returns the token that lets a window come
    to the front ("" when the desktop gives none), or None when it was closed or ignored."""
    from jeepney import DBusAddress, HeaderFields, MatchRule, message_bus, new_method_call
    from jeepney.io.blocking import open_dbus_connection

    daemon = DBusAddress("/org/freedesktop/Notifications", bus_name=_NOTIFICATIONS, interface=_NOTIFICATIONS)
    hints = {"desktop-entry": ("s", APP_ID), "urgency": ("y", 1), "suppress-sound": ("b", True)}
    body = ("Blocker", 0, APP_ID, title, text, ["default", button, "show", button], hints, -1)
    activation, deadline = "", time.monotonic() + wait
    with open_dbus_connection(bus="SESSION") as conn:
        rule = MatchRule(type="signal", interface=_NOTIFICATIONS, path="/org/freedesktop/Notifications")
        conn.send_and_get_reply(message_bus.AddMatch(rule), timeout=5)
        reply = conn.send_and_get_reply(new_method_call(daemon, "Notify", "susssasa{sv}i", body), timeout=5)
        number = reply.body[0]
        while (left := deadline - time.monotonic()) > 0:
            try:
                msg = conn.receive(timeout=left)
            except TimeoutError:
                break
            what = msg.header.fields.get(HeaderFields.member)
            if not msg.body or msg.body[0] != number:
                continue
            if what == "ActivationToken":
                activation = str(msg.body[1])
            elif what == "ActionInvoked":
                return activation
            elif what == "NotificationClosed":
                return None
    return None
