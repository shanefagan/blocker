"""Blocker's own switches, for the Settings page and `blockerctl settings`.

Each knows what is really the case: a service that runs, a file that is there. Nothing here keeps a
copy of it that could be wrong. No Qt.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from blocker import APP_ID, settings, suggestions
from blocker.backends import log_digest, missing_files, netmon_client
from blocker.backends.mac import detect_mac_support
from blocker.i18n import N_, tr

Result = tuple[bool, str]  # done, and why not

AUTOSTART = Path.home() / ".config" / "autostart" / f"{APP_ID}.desktop"
_AUTOSTART_TEXT = """[Desktop Entry]
Type=Application
Name=Blocker
Comment=Tells you when a sandbox gets in an app's way
TryExec=blocker
Exec=blocker --background
Icon=blocker
Terminal=false
X-GNOME-Autostart-enabled=true
"""


@dataclass(frozen=True)
class Preference:
    key: str  # on the command line
    group: str
    title: str
    detail: str
    get: Callable[[], bool]
    set: Callable[[bool], Result]
    available: Callable[[], bool] = lambda: True
    password: bool = False  # turning it on or off asks for one
    app_only: bool = False  # turned on by you in the app, not by a program that can run commands


def _set_background(on: bool) -> Result:
    if on:
        AUTOSTART.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        AUTOSTART.write_text(_AUTOSTART_TEXT, encoding="utf-8")
    else:
        AUTOSTART.unlink(missing_ok=True)
    return True, ""


def _set_monitor(on: bool) -> Result:
    result = netmon_client.set_always_on(on)
    return result.ok, "" if result.ok else result.message


def _set_missing_files(on: bool) -> Result:
    if on and not missing_files.supported():
        ok, message = _set_monitor(True)  # it does the listening
        if not ok:
            return False, message
        deadline = time.monotonic() + 5
        while not missing_files.supported() and time.monotonic() < deadline:
            time.sleep(0.1)
    if on and (why_not := missing_files.check()):
        return False, why_not
    settings.put(missing_files.SETTING, on)
    return True, ""


def _set_mcp(on: bool) -> Result:
    suggestions.set_mcp_enabled(on)
    return True, ""


PREFERENCES = (
    Preference(
        "background",
        N_("In the background"),
        N_("Keep Blocker running in the background"),
        N_("It starts when you log in, and closing the window leaves it in the system tray."),
        lambda: AUTOSTART.is_file(),
        _set_background,
    ),
    Preference(
        "missing-files",
        N_("In the background"),
        N_("Tell me when an app can't open my files"),
        N_(
            "When a sandbox hides a file that an app looks for, you get a notification and can let the app have it. "
            "For this, the monitor also notes the names of files that sandboxed apps fail to open. They stay in "
            "memory until you log out, and nobody else sees them. With Blocker in the background, you also hear "
            "about files that AppArmor denies."
        ),
        lambda: missing_files.enabled() and missing_files.supported(),
        _set_missing_files,
        netmon_client.installed,
    ),
    Preference(
        "monitor",
        N_("Monitoring"),
        N_("Count network traffic per app, all the time"),
        N_(
            "A small system service with daily totals for 90 days. It counts how much each program sends and "
            "receives, never what or to whom."
        ),
        netmon_client.running,
        _set_monitor,
        netmon_client.installed,
        password=True,
    ),
    Preference(
        "log-summary",
        N_("Monitoring"),
        N_("Keep a daily summary of AppArmor's log"),
        N_("So nothing is missed when the log is cleared to save space."),
        log_digest.background_enabled,
        log_digest.set_background,
        lambda: detect_mac_support().apparmor,
    ),
    Preference(
        "mcp",
        N_("AI assistants"),
        N_("Accept suggestions from AI assistants (MCP)"),
        N_(
            "Turns on the blocker-mcp server for an assistant you set up yourself. What it suggests waits for you "
            "on the Review page. You see each change and accept or dismiss it on its own."
        ),
        suggestions.mcp_enabled,
        _set_mcp,
        app_only=True,
    ),
)


def find(key: str) -> Preference | None:
    return next((p for p in PREFERENCES if p.key == key), None)


def listing() -> str:
    """`blockerctl settings`"""
    rows = []
    for p in PREFERENCES:
        state = tr("not available") if not p.available() else tr("on") if p.get() else tr("off")
        rows.append(f"{p.key:<15}{state:<15}{tr(p.title)}")
    return "\n".join(rows)
