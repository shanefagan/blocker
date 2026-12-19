"""Sandbox coverage: running instances of sandboxed apps that are not inside their sandbox.

Wrapping an app's launcher only covers launches through that launcher. A terminal, autostart
entry, D-Bus activation or another program can still start the same binary unsandboxed. Every
Bubblewrap launch gets its own mount namespace, so an instance that shares Blocker's mount
namespace is running outside the sandbox. The process's systemd unit says how it was started.
"""

from __future__ import annotations

import re
from pathlib import Path

from blocker.models import DesktopApp, SandboxGap

PROC = Path("/proc")
SHELLS = {"bash", "zsh", "fish", "sh", "dash", "ksh", "tcsh", "nu", "xonsh", "elvish"}
_SCOPE_RE = re.compile(r"^app-(?:[a-z]+-)??(?P<id>.+?)(?:@[^.]+|-[0-9A-Za-z]+)\.(?:scope|service)$")


def _mnt_ns(pid: int | str) -> str | None:
    try:
        return str((PROC / str(pid) / "ns" / "mnt").readlink())
    except OSError:
        return None


def _unit(pid: int) -> str:
    """Leaf systemd unit of a process from its cgroup v2 path, e.g. app-org.kde.konsole-1234.scope."""
    try:
        for line in (PROC / str(pid) / "cgroup").read_text(encoding="utf-8").splitlines():
            if line.startswith("0::"):
                return line[3:].rstrip("/").rsplit("/", 1)[-1]
    except OSError:
        pass
    return ""


def _parent_comm(pid: int) -> str:
    try:
        stat = (PROC / str(pid) / "stat").read_text(encoding="utf-8")
        ppid = stat.rsplit(")", 1)[1].split()[1]
        return (PROC / ppid / "comm").read_text(encoding="utf-8").strip()
    except (OSError, IndexError):
        return ""


def describe_launch(unit: str, parent: str, app: DesktopApp, names: dict[str, str], terminals: set[str]) -> str:
    """How an instance was started, in plain words."""
    if unit.endswith("@autostart.service"):
        return "autostart"
    if unit.startswith(("dbus-", "app-dbus-")):
        return "D-Bus activation"
    if unit.startswith("session-") and unit.endswith(".scope"):
        return "a login session (TTY or SSH)"
    if m := _SCOPE_RE.match(unit):
        launcher = m["id"].replace("\\x2d", "-")
        if launcher in terminals:
            return f"a terminal ({names.get(launcher, launcher)})"
        if launcher == app.app_id:
            return "its system launcher, bypassing Blocker's wrapped one"
        if launcher in names:
            return f"another app ({names[launcher]})"
    if parent in SHELLS:
        return f"a shell ({parent})"
    if unit.endswith(".service"):
        return f"the {unit} service"
    return f"somewhere Blocker could not identify ({unit or parent or 'no unit'})"


def sandbox_coverage(apps: list[DesktopApp]) -> dict[str, list[SandboxGap]]:
    """For each app whose launcher Blocker wraps, the running instances outside a sandbox."""
    host = _mnt_ns("self")
    if host is None:
        return {}
    names = {a.app_id: a.name for a in apps}
    terminals = {a.app_id for a in apps if "TerminalEmulator" in a.categories}
    gaps: dict[str, list[SandboxGap]] = {}
    for app in apps:
        if not app.is_bwrap_overridden:
            continue
        for pid, _label in app.running_pids:
            if _mnt_ns(pid) != host:
                continue  # in a Bubblewrap (or other) mount namespace, or already gone
            unit = _unit(pid)
            how = describe_launch(unit, _parent_comm(pid), app, names, terminals)
            gaps.setdefault(app.app_id, []).append(SandboxGap(pid=pid, started_by=how, unit=unit))
    return gaps


def apply_coverage(apps: list[DesktopApp]) -> dict[str, list[SandboxGap]]:
    gaps = sandbox_coverage(apps)
    for app in apps:
        app.outside_sandbox = gaps.get(app.app_id, [])
    return gaps
