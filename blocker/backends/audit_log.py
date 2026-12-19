"""Where AppArmor's messages go, and reading them from the journal and auditd's log.

While auditd runs, the kernel hands audit messages (AppArmor's ALLOWED and DENIED among them) to
auditd, which writes /var/log/audit/audit.log; the journal then only has what was logged before
auditd started. That file is root-only unless auditd's `log_group` names a group the user is in,
so Blocker reads both sources, and says when it can't see the log rather than reading silence as
"no complaints".
"""

from __future__ import annotations

import contextlib
import grp
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from blocker.models import PrivilegedAction

AUDIT_DIR = Path("/var/log/audit")
AUDITD_CONF = Path("/etc/audit/auditd.conf")
# audit 4 keeps its pid file in /run/audit/, older releases in /run/
AUDITD_PIDS = (Path("/run/audit/auditd.pid"), Path("/run/auditd.pid"))
ADMIN_GROUPS = ("wheel", "sudo", "adm")  # the groups the root helper may give read access
MAX_LINES = 200_000  # about a week of a busy desktop's complain-mode messages
_FILE_RE = re.compile(r"^audit\.log(?:\.(\d{1,3}))?$")
_AUDIT_RE = re.compile(r"msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s*(.*)$")
_JOURNAL_ID_RE = re.compile(r"audit\((\d+(?:\.\d+)?:\d+)\)")
_LOG_GROUP_RE = re.compile(r"^[ \t]*log_group[ \t]*=[ \t]*(\S+)", re.MULTILINE)
_cache: dict[tuple, tuple[float, Any]] = {}
_CACHE_SECONDS = 30.0


@dataclass(frozen=True)
class AuditLogState:
    running: bool  # auditd runs: AppArmor logs to its file, not the journal
    readable: bool  # this user can read /var/log/audit/audit.log
    log_group: str = "root"  # auditd.conf's log_group ("root" when unset or unreadable)

    @property
    def blind(self) -> bool:
        """Blocker can't see AppArmor's recent messages."""
        return self.running and not self.readable


def auditd_running() -> bool:
    return find_auditd(AUDITD_PIDS, Path("/proc"))


def find_auditd(pid_files: tuple[Path, ...], proc: Path) -> bool:
    """auditd runs: its pid file names a process called auditd, or (pid file elsewhere) /proc has one."""

    def is_auditd(pid: str) -> bool:
        try:
            return (proc / pid / "comm").read_text(encoding="ascii").strip() == "auditd"
        except OSError:
            return False

    for pid_file in pid_files:
        with contextlib.suppress(OSError):
            return is_auditd(pid_file.read_text(encoding="ascii").strip())
    with contextlib.suppress(OSError):
        return any(d.name.isdigit() and is_auditd(d.name) for d in proc.iterdir())
    return False


def audit_log_state() -> AuditLogState:
    hit = _cache.get(("state",))
    if hit is not None and time.monotonic() - hit[0] < 5.0:
        return hit[1]
    state = _read_state()
    _cache[("state",)] = (time.monotonic(), state)
    return state


def _read_state() -> AuditLogState:
    log = AUDIT_DIR / "audit.log"
    group = "root"
    with contextlib.suppress(OSError):
        if m := _LOG_GROUP_RE.search(AUDITD_CONF.read_text(encoding="utf-8")):
            group = m.group(1)
    return AuditLogState(running=auditd_running(), readable=os.access(log, os.R_OK), log_group=group)


def admin_group() -> str | None:
    """The first of wheel / sudo / adm this user belongs to (whom to give the log to)."""
    mine = set()
    for gid in os.getgroups():
        with contextlib.suppress(KeyError):
            mine.add(grp.getgrgid(gid).gr_name)
    return next((g for g in ADMIN_GROUPS if g in mine), None)


def log_group_action(group: str, previous: str = "root") -> PrivilegedAction:
    """Root change: auditd's log_group = group, and the log directory readable by that group."""
    if group not in ADMIN_GROUPS and group != "root":
        raise ValueError(f"not a group Blocker gives the audit log to: {group!r}")
    if group == "root":
        desc = "Make auditd's log readable by root only again (log_group = root)"
    else:
        desc = f"Let the {group} group read auditd's log, where AppArmor reports (log_group = {group})"
    return PrivilegedAction(
        kind="audit_log_group",
        description=desc,
        target_path=str(AUDITD_CONF),
        argv=[group],
        old_content=previous,
    )


def audit_shell_lines(group: str) -> list[str]:
    """What the helper does for an audit_log_group action, as shell commands for review."""
    dmode, fmode = ("0700", "0600") if group == "root" else ("0750", "0640")
    return [
        f"sed -i -E 's/^[[:space:]]*log_group[[:space:]]*=.*/log_group = {group}/' {AUDITD_CONF}",
        f"chgrp {group} {AUDIT_DIR} {AUDIT_DIR}/audit.log*",
        f"chmod {dmode} {AUDIT_DIR}; chmod {fmode} {AUDIT_DIR}/audit.log*",
        "kill -TERM $(pidof auditd) && systemctl start auditd   # auditd reads log_group only at start",
    ]


# ---------------------------------------------------------------------------
# Reading AppArmor's messages
# ---------------------------------------------------------------------------
def _audit_files() -> list[Path]:
    """audit.log, audit.log.1, ... newest first (auditd rotates by renaming upwards)."""
    found = []
    with contextlib.suppress(OSError):
        for f in AUDIT_DIR.iterdir():
            if m := _FILE_RE.match(f.name):
                found.append((int(m.group(1) or 0), f))
    return [f for _, f in sorted(found)]


def parse_audit_lines(raw: bytes, kinds: tuple[str, ...], since: float) -> list[tuple[str, str]]:
    """[(event id, line in journalctl short-unix shape)] for AppArmor messages in an audit.log."""
    wanted = tuple(f'apparmor="{k}"'.encode() for k in kinds)
    out = []
    for bline in raw.splitlines():
        if not any(w in bline for w in wanted):
            continue
        line = bline.decode("utf-8", errors="replace").replace("\x1d", " ")
        m = _AUDIT_RE.search(line)
        if m is None or float(m.group(1)) < since:
            continue
        out.append((f"{m.group(1)}:{m.group(2)}", f"{m.group(1)} audit: {m.group(3)}"))
    return out


def _first_timestamp(raw: bytes) -> float | None:
    m = _AUDIT_RE.search(raw[:4096].split(b"\n", 1)[0].decode("utf-8", errors="replace"))
    return float(m.group(1)) if m else None


def _audit_lines(kinds: tuple[str, ...], since: float) -> tuple[list[tuple[str, str]], float]:
    """AppArmor lines from auditd's files, and when those files start (`since` if they reach back
    that far; auditd rotates by size, so a busy log may hold less than the window)."""
    lines: list[tuple[str, str]] = []
    start = time.time()
    for f in _audit_files():
        try:
            if f.stat().st_mtime < since:
                return lines, since  # this file and every older one end before the window
            raw = f.read_bytes()
        except OSError:
            continue
        first = _first_timestamp(raw)
        if first is not None:
            start = min(start, first)
        lines = parse_audit_lines(raw, kinds, since) + lines
        if first is not None and first <= since:
            return lines, since
    return lines, max(start, since)


def _journal_lines(kinds: tuple[str, ...], window_days: int) -> list[str]:
    if not shutil.which("journalctl"):
        return []
    pattern = 'apparmor="(' + "|".join(kinds) + ')"'
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        res = subprocess.run(
            [
                "journalctl",
                "--since",
                f"{window_days} days ago",
                "-g",
                pattern,
                "-n",
                "3000",
                "--no-pager",
                "-o",
                "short-unix",
            ],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        return res.stdout.splitlines()
    return []


def apparmor_log_lines(window_days: int = 7, kinds: tuple[str, ...] = ("ALLOWED", "DENIED")) -> list[str]:
    """AppArmor messages from the last `window_days` days, oldest first, in `journalctl -o
    short-unix` shape, from the journal and auditd's log (each message once)."""
    return _read(window_days, kinds)[0]


def log_coverage(window_days: int = 7, kinds: tuple[str, ...] = ("ALLOWED", "DENIED")) -> float:
    """From when the readable logs cover the window: its start, or later where auditd has rotated
    older messages away. While auditd runs and its log is unreadable, nothing is covered (now)."""
    return _read(window_days, kinds)[1]


def _read(window_days: int, kinds: tuple[str, ...]) -> tuple[list[str], float]:
    key = (window_days, kinds)
    hit = _cache.get(key)
    if hit is not None and time.monotonic() - hit[0] < _CACHE_SECONDS:
        return hit[1]
    since = time.time() - window_days * 86400
    seen: set[str] = set()
    merged: list[tuple[float, str]] = []
    for line in _journal_lines(kinds, window_days):
        m = _JOURNAL_ID_RE.search(line)
        if m is not None:
            seen.add(m.group(1))
        ts = line.split(maxsplit=1)[0] if line else ""
        with contextlib.suppress(ValueError):
            merged.append((float(ts), line))
    state = audit_log_state()
    covered = since
    if state.running:
        audit, covered = _audit_lines(kinds, since) if state.readable else ([], time.time())
        for event_id, line in audit:
            if event_id not in seen:
                merged.append((float(event_id.split(":", 1)[0]), line))
    merged.sort(key=lambda x: x[0])
    result = ([line for _, line in merged[-MAX_LINES:]], covered)
    _cache[key] = (time.monotonic(), result)
    return result
