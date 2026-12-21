"""Where AppArmor's messages go, whether Blocker can read them, and auditd's settings for them.

While auditd runs, the kernel hands audit messages (AppArmor's ALLOWED and DENIED among them) to
auditd, which writes /var/log/audit/audit.log; the journal then only has what was logged before
auditd started. That file is root-only unless auditd's `log_group` names a group the user is in,
so Blocker says when it can't see the log rather than reading silence as "no complaints".
Reading the log is `log_digest`'s job; this module covers the daemon, its files and the typed
root changes (log_group, retention).
"""

from __future__ import annotations

import contextlib
import grp
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from blocker.models import PrivilegedAction

AUDIT_DIR = Path("/var/log/audit")
AUDITD_CONF = Path("/etc/audit/auditd.conf")
# Keeps the log folder readable by log_group after the audit package's tmpfiles rule resets it
AUDIT_TMPFILES = Path("/etc/tmpfiles.d/zz-blocker-audit-log.conf")
# audit 4 keeps its pid file in /run/audit/, older releases in /run/
AUDITD_PIDS = (Path("/run/audit/auditd.pid"), Path("/run/auditd.pid"))
ADMIN_GROUPS = ("wheel", "sudo", "adm")  # the groups the root helper may give read access
_FILE_RE = re.compile(r"^audit\.log(?:\.(\d{1,3}))?$")
_CONF_RE = re.compile(r"^[ \t]*(log_group|max_log_file|num_logs)[ \t]*=[ \t]*(\S+)", re.MULTILINE)
# (MB per file, files) Blocker offers for auditd's log; the first is auditd's default
RETENTION_PRESETS = ((8, 5), (16, 5), (32, 10), (64, 10), (128, 10))
_cache: dict[tuple, tuple[float, Any]] = {}
_CACHE_SECONDS = 30.0


@dataclass(frozen=True)
class AuditLogState:
    running: bool  # auditd runs: AppArmor logs to its file, not the journal
    readable: bool  # this user can read /var/log/audit/audit.log
    log_group: str = "root"  # auditd.conf's log_group ("root" when unset or unreadable)
    max_log_file: int = 8  # MB per file (auditd's defaults when unset or unreadable)
    num_logs: int = 5
    files: int = 0  # audit.log* files present: once it reaches num_logs, auditd is deleting old log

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
    conf: dict[str, str] = {}
    with contextlib.suppress(OSError):
        conf = {m.group(1): m.group(2) for m in _CONF_RE.finditer(AUDITD_CONF.read_text(encoding="utf-8"))}
    return AuditLogState(
        running=auditd_running(),
        readable=os.access(log, os.R_OK),
        log_group=conf.get("log_group", "root"),
        max_log_file=int(conf["max_log_file"]) if conf.get("max_log_file", "").isdigit() else 8,
        num_logs=int(conf["num_logs"]) if conf.get("num_logs", "").isdigit() else 5,
        files=len(_audit_files()),
    )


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
    elif previous == group:
        desc = (
            f"Let the {group} group read auditd's log again, and keep its folder readable after reboots "
            "(the audit package makes it root-only at boot)"
        )
    else:
        desc = f"Let the {group} group read auditd's log, where AppArmor reports (log_group = {group})"
    return PrivilegedAction(
        kind="audit_log_group",
        description=desc,
        target_path=str(AUDITD_CONF),
        argv=[group],
        old_content=previous,
    )


def retention_action(size_mb: int, count: int, previous: tuple[int, int] = (8, 5)) -> PrivilegedAction:
    """Root change: how much log auditd keeps (max_log_file MB x num_logs files)."""
    return PrivilegedAction(
        kind="audit_retention",
        description=(
            f"Set how much log auditd keeps: {count} files of {size_mb} MB (was {previous[1]} of {previous[0]} MB)"
        ),
        target_path=str(AUDITD_CONF),
        argv=[str(size_mb), str(count)],
        old_content=f"{previous[0]} {previous[1]}",
    )


def retention_shell_lines(size_mb: str, count: str) -> list[str]:
    return [
        f"sed -i -E 's/^[[:space:]]*max_log_file[[:space:]]*=.*/max_log_file = {size_mb}/' {AUDITD_CONF}",
        f"sed -i -E 's/^[[:space:]]*num_logs[[:space:]]*=.*/num_logs = {count}/' {AUDITD_CONF}",
        "# auditd uses the new sizes from its next start (your next boot)",
    ]


def audit_shell_lines(group: str) -> list[str]:
    """What the helper does for an audit_log_group action, as shell commands for review."""
    dmode, fmode = ("0700", "0600") if group == "root" else ("0750", "0640")
    if group == "root":
        tmpfiles = f"rm -f {AUDIT_TMPFILES}"
    else:
        tmpfiles = f"echo 'z {AUDIT_DIR} 0750 root {group} - -' > {AUDIT_TMPFILES}  # keeps it after reboots"
    return [
        f"sed -i -E 's/^[[:space:]]*log_group[[:space:]]*=.*/log_group = {group}/' {AUDITD_CONF}",
        tmpfiles,
        f"chgrp {group} {AUDIT_DIR} {AUDIT_DIR}/audit.log*",
        f"chmod {dmode} {AUDIT_DIR}; chmod {fmode} {AUDIT_DIR}/audit.log*",
        "# auditd applies log_group to the files it rotates from its next start (your next boot)",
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
