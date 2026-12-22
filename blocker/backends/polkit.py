"""Pending privileged change queue, diff formatter, shell exporter, and Polkit (pkexec) runner."""

from __future__ import annotations

import dataclasses
import difflib
import shlex
from collections.abc import Callable
from pathlib import Path

from blocker.backends.history_db import HistoryDB, build_inverse_privileged_actions
from blocker.backends.privileged_client import HelperResult, run_helper
from blocker.models import PrivilegedAction


def collect_batch_warnings(actions: list[PrivilegedAction]) -> list[str]:
    """Collect deduplicated plain-English risk warnings for a batch of privileged actions."""
    warnings: list[str] = []

    def _add(msg: str) -> None:
        if msg not in warnings:
            warnings.append(msg)

    for act in actions:
        for w in act.warnings:
            _add(w)

        if act.kind == "ufw_cmd":
            low = [a.lower() for a in act.argv]
            if "default" in low and "outgoing" in low and ("deny" in low or "reject" in low):
                _add(
                    "UFW Default Outgoing = DENY/REJECT: this blocks all outbound internet, DNS, and "
                    "system updates unless you have explicit outbound allow rules."
                )
            elif len(low) >= 2 and low[0] == "ufw" and low[1] == "disable":
                _add("Disabling UFW removes all active host firewall filtering until you re-enable it.")
            elif "delete" in low and ("22" in low or "22/tcp" in low or "ssh" in low or "openssh" in low):
                _add("Deleting an SSH (port 22) firewall rule can lock out remote SSH sessions.")
        elif act.kind == "firewalld_cmd" and len(act.argv) == 4 and act.argv[3].startswith("--remove-service="):
            from blocker.backends.firewalld import SENSITIVE_SERVICES

            svc = act.argv[3].split("=", 1)[1]
            if svc in SENSITIVE_SERVICES:
                _add(f"Removing the firewalld service '{svc}' can cut off remote sessions that use it.")
        elif act.kind == "service_cmd" and len(act.argv) == 3 and act.argv[1] in ("stop", "disable"):
            _add(f"Stopping or disabling {act.argv[2]}.service turns off that security layer immediately.")
        elif act.kind == "audit_log_group" and act.argv and act.argv[0] != "root":
            _add(
                f"Members of {act.argv[0]} will be able to read the whole audit log, which records more than "
                "AppArmor: logins, sudo use and other security events."
            )
        if act.kind == "audit_retention" and len(act.argv) == 2 and all(a.isdigit() for a in act.argv):
            total = int(act.argv[0]) * int(act.argv[1])
            _add(
                f"auditd will keep up to {total} MB of log in /var/log/audit, from its next start "
                "(your next boot); until then it keeps its current sizes."
            )
        if act.kind == "audit_log_group" and act.argv and act.argv[0] != "root":
            _add(
                "auditd applies this to the log files it rotates only from its next start: until you reboot, "
                "the log becomes root-only again the next time auditd rotates it."
            )

    return warnings


def _firewalld_lines(argv: list[str]) -> list[str]:
    """The helper applies a firewalld change permanently and to the running firewall."""
    perm = " ".join(shlex.quote(a) for a in argv)
    runtime = " ".join(shlex.quote(a) for a in argv if a != "--permanent")
    return [perm, runtime]


def _monitor_line(act: PrivilegedAction) -> str:
    return f"systemctl {'enable' if act.enabled else 'disable'} --now blocker-netmon.service"


def format_actions_diff(actions: list[PrivilegedAction]) -> str:
    """Unified diffs and the equivalent commands for privileged actions."""
    if not actions:
        return "# No pending privileged changes."

    blocks: list[str] = []
    for idx, act in enumerate(actions, start=1):
        header = f"=== [{idx}] {act.description} ==="
        if act.kind == "write_file":
            diff_lines = list(
                difflib.unified_diff(
                    act.old_content.splitlines(keepends=True),
                    act.new_content.splitlines(keepends=True),
                    fromfile=f"{act.target_path} (current)",
                    tofile=f"{act.target_path} (staged)",
                )
            )
            diff_body = "".join(diff_lines) if diff_lines else "(File content unchanged)"
            blocks.append(f"{header}\n{diff_body.rstrip()}")
        elif act.kind == "delete_file":
            blocks.append(f"{header}\nrm -f {shlex.quote(act.target_path)}")
        elif act.kind == "set_disable_symlink":
            prof_name = Path(act.target_path).name
            if act.enabled and act.keep_loaded:
                cmd = f"ln -sf ../{shlex.quote(prof_name)} /etc/apparmor.d/disable/{shlex.quote(prof_name)}"
            elif act.enabled:
                cmd = (
                    f"ln -sf ../{shlex.quote(prof_name)} /etc/apparmor.d/disable/{shlex.quote(prof_name)}\n"
                    f"apparmor_parser -R {shlex.quote(act.target_path)}"
                )
            else:
                cmd = (
                    f"rm -f /etc/apparmor.d/disable/{shlex.quote(prof_name)}\n"
                    f"apparmor_parser -r {shlex.quote(act.target_path)}"
                )
            blocks.append(f"{header}\n{cmd}")
        elif act.kind == "set_force_complain_symlink":
            q, qp = shlex.quote(Path(act.target_path).name), shlex.quote(act.target_path)
            cmd = (
                f"ln -sf ../{q} /etc/apparmor.d/force-complain/{q}\napparmor_parser -r -C {qp}"
                if act.enabled
                else f"rm -f /etc/apparmor.d/force-complain/{q}\napparmor_parser -r {qp}"
            )
            blocks.append(f"{header}\n{cmd}")
        elif act.kind == "reload_apparmor":
            blocks.append(f"{header}\napparmor_parser -r {shlex.quote(act.target_path)}")
        elif act.kind == "unload_apparmor":
            blocks.append(f"{header}\napparmor_parser -R {shlex.quote(act.target_path)}")
        elif act.kind in ("ufw_cmd", "service_cmd", "pacman_install"):
            cmd_str = " ".join(shlex.quote(a) for a in act.argv)
            blocks.append(f"{header}\n{cmd_str}")
        elif act.kind == "firewalld_cmd":
            blocks.append(f"{header}\n" + "\n".join(_firewalld_lines(act.argv)))
        elif act.kind == "audit_log_group":
            from blocker.backends.audit_log import audit_shell_lines

            blocks.append(f"{header}\n" + "\n".join(audit_shell_lines(act.argv[0])))
        elif act.kind == "network_monitor":
            blocks.append(f"{header}\n{_monitor_line(act)}")
        elif act.kind == "selinux_confine":
            from blocker.backends.selinux import shell_lines

            blocks.append(f"{header}\n" + "\n".join(shell_lines(act)))
        elif act.kind == "audit_retention":
            from blocker.backends.audit_log import retention_shell_lines

            blocks.append(f"{header}\n" + "\n".join(retention_shell_lines(*act.argv)))

    return "\n\n".join(blocks)


class ChangeQueue:
    """Changes to system files staged for review, then applied as one helper transaction."""

    def __init__(self, db: HistoryDB | None = None) -> None:
        self.db = db or HistoryDB()
        self._actions: list[PrivilegedAction] = []
        self._listeners: list[Callable[[], None]] = []
        self.last_result: HelperResult | None = None  # the helper's answer to the last apply

    @property
    def actions(self) -> list[PrivilegedAction]:
        return list(self._actions)

    def __len__(self) -> int:
        return len(self._actions)

    def subscribe(self, callback: Callable[[], None]) -> None:
        self._listeners.append(callback)

    def _notify(self) -> None:
        for cb in self._listeners:
            cb()

    def clear(self) -> None:
        self._actions.clear()
        self._notify()

    def remove_at(self, idx: int) -> None:
        if 0 <= idx < len(self._actions):
            self._actions.pop(idx)
            self._notify()

    def stage(self, action: PrivilegedAction) -> None:
        """Add or coalesce a privileged action."""
        coalesce_kinds = (
            "write_file",
            "delete_file",
            "set_disable_symlink",
            "set_force_complain_symlink",
            "reload_apparmor",
            "unload_apparmor",
        )
        if action.kind in coalesce_kinds:
            for i, existing in enumerate(self._actions):
                if existing.kind == action.kind and existing.target_path == action.target_path:
                    if action.kind == "write_file" and existing.old_content and not action.old_content:
                        action.old_content = existing.old_content
                    self._actions[i] = action
                    self._notify()
                    return
        self._actions.append(action)
        self._notify()

    def format_diff_preview(self) -> str:
        """Render unified diffs and CLI commands for all queued actions."""
        return format_actions_diff(self._actions)

    def export_shell_script(self) -> str:
        """Export queued actions as an auditable standalone root shell script."""
        lines: list[str] = [
            "#!/usr/bin/env bash",
            "set -euo pipefail",
            "# Generated by Blocker — run with sudo to apply changes manually",
            "",
        ]
        for act in self._actions:
            lines.append(f"# {act.description}")
            if act.kind == "write_file":
                lines.append(f"mkdir -p {shlex.quote(str(Path(act.target_path).parent))}")
                delim = "BLOCKER_EOF"
                suffix = 1
                while delim in act.new_content:
                    delim = f"BLOCKER_EOF_{suffix}"
                    suffix += 1
                lines.append(f"cat <<'{delim}' > {shlex.quote(act.target_path)}")
                lines.append(act.new_content.rstrip("\n"))
                lines.append(delim)
            elif act.kind == "delete_file":
                lines.append(f"rm -f {shlex.quote(act.target_path)}")
            elif act.kind == "set_disable_symlink":
                prof_name = Path(act.target_path).name
                q_prof = shlex.quote(prof_name)
                if act.enabled:
                    lines.append(f"ln -sf ../{q_prof} /etc/apparmor.d/disable/{q_prof}")
                    if not act.keep_loaded:
                        lines.append(f"apparmor_parser -R {shlex.quote(act.target_path)} || true")
                else:
                    lines.append(f"rm -f /etc/apparmor.d/disable/{q_prof}")
                    lines.append(f"apparmor_parser -r {shlex.quote(act.target_path)}")
            elif act.kind == "set_force_complain_symlink":
                q_prof = shlex.quote(Path(act.target_path).name)
                if act.enabled:
                    lines.append(f"ln -sf ../{q_prof} /etc/apparmor.d/force-complain/{q_prof}")
                    lines.append(f"apparmor_parser -r -C {shlex.quote(act.target_path)}")
                else:
                    lines.append(f"rm -f /etc/apparmor.d/force-complain/{q_prof}")
                    lines.append(f"apparmor_parser -r {shlex.quote(act.target_path)}")
            elif act.kind == "reload_apparmor":
                lines.append(f"apparmor_parser -r {shlex.quote(act.target_path)}")
            elif act.kind == "unload_apparmor":
                lines.append(f"apparmor_parser -R {shlex.quote(act.target_path)} || true")
            elif act.kind in ("ufw_cmd", "service_cmd", "pacman_install"):
                lines.append(" ".join(shlex.quote(a) for a in act.argv))
            elif act.kind == "firewalld_cmd":
                lines.extend(_firewalld_lines(act.argv))
            elif act.kind == "audit_log_group":
                from blocker.backends.audit_log import audit_shell_lines

                lines.extend(audit_shell_lines(act.argv[0]))
            elif act.kind == "network_monitor":
                lines.append(_monitor_line(act))
            elif act.kind == "selinux_confine":
                from blocker.backends.selinux import shell_lines

                lines.extend(shell_lines(act))
            elif act.kind == "audit_retention":
                from blocker.backends.audit_log import retention_shell_lines

                lines.extend(retention_shell_lines(*act.argv))
            lines.append("")
        return "\n".join(lines)

    def execute_pkexec_actions(
        self,
        actions: list[PrivilegedAction] | None = None,
    ) -> tuple[bool, str, list[dict], list[tuple[PrivilegedAction, PrivilegedAction | None]]]:
        """Run queued actions via pkexec without mutating queue state (safe to call from a QThread)."""
        batch = list(self._actions if actions is None else actions)
        if not batch:
            return True, "Nothing to apply.", [], []

        paired = build_inverse_privileged_actions(batch)
        payload = {"actions": [dataclasses.asdict(a) for a in batch]}

        # Package installs (e.g. apparmor.d + post-install profile compilation) need a generous timeout
        has_pkg_install = any(a.kind == "pacman_install" for a in batch)
        res = run_helper(payload, timeout=600 if has_pkg_install else 180)
        self.last_result = res
        if not res.ok:
            return False, res.message, res.results, []  # run_helper already says whether it rolled back
        for _act, meta in paired:
            meta["txid"] = res.txid
        return True, res.message, res.results, paired

    def commit_applied_batch(
        self,
        paired: list[tuple[PrivilegedAction, PrivilegedAction | None]],
    ) -> None:
        """Record a completed privileged batch in SQLite and clear the queue (call on main thread)."""
        if paired:
            self.db.record_privileged_batch(paired)
        self.clear()

    def apply_via_pkexec(self) -> tuple[bool, str, list[dict]]:
        """Execute all queued actions synchronously in a single Polkit authentication prompt."""
        ok, msg, results, paired = self.execute_pkexec_actions()
        if ok and paired:
            self.commit_applied_batch(paired)
        return ok, msg, results
