"""Which Polkit action each privileged change needs, decided by the root side from the change itself.

Kinds of change have an action each, so an administrator can grant one and not another. A change
that can only make the machine stricter needs `tighten` instead: another blocked path, a profile
from Complain to Enforce, one more denied port. Anything not recognised as stricter isn't.
"""

from __future__ import annotations

import re
from pathlib import Path

from blocker.helper import privileged_apply as pa
from blocker.helper import selinux_module as sm

PREFIX = "com.performativenonsense.blocker."
TIGHTEN, MODES, RULES, PROFILES = "tighten", "profile-modes", "profile-rules", "profiles"
FIREWALL, AUDIT, SERVICES, ROLLBACK = "firewall", "audit-log", "services", "rollback"
MONITOR = "monitor"
SEVERAL = "apply"  # one question for a plan with several kinds of change

_MODE_ORDER = {"unconfined": 0, "complain": 1, "enforce": 2}
_KIND_ACTIONS = {
    "ufw_cmd": FIREWALL,
    "firewalld_cmd": FIREWALL,
    "audit_log_group": AUDIT,
    "audit_retention": AUDIT,
    "service_cmd": SERVICES,
    "network_monitor": MONITOR,
    "set_disable_symlink": MODES,
    "set_force_complain_symlink": MODES,
    "reload_apparmor": MODES,
    "unload_apparmor": MODES,
    "selinux_confine": RULES,
}


def _is_deny_rule(line: str) -> bool:
    """One whole `deny` rule on one line, with nothing after its comma."""
    if not re.match(r"^(audit\s+)?deny\s+\S", line) or "#" in line or '"' in line:
        return False
    depth = 0
    for i, ch in enumerate(line):
        depth += {"{": 1, "[": 1, "(": 1, "}": -1, "]": -1, ")": -1}.get(ch, 0)
        if depth < 0:
            return False
        if ch == "," and depth == 0:
            return i == len(line) - 1
    return False


def _is_comment(line: str) -> bool:
    return not line or (line.startswith("#") and not re.match(r"^#\s*include\b", line))


def _added_only(old: str, new: str) -> list[str] | None:
    """The lines `new` adds to `old`, or None when it also removes or reorders any that count."""
    before = [ln.strip() for ln in old.splitlines() if not _is_comment(ln.strip())]
    added, i = [], 0
    for line in (ln.strip() for ln in new.splitlines()):
        if _is_comment(line):
            continue
        if i < len(before) and line == before[i]:
            i += 1
        else:
            added.append(line)
    return added if i == len(before) else None


def _modes(text: str) -> dict[str, str] | None:
    """aa-install's flags file: `<profile> <mode>` lines. None when a line is anything else."""
    out = {}
    for line in (ln.strip() for ln in text.splitlines()):
        if _is_comment(line):
            continue
        parts = line.split()
        if len(parts) != 2 or parts[1] not in _MODE_ORDER or parts[0] in out:
            return None
        out[parts[0]] = parts[1]
    return out


def _stricter_modes(old: str, new: str) -> bool:
    before, after = _modes(old), _modes(new)
    if before is None or after is None or set(before) - set(after):
        return False
    return all(_MODE_ORDER[m] >= _MODE_ORDER[before.get(p, "enforce")] for p, m in after.items())


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ""


def _tightens(act: dict) -> bool:
    kind = act.get("kind")
    if kind in ("set_disable_symlink", "set_force_complain_symlink"):
        return act.get("enabled") is False  # turn a profile back on, or stop forcing Complain
    if kind == "write_file":
        path = pa._assert_inside_apparmor(str(act.get("target_path", "")))
        old, new = _read(path), str(act.get("new_content", ""))
        if path == pa._assert_inside_apparmor(str(pa.AA_INSTALL_FLAGS_FILE)):
            return _stricter_modes(old, new)
        if path.parent == pa.APPARMOR_ROOT.resolve() / "local":
            added = _added_only(old, new)
            return added is not None and all(_is_deny_rule(ln) for ln in added)
        return False
    argv = [str(a) for a in act.get("argv", [])]
    if kind == "selinux_confine":
        new, old = sm.parse(act["target_path"], argv), sm.read_state(sm.state_file(act["target_path"]))
        if new is None or old is None:
            return new is not None
        dropped = set(old["limits"]) - set(new["limits"]) or {p["path"] for p in old["programs"]} - set(new["programs"])
        return not dropped and (new["mode"], old["mode"]) != (sm.LOG, sm.ENFORCE)
    if kind == "ufw_cmd":
        return (len(argv) >= 3 and argv[1] in ("deny", "reject")) or argv in (
            ["ufw", "enable"],
            ["ufw", "--force", "enable"],
        )
    if kind == "firewalld_cmd":
        return any(a.startswith(("--remove-port=", "--remove-service=")) for a in argv)
    return False


def _needs(act: dict) -> str:
    if _tightens(act):
        return TIGHTEN
    kind = str(act.get("kind"))
    if kind in ("write_file", "delete_file"):
        path = pa._assert_inside_apparmor(str(act.get("target_path", "")))
        if path == pa._assert_inside_apparmor(str(pa.AA_INSTALL_FLAGS_FILE)):
            return MODES
        return RULES if path.parent == pa.APPARMOR_ROOT.resolve() / "local" else PROFILES
    if kind not in _KIND_ACTIONS:
        raise ValueError(f"The service doesn't do this: {kind}")
    return _KIND_ACTIONS[kind]


def needed(actions: list[dict]) -> set[str]:
    """The Polkit actions (without their prefix) this plan needs. Raises ValueError for a bad plan.

    A reload of a profile the plan also tightens comes with that change.
    """
    for act in actions:
        pa.validate_action(act)
    need = {(_needs(a), a.get("kind") == "reload_apparmor") for a in actions}
    kinds = {n for n, reload in need if not reload}
    if any(reload for _n, reload in need) and (not kinds or _reloads_others(actions)):
        kinds.add(MODES)
    return kinds


def _reloads_others(actions: list[dict]) -> bool:
    changed = {Path(str(a.get("target_path", ""))).name for a in actions if a.get("kind") != "reload_apparmor"}
    return any(
        Path(str(a.get("target_path", ""))).name not in changed for a in actions if a.get("kind") == "reload_apparmor"
    )


def to_ask(missing: set[str]) -> str:
    """The one action to ask about when these aren't granted yet: a password for more covers `tighten`."""
    rest = missing - {TIGHTEN} or missing
    return next(iter(rest)) if len(rest) == 1 else SEVERAL


def describe(actions: list[dict]) -> str:
    """What the password prompt says. Written from the change itself: the caller's own words could lie."""
    lines = []
    for act in actions:
        name = Path(str(act.get("target_path", ""))).name
        argv = " ".join(str(a) for a in act.get("argv", []))
        on = bool(act.get("enabled"))
        lines.append(
            {
                "write_file": f"change {name}",
                "delete_file": f"delete {name}",
                "set_disable_symlink": f"{'turn off' if on else 'turn on'} the AppArmor profile {name}",
                "set_force_complain_symlink": f"{'only log' if on else 'enforce'} the AppArmor profile {name}",
                "reload_apparmor": f"reload the AppArmor profile {name}",
                "unload_apparmor": f"unload the AppArmor profile {name}",
                "audit_log_group": f"let {argv} read the audit log",
                "network_monitor": f"{'keep' if on else 'stop keeping'} the network monitor on",
                "audit_retention": "change how much log auditd keeps",
                "selinux_confine": f"change what SELinux lets {name} do",
            }.get(str(act.get("kind")), argv)
        )
    lines = [re.sub(r"[^\x20-\x7e]", "?", ln)[:90] for ln in dict.fromkeys(lines)]
    more = f" and {len(lines) - 3} more" if len(lines) > 3 else ""
    return "Blocker wants to " + "; ".join(lines[:3]) + more + "."
