#!/usr/bin/env python3
"""Minimal, strict privileged helper invoked via pkexec to apply AppArmor and UFW changes."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

APPARMOR_ROOT = Path("/etc/apparmor.d").resolve()
AA_INSTALL_FLAGS_FILE = Path("/etc/apparmor/flags.d/99-blocker.conf")
DISABLE_DIR = APPARMOR_ROOT / "disable"
BACKUP_DIR = APPARMOR_ROOT / ".blocker-backups"

ALLOWED_UFW_SUBCOMMANDS = {
    "allow",
    "deny",
    "reject",
    "limit",
    "delete",
    "default",
    "enable",
    "disable",
    "reload",
    "logging",
    "--force",
}
ALLOWED_SERVICES = {"ufw", "apparmor"}
ALLOWED_SERVICE_VERBS = {"start", "stop", "restart", "reload", "enable", "disable"}
ALLOWED_PACMAN_PACKAGES = {"apparmor.d", "apparmor.d-git"}


def _assert_inside_apparmor(raw_path: str) -> Path:
    if not raw_path:
        raise ValueError("Empty target path")
    p = Path(raw_path)
    # Allowlist Blocker's own aa-install flags override file so pacman hooks keep user mode choices
    if raw_path == str(AA_INSTALL_FLAGS_FILE):
        etc_aa = Path("/etc/apparmor").resolve()
        return etc_aa / "flags.d" / "99-blocker.conf"
    resolved_parent = p.parent.resolve()
    try:
        resolved_parent.relative_to(APPARMOR_ROOT)
    except ValueError as exc:
        raise ValueError(f"Path outside /etc/apparmor.d refused: {raw_path}") from exc
    if "/" in p.name or p.name in ("", ".", ".."):
        raise ValueError(f"Invalid filename: {raw_path}")
    return resolved_parent / p.name


def _backup_if_exists(path: Path) -> None:
    if not path.exists() or path.is_symlink():
        return
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    try:
        rel_safe = str(path.relative_to(APPARMOR_ROOT)).replace("/", "__")
    except ValueError:
        rel_safe = path.name
    shutil.copy2(path, BACKUP_DIR / f"{ts}_{rel_safe}")


def _run_checked(argv: list[str]) -> tuple[bool, str]:
    res = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
    out = "\n".join(x for x in (res.stdout.strip(), res.stderr.strip()) if x)
    return res.returncode == 0, out


def execute_action(act: dict) -> tuple[bool, str]:
    kind = act.get("kind", "")
    desc = act.get("description", kind)

    if kind == "write_file":
        target = _assert_inside_apparmor(act.get("target_path", ""))
        content = act.get("new_content", "")
        target.parent.mkdir(parents=True, exist_ok=True)
        _backup_if_exists(target)
        tmp = target.with_name(f".{target.name}.blocker-tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.chmod(0o644)
        tmp.replace(target)
        return True, f"Wrote {target}"

    if kind == "delete_file":
        target = _assert_inside_apparmor(act.get("target_path", ""))
        if target.exists():
            _backup_if_exists(target)
            target.unlink()
            return True, f"Removed {target}"
        return True, f"Already absent: {target}"

    if kind == "set_disable_symlink":
        prof_path = _assert_inside_apparmor(act.get("target_path", ""))
        disable_flag = bool(act.get("enabled", False))
        DISABLE_DIR.mkdir(parents=True, exist_ok=True)
        link_path = DISABLE_DIR / prof_path.name
        aa_parser = shutil.which("apparmor_parser") or "/usr/bin/apparmor_parser"

        if disable_flag:
            if not link_path.exists() and not link_path.is_symlink():
                link_path.symlink_to(f"../{prof_path.name}")
            ok, msg = _run_checked([aa_parser, "-R", str(prof_path)])
            return True, f"Disabled {prof_path.name}" + (f" ({msg})" if msg and not ok else "")
        if link_path.is_symlink() or link_path.exists():
            link_path.unlink()
        ok, msg = _run_checked([aa_parser, "-r", str(prof_path)])
        return ok, msg or f"Enabled and loaded {prof_path.name}"

    if kind == "reload_apparmor":
        prof_path = _assert_inside_apparmor(act.get("target_path", ""))
        aa_parser = shutil.which("apparmor_parser") or "/usr/bin/apparmor_parser"
        return _run_checked([aa_parser, "-r", str(prof_path)])

    if kind == "unload_apparmor":
        prof_path = _assert_inside_apparmor(act.get("target_path", ""))
        aa_parser = shutil.which("apparmor_parser") or "/usr/bin/apparmor_parser"
        ok, msg = _run_checked([aa_parser, "-R", str(prof_path)])
        return True, msg or f"Unloaded {prof_path.name}"

    if kind == "ufw_cmd":
        argv = list(act.get("argv", []))
        if len(argv) < 2 or argv[0] != "ufw":
            raise ValueError(f"Invalid ufw argv: {argv}")
        if argv[1] not in ALLOWED_UFW_SUBCOMMANDS:
            raise ValueError(f"Disallowed ufw subcommand: {argv[1]}")
        ufw_bin = shutil.which("ufw") or "/usr/bin/ufw"
        cmd = [ufw_bin]
        if argv[1] in ("enable", "delete") and "--force" not in argv:
            cmd.append("--force")
        cmd.extend(argv[1:])
        return _run_checked(cmd)

    if kind == "service_cmd":
        argv = list(act.get("argv", []))
        if len(argv) != 3 or argv[0] != "systemctl":
            raise ValueError(f"Invalid service argv: {argv}")
        verb, svc = argv[1], argv[2]
        if verb not in ALLOWED_SERVICE_VERBS or svc not in ALLOWED_SERVICES:
            raise ValueError(f"Disallowed service action: {argv}")
        systemctl_bin = shutil.which("systemctl") or "/usr/bin/systemctl"
        return _run_checked([systemctl_bin, verb, svc])

    if kind == "pacman_install":
        argv = list(act.get("argv", []))
        if len(argv) < 2 or argv[0] != "pacman":
            raise ValueError(f"Invalid pacman argv: {argv}")
        pkgs = [x for x in argv[1:] if not x.startswith("-")]
        if not pkgs or any(p not in ALLOWED_PACMAN_PACKAGES for p in pkgs):
            raise ValueError(f"Disallowed package in pacman_install: {pkgs}")
        pacman_bin = shutil.which("pacman") or "/usr/bin/pacman"
        return _run_checked([pacman_bin, "-S", "--noconfirm", "--needed", *pkgs])

    raise ValueError(f"Unknown action kind: {kind} ({desc})")


def main() -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        print(json.dumps({"ok": False, "results": [], "error": "Empty plan received on stdin"}))
        return 1

    try:
        plan = json.loads(raw)
        actions = plan.get("actions", [])
    except json.JSONDecodeError as exc:
        print(json.dumps({"ok": False, "results": [], "error": f"Invalid JSON plan: {exc}"}))
        return 1

    results: list[dict] = []
    all_ok = True

    for act in actions:
        desc = act.get("description", act.get("kind", "action"))
        try:
            ok, msg = execute_action(act)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            ok, msg = False, str(exc)

        results.append({"description": desc, "ok": ok, "message": msg})
        if not ok:
            all_ok = False
            break

    print(json.dumps({"ok": all_ok, "results": results}))
    return 0 if all_ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
