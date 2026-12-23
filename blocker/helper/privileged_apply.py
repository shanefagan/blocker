#!/usr/bin/python3 -I
"""Minimal, strict privileged helper invoked via pkexec to apply AppArmor, SELinux, UFW and firewalld changes.

Every plan runs as one transaction:

1. every action is validated (paths, verbs, packages) and staged AppArmor files are compiled
   with `apparmor_parser -Q -K` before anything on disk changes;
2. pre-images of every file and service the plan touches are stored in a root-owned
   transaction directory under /var/lib/blocker/transactions/<txid>/;
3. actions run in order; if one fails, every pre-image is restored and profiles are reloaded;
4. the transaction is logged to the systemd journal with the caller's UID.

Rollback is requested by transaction ID only, so the restore data never comes from the
unprivileged caller (or from the user-writable history database).
"""

from __future__ import annotations

import contextlib
import fcntl
import grp
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

APPARMOR_ROOT = Path("/etc/apparmor.d")
AA_INSTALL_FLAGS_FILE = Path("/etc/apparmor/flags.d/99-blocker.conf")
XDG_TUNABLE_FILE = APPARMOR_ROOT / "tunables" / "xdg-user-dirs.d" / "blocker"
DISABLE_DIR = APPARMOR_ROOT / "disable"
FORCE_COMPLAIN_DIR = APPARMOR_ROOT / "force-complain"
AA_ENABLED_PARAM = Path("/sys/module/apparmor/parameters/enabled")
AA_PROFILES_LIST = Path("/sys/kernel/security/apparmor/profiles")
# Top-level profiles only: a line starting in column 0 with `profile NAME` or an absolute path
_TOP_PROFILE_RE = re.compile(r'^(?:profile\s+("[^"\n]+"|\S+)|(/[^\s{]+))[^\n]*\{', re.MULTILINE)
LINK_KINDS = ("set_disable_symlink", "set_force_complain_symlink")
AA_KINDS = {"write_file", "delete_file", *LINK_KINDS, "reload_apparmor", "unload_apparmor"}
STAGING_DIRNAME = ".blocker-staging"
PROTECTED_APPARMOR_SUBDIRS = {"abstractions", "tunables", "abi", "cache", ".blocker-backups", STAGING_DIRNAME}
STATE_DIR = Path("/var/lib/blocker")
KEEP_TRANSACTIONS = 200
UFW_STATE_FILES = (
    Path("/etc/ufw/user.rules"),
    Path("/etc/ufw/user6.rules"),
    Path("/etc/default/ufw"),
    Path("/etc/ufw/ufw.conf"),
)
# auditd's log_group: which group may read /var/log/audit (where AppArmor logs while auditd runs)
AUDITD_CONF = Path("/etc/audit/auditd.conf")
AUDIT_DIR = Path("/var/log/audit")
AUDIT_LOG_GROUPS = ("root", "wheel", "sudo", "adm")
# The audit package's tmpfiles rule (`z /var/log/audit 700 root root`) makes the folder root-only at
# every boot and whenever systemd-tmpfiles runs. A `z` line for the same path in a file that sorts
# after audit.conf runs after it, so this one keeps the folder readable by log_group.
AUDIT_TMPFILES = Path("/etc/tmpfiles.d/zz-blocker-audit-log.conf")
_AUDIT_FILE_RE = re.compile(r"^audit\.log(?:\.\d{1,3})?\Z")
_LOG_GROUP_RE = re.compile(r"^[ \t]*log_group[ \t]*=.*$", re.MULTILINE)
AUDIT_MAX_FILE_MB = (8, 1024)  # audit_retention: size of each log file, MB
AUDIT_NUM_LOGS = (2, 99)  # audit_retention: how many files auditd keeps
FIREWALLD_ZONES_DIR = Path("/etc/firewalld/zones")
FIREWALLD_ZONE_RE = re.compile(r"^[A-Za-z0-9_+-]{1,17}\Z")
FIREWALLD_ITEM_RE = re.compile(
    r"^--(add|remove)-(?:service=[A-Za-z0-9_.+-]{1,64}|port=(\d{1,5})(?:-(\d{1,5}))?/(?:tcp|udp|sctp|dccp))\Z"
)
JOURNAL_SOCKET = "/run/systemd/journal/socket"
MESSAGE_ID_APPLIED = "6f2b1c0e9d3a4c52a8e1f0b7c4d95a11"
MESSAGE_ID_ROLLED_BACK = "a4d8e2f61b7c4e3d9f0a5b6c7d8e9f20"
TXID_RE = re.compile(r"^\d{8}T\d{6}-[0-9a-f]{8}\Z")

ALLOWED_UFW_VERBS = {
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
    "route",
}
ALLOWED_SERVICES = {"ufw", "apparmor"}
ALLOWED_SERVICE_VERBS = {"start", "stop", "restart", "reload", "enable", "disable"}
ALLOWED_PACMAN_PACKAGES = {"apparmor.d", "apparmor.d-git"}
SELINUX_STORE = Path("/var/lib/blocker/selinux")  # selinux_confine: one file per app (selinux_module.py)
NETMON_UNIT = "blocker-netmon.service"  # network_monitor: on at every boot, or off
UNFINISHED = ("partial", "pending")  # transaction states a rollback may still have to finish
NOT_LOADED_MARKERS = ("does not exist", "doesn't exist", "not found", "No such file")


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------
def _assert_inside_apparmor(raw_path: str, *, allow_protected_subdirs: bool = False) -> Path:
    if not raw_path or "\x00" in raw_path:
        raise ValueError("Empty or invalid target path")
    p = Path(raw_path)
    # Exact allowlisted files outside the normal policy tree
    if raw_path == str(AA_INSTALL_FLAGS_FILE):
        return Path("/etc/apparmor").resolve() / "flags.d" / "99-blocker.conf"
    if raw_path == str(XDG_TUNABLE_FILE):
        return APPARMOR_ROOT.resolve() / "tunables" / "xdg-user-dirs.d" / "blocker"
    resolved_parent = p.parent.resolve()
    try:
        rel_parent = resolved_parent.relative_to(APPARMOR_ROOT.resolve())
    except ValueError as exc:
        raise ValueError(f"Path outside /etc/apparmor.d refused: {raw_path}") from exc
    if "/" in p.name or p.name in ("", ".", ".."):
        raise ValueError(f"Invalid filename: {raw_path}")
    if not allow_protected_subdirs and rel_parent.parts and rel_parent.parts[0] in PROTECTED_APPARMOR_SUBDIRS:
        raise ValueError(f"Refusing to modify protected AppArmor directory '{rel_parent.parts[0]}': {raw_path}")
    return resolved_parent / p.name


def _clean_argv(argv: object) -> list[str]:
    if not isinstance(argv, list) or any(not isinstance(x, str) or "\x00" in x or "\n" in x or "\r" in x for x in argv):
        raise ValueError("Control characters (or non-string items) refused in argv")
    return list(argv)


def validate_action(act: dict) -> None:
    """Raise ValueError if an action is malformed or outside the helper's allowlists."""
    if not isinstance(act, dict) or not isinstance(act.get("kind"), str):
        raise ValueError("Not an action")
    kind = act["kind"]
    if not isinstance(act.get("description", ""), str):
        raise ValueError("description must be text")
    _clean_argv(act.get("argv", []))
    if kind in AA_KINDS:
        target = act.get("target_path")
        if not isinstance(target, str) or not target.startswith("/"):
            raise ValueError("target_path must be a full path")
        _assert_inside_apparmor(target)
        if kind == "write_file" and not isinstance(act.get("new_content", ""), str):
            raise ValueError("new_content must be text")
        if kind in LINK_KINDS and not isinstance(act.get("enabled", False), bool):
            raise ValueError(f"{kind} needs enabled: true or false")
    elif kind == "ufw_cmd":
        argv = _clean_argv(act.get("argv", []))
        if len(argv) < 2 or argv[0] != "ufw":
            raise ValueError(f"Invalid ufw argv: {argv}")
        verb_idx = 2 if argv[1] == "--force" else 1
        if len(argv) <= verb_idx or argv[verb_idx] not in ALLOWED_UFW_VERBS:
            raise ValueError(f"Disallowed ufw subcommand in argv: {argv}")
    elif kind == "firewalld_cmd":
        _firewalld_zone(_clean_argv(act.get("argv", [])))
    elif kind == "audit_log_group":
        _audit_group(act)
    elif kind == "audit_retention":
        _audit_retention(act)
    elif kind == "network_monitor":
        if not isinstance(act.get("enabled"), bool):
            raise ValueError("network_monitor needs enabled: true or false")
    elif kind == "selinux_confine":
        _selinux().parse(act.get("target_path"), act.get("argv"))
    elif kind == "service_cmd":
        argv = _clean_argv(act.get("argv", []))
        if len(argv) != 3 or argv[0] != "systemctl":
            raise ValueError(f"Invalid service argv: {argv}")
        if argv[1] not in ALLOWED_SERVICE_VERBS or argv[2] not in ALLOWED_SERVICES:
            raise ValueError(f"Disallowed service action: {argv}")
    elif kind == "pacman_install":
        argv = _clean_argv(act.get("argv", []))
        if len(argv) < 2 or argv[0] != "pacman":
            raise ValueError(f"Invalid pacman argv: {argv}")
        pkgs = [x for x in argv[1:] if not x.startswith("-")]
        if not pkgs or any(p not in ALLOWED_PACMAN_PACKAGES for p in pkgs):
            raise ValueError(f"Disallowed package in pacman_install: {pkgs}")
    else:
        raise ValueError(f"Unknown action kind: {kind}")


def _selinux():
    """The SELinux part, a module of the installed package (root's Python never looks in your home)."""
    from blocker.helper import selinux_module

    return selinux_module


def _firewalld_zone(argv: list[str]) -> str:
    """Validate `firewall-cmd --permanent --zone=Z --add|remove-port|service=...`; return the zone."""
    if len(argv) != 4 or argv[0] != "firewall-cmd" or argv[1] != "--permanent" or not argv[2].startswith("--zone="):
        raise ValueError(f"Invalid firewall-cmd argv: {argv}")
    zone = argv[2].removeprefix("--zone=")
    m = FIREWALLD_ITEM_RE.match(argv[3])
    if not FIREWALLD_ZONE_RE.match(zone) or not m:
        raise ValueError(f"Disallowed firewall-cmd argv: {argv}")
    if m.group(2) is not None:
        lo, hi = int(m.group(2)), int(m.group(3) or m.group(2))
        if not 1 <= lo <= hi <= 65535:
            raise ValueError(f"Port out of range in firewall-cmd argv: {argv}")
    return zone


def _audit_group(act: dict) -> str:
    """Validate an audit_log_group action (argv = [group]); return the group."""
    argv = _clean_argv(act.get("argv", []))
    if len(argv) != 1 or argv[0] not in AUDIT_LOG_GROUPS:
        raise ValueError(f"auditd log_group must be one of {', '.join(AUDIT_LOG_GROUPS)}: {argv}")
    try:
        grp.getgrnam(argv[0])
    except KeyError as exc:
        raise ValueError(f"No group named {argv[0]!r} on this system") from exc
    return argv[0]


def _audit_retention(act: dict) -> tuple[int, int]:
    """Validate an audit_retention action (argv = [MB per file, number of files])."""
    argv = _clean_argv(act.get("argv", []))
    if len(argv) != 2 or not all(a.isdigit() for a in argv):
        raise ValueError(f"audit_retention needs [MB per file, number of files]: {argv}")
    size, count = int(argv[0]), int(argv[1])
    if not AUDIT_MAX_FILE_MB[0] <= size <= AUDIT_MAX_FILE_MB[1] or not AUDIT_NUM_LOGS[0] <= count <= AUDIT_NUM_LOGS[1]:
        raise ValueError(
            f"audit_retention: {AUDIT_MAX_FILE_MB[0]}-{AUDIT_MAX_FILE_MB[1]} MB per file and "
            f"{AUDIT_NUM_LOGS[0]}-{AUDIT_NUM_LOGS[1]} files: {argv}"
        )
    return size, count


def set_conf_value(text: str, key: str, value: str) -> str:
    """auditd.conf text with `key = value` (replacing the setting, or added at the end)."""
    pattern = re.compile(rf"^[ \t]*{re.escape(key)}[ \t]*=.*$", re.MULTILINE)
    line = f"{key} = {value}"
    if pattern.search(text):
        return pattern.sub(line, text, count=1)
    return text + ("" if not text or text.endswith("\n") else "\n") + line + "\n"


def set_log_group_text(text: str, group: str) -> str:
    """auditd.conf text with `log_group = group` (replacing the setting, or added at the end)."""
    return set_conf_value(text, "log_group", group)


def log_group_in(text: str) -> str:
    m = _LOG_GROUP_RE.search(text)
    return m.group(0).split("=", 1)[1].strip() if m else "root"


def _set_owner_mode(path: Path, gid: int, mode: int) -> None:
    """chown root:gid + chmod without following a symlink planted in the log directory."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        os.fchown(fd, 0, gid)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def apply_audit_log_group(group: str) -> str:
    """Give `group` read access to auditd's current logs. auditd reads log_group only when it
    starts, so the files it creates when it rotates follow from its next start (normally the next
    boot). Blocker never restarts or signals auditd: on some systems a restarted auditd cannot set
    the kernel's audit flag and exits, leaving the machine without its audit daemon."""
    gid = grp.getgrnam(group).gr_gid
    if AUDIT_DIR.is_dir() and not AUDIT_DIR.is_symlink():
        _set_owner_mode(AUDIT_DIR, gid, 0o750 if gid else 0o700)
        for f in AUDIT_DIR.iterdir():
            if _AUDIT_FILE_RE.match(f.name) and f.is_file() and not f.is_symlink():
                _set_owner_mode(f, gid, 0o640 if gid else 0o600)
    return "the current log files follow now; files auditd rotates follow from its next start (your next boot)"


def audit_tmpfiles_text(group: str) -> str | None:
    """Blocker's tmpfiles.d file for the audit log folder (None for root: no file needed)."""
    if group == "root":
        return None
    return (
        "# Managed by Blocker: keeps auditd's log folder readable by auditd.conf's log_group.\n"
        "# The audit package's tmpfiles rule makes it root-only (700) at boot and whenever\n"
        "# systemd-tmpfiles runs; this file sorts after that one, so its line runs last.\n"
        f"z {AUDIT_DIR} 0750 root {group} - -\n"
    )


def write_audit_tmpfiles(group: str) -> None:
    """Write (or, for root, remove) Blocker's tmpfiles.d line for the audit log folder."""
    text = audit_tmpfiles_text(group)
    if text is None:
        if AUDIT_TMPFILES.is_symlink() or AUDIT_TMPFILES.exists():
            AUDIT_TMPFILES.unlink()
        return
    AUDIT_TMPFILES.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    _atomic_write_nofollow(AUDIT_TMPFILES, text, 0o644)


def _tool(name: str) -> str:
    found = shutil.which(name, path=SAFE_PATH)
    if not found:
        raise FileNotFoundError(f"{name} not found")
    return found


def _run_checked(argv: list[str], *, timeout: int = 30) -> tuple[bool, str]:
    res = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    out = "\n".join(x for x in (res.stdout.strip(), res.stderr.strip()) if x)
    return res.returncode == 0, out


def _top_level_profile(path: Path) -> Path | None:
    """Profile file whose compiled policy depends on `path` (itself, or the base of a local/ file)."""
    root = APPARMOR_ROOT.resolve()
    if path.parent == root:
        return path
    if path.parent == root / "local":
        base = root / path.name
        return base if base.is_file() else None
    return None


def compile_check(actions: list[dict]) -> None:
    """Compile every profile affected by the plan against the staged files (no kernel load)."""
    staged: dict[Path, str | None] = {}
    for act in actions:
        if act.get("kind") == "write_file":
            staged[_assert_inside_apparmor(act["target_path"])] = act.get("new_content", "")
        elif act.get("kind") == "delete_file":
            staged[_assert_inside_apparmor(act["target_path"])] = None
    root = APPARMOR_ROOT.resolve()
    affected = {tp for p in staged if (tp := _top_level_profile(p)) is not None}
    if not affected or not shutil.which("apparmor_parser", path=SAFE_PATH):
        return
    parser = _tool("apparmor_parser")
    with tempfile.TemporaryDirectory(prefix="blocker-apply-") as tmp:
        overlay = Path(tmp)
        for path, content in staged.items():
            if content is None:
                continue
            with contextlib.suppress(ValueError):
                dest = overlay / path.relative_to(root)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")
        for prof in sorted(affected):
            if staged.get(prof, "") is None or not (prof.is_file() or prof in staged):
                continue  # deleted profile: nothing to compile
            src = overlay / prof.relative_to(root)
            if not src.exists():
                src.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(prof, src)
            ok, msg = _run_checked([parser, "-Q", "-K", "-I", str(overlay), "-I", str(root), str(src)])
            if not ok:
                raise ValueError(f"apparmor_parser rejected {prof.name}: {msg}")


# ---------------------------------------------------------------------------
# Transactions
# ---------------------------------------------------------------------------
def _sha256(path: Path) -> str | None:
    if path.is_symlink():
        return "symlink:" + str(path.readlink())
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _atomic_write_nofollow(target: Path, content: str | bytes, mode: int = 0o644) -> None:
    """Write atomically via an O_EXCL|O_NOFOLLOW temp file in a staging dir loaders never read."""
    staging = target.parent / STAGING_DIRNAME if target.parent.resolve() == APPARMOR_ROOT.resolve() else target.parent
    staging.mkdir(mode=0o700, exist_ok=True)
    tmp = staging / f".{target.name}.{secrets.token_hex(4)}.blocker-tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(content.encode("utf-8") if isinstance(content, str) else content)
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


class Transaction:
    def __init__(self, txid: str, uid: str, root: Path | None = None) -> None:
        self.txid = txid
        self.dir = (root or STATE_DIR / "transactions") / txid
        self.manifest: dict = {
            "txid": txid,
            "uid": uid,
            "created_at": time.time(),
            "status": "pending",
            "actions": [],
            "files": {},
            "services": {},
            "reload_profiles": [],
            "irreversible": [],
        }

    @classmethod
    def new(cls, uid: str, root: Path | None = None) -> Transaction:
        txid = time.strftime("%Y%m%dT%H%M%S") + "-" + secrets.token_hex(4)
        tx = cls(txid, uid, root)
        tx.dir.mkdir(parents=True, mode=0o755)
        (tx.dir / "files").mkdir(mode=0o700)
        return tx

    @classmethod
    def load(cls, txid: str, root: Path | None = None) -> Transaction:
        if not TXID_RE.match(txid):
            raise ValueError(f"Invalid transaction id: {txid!r}")
        tx = cls(txid, "", root)
        tx.manifest = json.loads((tx.dir / "manifest.json").read_text(encoding="utf-8"))
        return tx

    def save(self) -> None:
        tmp = self.dir / "manifest.json.tmp"
        tmp.write_text(json.dumps(self.manifest, indent=2), encoding="utf-8")
        tmp.chmod(0o644)
        tmp.replace(self.dir / "manifest.json")

    # -- snapshots ---------------------------------------------------------
    def snapshot_file(self, path: Path) -> None:
        key = str(path)
        if key in self.manifest["files"]:
            return
        entry: dict = {"existed": path.exists() or path.is_symlink(), "symlink": None, "preimage": None}
        if path.is_symlink():
            entry["symlink"] = str(path.readlink())
        elif path.is_file():
            name = f"{len(self.manifest['files']):04d}"
            shutil.copy2(path, self.dir / "files" / name)
            entry["preimage"] = name
            entry["mode"] = path.stat().st_mode & 0o7777
        self.manifest["files"][key] = entry

    def snapshot_service(self, svc: str) -> None:
        if svc in self.manifest["services"]:
            return
        systemctl = _tool("systemctl")
        active = subprocess.run([systemctl, "is-active", "--quiet", svc], check=False).returncode == 0
        enabled = subprocess.run([systemctl, "is-enabled", "--quiet", svc], check=False).returncode == 0
        self.manifest["services"][svc] = {"active": active, "enabled": enabled}

    def note_reload(self, profile: Path) -> None:
        if str(profile) not in self.manifest["reload_profiles"]:
            self.manifest["reload_profiles"].append(str(profile))

    def snapshot_for(self, act: dict) -> None:
        kind = act.get("kind")
        if kind in ("write_file", "delete_file"):
            target = _assert_inside_apparmor(act["target_path"])
            self.snapshot_file(target)
            if (tp := _top_level_profile(target)) is not None:
                self.note_reload(tp)
        elif kind in (*LINK_KINDS, "reload_apparmor", "unload_apparmor"):
            prof = _assert_inside_apparmor(act["target_path"])
            if kind == "set_disable_symlink":
                self.snapshot_file(DISABLE_DIR / prof.name)
            elif kind == "set_force_complain_symlink":
                self.snapshot_file(FORCE_COMPLAIN_DIR / prof.name)
            self.note_reload(prof)
        elif kind == "ufw_cmd":
            for f in UFW_STATE_FILES:
                self.snapshot_file(f)
        elif kind == "firewalld_cmd":
            self.snapshot_file(FIREWALLD_ZONES_DIR / f"{_firewalld_zone(act['argv'])}.xml")
        elif kind in ("audit_log_group", "audit_retention"):
            self.snapshot_file(AUDITD_CONF)
            if kind == "audit_log_group":
                self.snapshot_file(AUDIT_TMPFILES)
        elif kind == "selinux_confine":
            self.snapshot_file(_selinux().state_file(act["target_path"]))
        elif kind == "service_cmd":
            self.snapshot_service(act["argv"][2])
        elif kind == "network_monitor":
            self.snapshot_service(NETMON_UNIT)
        elif kind == "pacman_install":
            self.manifest["irreversible"].append(act.get("description", "package install"))

    def record_post_state(self) -> None:
        for key, entry in self.manifest["files"].items():
            entry["post_sha"] = _sha256(Path(key))

    def drifted_files(self) -> list[str]:
        return [k for k, e in self.manifest["files"].items() if "post_sha" in e and _sha256(Path(k)) != e["post_sha"]]

    # -- restore -----------------------------------------------------------
    def restore(self) -> list[str]:
        errors: list[str] = []
        touched_ufw = touched_firewalld = touched_audit = False
        selinux_files = [p for k in self.manifest["files"] if (p := Path(k)).parent == SELINUX_STORE]
        selinux_before = [s for p in selinux_files if (s := _selinux().read_state(p)) is not None]
        for key, entry in self.manifest["files"].items():
            path = Path(key)
            try:
                if path.is_symlink() or (path.exists() and (not entry["existed"] or entry["symlink"] is not None)):
                    path.unlink()
                if entry["symlink"] is not None:
                    path.symlink_to(entry["symlink"])
                elif entry["preimage"] is not None:
                    data = (self.dir / "files" / entry["preimage"]).read_bytes()
                    _atomic_write_nofollow(path, data, entry.get("mode", 0o644))
                touched_ufw = touched_ufw or path in UFW_STATE_FILES
                touched_firewalld = touched_firewalld or path.parent == FIREWALLD_ZONES_DIR
                touched_audit = touched_audit or path == AUDITD_CONF
            except OSError as exc:
                errors.append(f"{key}: {exc}")
        if touched_audit:
            try:
                apply_audit_log_group(log_group_in(AUDITD_CONF.read_text(encoding="utf-8")))
            except (OSError, KeyError) as exc:
                errors.append(f"auditd log permissions: {exc}")
        if self.manifest["services"]:
            systemctl = _tool("systemctl")
            for svc, state in self.manifest["services"].items():
                for verb in (("enable" if state["enabled"] else "disable"), ("start" if state["active"] else "stop")):
                    ok, msg = _run_checked([systemctl, verb, svc])
                    if not ok:
                        errors.append(f"systemctl {verb} {svc}: {msg}")
        if touched_ufw and shutil.which("ufw", path=SAFE_PATH):
            ok, msg = _run_checked([_tool("ufw"), "reload"])
            if not ok and "not enabled" not in msg:
                errors.append(f"ufw reload: {msg}")
        if touched_firewalld and shutil.which("firewall-cmd", path=SAFE_PATH):
            ok, msg = _run_checked([_tool("firewall-cmd"), "--reload"])  # running config = restored files
            if not ok:
                errors.append(f"firewall-cmd --reload: {msg}")
        if selinux_files:
            try:
                errors.extend(_selinux().restore(selinux_files, selinux_before))
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                errors.append(f"SELinux: {exc}")
        errors.extend(_reload_profiles(self.manifest["reload_profiles"]))
        return errors


def apparmor_running() -> bool:
    """Policy can only be loaded when the running kernel has AppArmor enabled.

    Booted without it (lsm= missing apparmor, or a kernel built without it), the files are
    still the policy of record: apparmor.service loads them at the next boot that has AppArmor.
    """
    try:
        return AA_ENABLED_PARAM.read_text(encoding="utf-8").strip().upper() == "Y"
    except OSError:
        return False


def _load_argv(parser: str, prof: Path) -> list[str]:
    """apparmor_parser -r, in complain mode when a force-complain/ link exists (like the init loader)."""
    fc = FORCE_COMPLAIN_DIR / prof.name
    return [parser, "-r", *(["-C"] if fc.exists() or fc.is_symlink() else []), str(prof)]


def loaded_modes(paths: list[str]) -> dict[str, dict[str, str]]:
    """{profile file: {profile name: mode in the kernel}} for the top-level profiles each file defines.

    Only root can read the kernel's list, so the helper reports it for the files a transaction
    touched and the client checks each loaded in the mode its file says ("not loaded" if absent).
    """
    try:
        listing = AA_PROFILES_LIST.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    kernel: dict[str, str] = {}
    for line in listing.splitlines():
        name, sep, mode = line.rpartition(" (")
        if sep and mode.endswith(")"):
            kernel[name] = mode[:-1]
    out: dict[str, dict[str, str]] = {}
    for raw in paths:
        try:
            text = Path(raw).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        names = [(m.group(1) or m.group(2)).strip('"') for m in _TOP_PROFILE_RE.finditer(text)]
        out[raw] = {n: kernel.get(n, "not loaded") for n in names if "@{" not in n}
    return out


def _reload_profiles(paths: list[str]) -> list[str]:
    errors: list[str] = []
    if not paths or not shutil.which("apparmor_parser", path=SAFE_PATH) or not apparmor_running():
        return errors
    parser = _tool("apparmor_parser")
    for raw in paths:
        prof = Path(raw)
        disabled = (DISABLE_DIR / prof.name).exists() or (DISABLE_DIR / prof.name).is_symlink()
        if prof.is_file() and not disabled:
            ok, msg = _run_checked(_load_argv(parser, prof))
            if not ok:
                errors.append(f"reload {prof.name}: {msg}")
        else:
            ok, msg = _run_checked([parser, "-R", str(prof)]) if prof.is_file() else (True, "")
            if not ok and not any(m in msg for m in NOT_LOADED_MARKERS):
                errors.append(f"unload {prof.name}: {msg}")
    return errors


# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------
def _act_write_file(act: dict) -> tuple[bool, str]:
    target = _assert_inside_apparmor(act["target_path"])
    target.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write_nofollow(target, act.get("new_content", ""))
    return True, f"Wrote {target}"


def _act_delete_file(act: dict) -> tuple[bool, str]:
    target = _assert_inside_apparmor(act["target_path"])
    if target.exists() or target.is_symlink():
        target.unlink()
        return True, f"Removed {target}"
    return True, f"Already absent: {target}"


def _act_set_disable_symlink(act: dict) -> tuple[bool, str]:
    prof_path = _assert_inside_apparmor(act["target_path"])
    DISABLE_DIR.mkdir(parents=True, exist_ok=True)
    link_path = DISABLE_DIR / prof_path.name
    parser = _tool("apparmor_parser")
    if bool(act.get("enabled", False)):
        if not link_path.exists() and not link_path.is_symlink():
            link_path.symlink_to(f"../{prof_path.name}")
        if bool(act.get("keep_loaded", False)):
            # A Blocker copy with the same profile name loads next and replaces it in place, so
            # running instances stay confined; unloading first would leave them unconfined.
            return True, f"{prof_path.name} will not load at boot; its copy replaces it"
        if not apparmor_running():
            return True, f"Disabled {prof_path.name}"
        ok, msg = _run_checked([parser, "-R", str(prof_path)])
        if not ok and not any(m in msg for m in NOT_LOADED_MARKERS):
            return False, msg
        return True, f"Disabled {prof_path.name}"
    if link_path.is_symlink() or link_path.exists():
        link_path.unlink()
    if not apparmor_running():
        return True, f"Enabled {prof_path.name}; it loads at the next boot with AppArmor"
    ok, msg = _run_checked(_load_argv(parser, prof_path))
    return ok, msg or f"Enabled and loaded {prof_path.name}"


def _act_set_force_complain_symlink(act: dict) -> tuple[bool, str]:
    prof_path = _assert_inside_apparmor(act["target_path"])
    FORCE_COMPLAIN_DIR.mkdir(parents=True, exist_ok=True)
    link_path = FORCE_COMPLAIN_DIR / prof_path.name
    if bool(act.get("enabled", False)):
        if not link_path.exists() and not link_path.is_symlink():
            link_path.symlink_to(f"../{prof_path.name}")
    elif link_path.is_symlink() or link_path.exists():
        link_path.unlink()
    state = "complain" if act.get("enabled") else "its own mode"
    disabled = (DISABLE_DIR / prof_path.name).exists() or (DISABLE_DIR / prof_path.name).is_symlink()
    if disabled or not apparmor_running():
        return True, f"{prof_path.name} set to {state}; it loads that way at the next boot with AppArmor"
    ok, msg = _run_checked(_load_argv(_tool("apparmor_parser"), prof_path))
    return ok, msg or f"Loaded {prof_path.name} in {state}"


def _act_reload_apparmor(act: dict) -> tuple[bool, str]:
    prof_path = _assert_inside_apparmor(act["target_path"])
    if not apparmor_running():
        return True, f"Saved {prof_path.name}; AppArmor is off in this kernel, so it loads at the next boot with it"
    return _run_checked(_load_argv(_tool("apparmor_parser"), prof_path))


def _act_unload_apparmor(act: dict) -> tuple[bool, str]:
    prof_path = _assert_inside_apparmor(act["target_path"])
    if not apparmor_running():
        return True, f"AppArmor is off in this kernel; {prof_path.name} is not loaded"
    ok, msg = _run_checked([_tool("apparmor_parser"), "-R", str(prof_path)])
    if not ok and not any(m in msg for m in NOT_LOADED_MARKERS):
        return False, msg
    return True, msg or f"Unloaded {prof_path.name}"


def _act_ufw_cmd(act: dict) -> tuple[bool, str]:
    argv = act["argv"]
    verb_idx = 2 if argv[1] == "--force" else 1
    cmd = [_tool("ufw")]
    if argv[verb_idx] in ("enable", "delete") and "--force" not in argv:
        cmd.append("--force")
    cmd.extend(argv[1:])
    return _run_checked(cmd)


def _act_firewalld_cmd(act: dict) -> tuple[bool, str]:
    fw = _tool("firewall-cmd")
    zone_arg, item = act["argv"][2], act["argv"][3]
    ok, msg = _run_checked([fw, "--permanent", zone_arg, item])
    if not ok:
        return False, msg
    # The running firewall too, without --reload (which would drop other runtime-only changes)
    ok, run_msg = _run_checked([fw, zone_arg, item])
    return ok, "\n".join(x for x in (msg, run_msg) if x)


def _act_service_cmd(act: dict) -> tuple[bool, str]:
    _, verb, svc = act["argv"]
    return _run_checked([_tool("systemctl"), verb, svc])


def _act_network_monitor(act: dict) -> tuple[bool, str]:
    return _run_checked([_tool("systemctl"), "enable" if act["enabled"] else "disable", "--now", NETMON_UNIT])


def _act_selinux_confine(act: dict) -> tuple[bool, str]:
    return _selinux().confine(act["target_path"], act["argv"])


def _act_pacman_install(act: dict) -> tuple[bool, str]:
    pkgs = [x for x in act["argv"][1:] if not x.startswith("-")]
    return _run_checked([_tool("pacman"), "-S", "--noconfirm", "--needed", *pkgs], timeout=300)


def _act_audit_log_group(act: dict) -> tuple[bool, str]:
    group = _audit_group(act)
    if not AUDITD_CONF.is_file():
        return False, f"{AUDITD_CONF} not found; is auditd installed?"
    mode = AUDITD_CONF.stat().st_mode & 0o7777
    _atomic_write_nofollow(AUDITD_CONF, set_log_group_text(AUDITD_CONF.read_text(encoding="utf-8"), group), mode)
    write_audit_tmpfiles(group)
    note = apply_audit_log_group(group)
    return True, f"auditd log_group = {group}; {note}"


def _act_audit_retention(act: dict) -> tuple[bool, str]:
    size, count = _audit_retention(act)
    if not AUDITD_CONF.is_file():
        return False, f"{AUDITD_CONF} not found; is auditd installed?"
    mode = AUDITD_CONF.stat().st_mode & 0o7777
    text = AUDITD_CONF.read_text(encoding="utf-8")
    text = set_conf_value(set_conf_value(text, "max_log_file", str(size)), "num_logs", str(count))
    _atomic_write_nofollow(AUDITD_CONF, text, mode)
    return True, f"auditd keeps {count} files of {size} MB from its next start (your next boot)"


_HANDLERS = {
    "write_file": _act_write_file,
    "delete_file": _act_delete_file,
    "set_disable_symlink": _act_set_disable_symlink,
    "set_force_complain_symlink": _act_set_force_complain_symlink,
    "reload_apparmor": _act_reload_apparmor,
    "unload_apparmor": _act_unload_apparmor,
    "ufw_cmd": _act_ufw_cmd,
    "firewalld_cmd": _act_firewalld_cmd,
    "audit_log_group": _act_audit_log_group,
    "audit_retention": _act_audit_retention,
    "service_cmd": _act_service_cmd,
    "network_monitor": _act_network_monitor,
    "selinux_confine": _act_selinux_confine,
    "pacman_install": _act_pacman_install,
}


def execute_action(act: dict) -> tuple[bool, str]:
    validate_action(act)
    handler = _HANDLERS.get(act["kind"])
    if handler is None:
        raise ValueError(f"Unknown action kind: {act['kind']}")
    return handler(act)


# ---------------------------------------------------------------------------
# Journal + retention
# ---------------------------------------------------------------------------
def journal_log(message: str, message_id: str, **fields: str) -> None:
    """Send a structured record to journald (falls back to stderr)."""
    payload = {"MESSAGE": message, "MESSAGE_ID": message_id, "SYSLOG_IDENTIFIER": "blocker-apply", "PRIORITY": "5"}
    payload.update({f"BLOCKER_{k.upper()}": v for k, v in fields.items()})
    data = "".join(f"{k}={v.replace(chr(10), ' ')}\n" for k, v in payload.items()).encode("utf-8")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(data, JOURNAL_SOCKET)
    except OSError:
        sys.stderr.write(message + "\n")


def prune_transactions(root: Path, keep: int = KEEP_TRANSACTIONS) -> None:
    with contextlib.suppress(OSError):
        txs = sorted(p for p in root.iterdir() if p.is_dir() and TXID_RE.match(p.name))
        for old in txs[:-keep]:
            shutil.rmtree(old, ignore_errors=True)


# ---------------------------------------------------------------------------
# Plan execution
# ---------------------------------------------------------------------------
def apply_plan(actions: list[dict], uid: str, tx_root: Path | None = None) -> dict:
    for act in actions:
        validate_action(act)
    compile_check(actions)

    tx = Transaction.new(uid, tx_root)
    tx.manifest["actions"] = [str(a.get("description", a.get("kind"))) for a in actions]
    for act in actions:
        tx.snapshot_for(act)
    tx.save()

    results: list[dict] = []
    for act in actions:
        desc = act.get("description", act.get("kind", "action"))
        try:
            ok, msg = execute_action(act)
        except Exception as exc:  # noqa: BLE001 - whatever it is, what was done so far has to go back
            ok, msg = False, str(exc) or type(exc).__name__
        results.append({"description": desc, "ok": ok, "message": msg})
        if not ok:
            restore_errors = tx.restore()
            tx.manifest["status"] = "rolled_back" if not restore_errors else "partial"
            tx.manifest["restore_errors"] = restore_errors
            tx.manifest["failure"] = {"action": desc, "output": msg[-4000:]}
            tx.save()
            journal_log(
                f"Blocker transaction {tx.txid} failed and was rolled back: {desc}: {msg}",
                MESSAGE_ID_ROLLED_BACK,
                txid=tx.txid,
                uid=uid,
            )
            return {
                "ok": False,
                "results": results,
                "txid": tx.txid,
                "rolled_back": not restore_errors,
                "error": f"{desc}: {msg}",
                "failed_action": desc,
                "tool_output": msg,
                "restore_errors": restore_errors,
            }

    tx.record_post_state()
    tx.manifest["status"] = "applied"
    tx.save()
    journal_log(
        f"Blocker transaction {tx.txid} applied {len(actions)} change(s) for uid {uid}",
        MESSAGE_ID_APPLIED,
        txid=tx.txid,
        uid=uid,
    )
    prune_transactions(tx.dir.parent)
    touched_aa = any(a.get("kind") in AA_KINDS for a in actions)
    inactive = touched_aa and not apparmor_running()
    return {
        "ok": True,
        "results": results,
        "txid": tx.txid,
        "apparmor_inactive": inactive,
        "loaded": {} if inactive else loaded_modes(tx.manifest["reload_profiles"]),
    }


def rollback_transaction(txid: str, uid: str, *, force: bool = False, tx_root: Path | None = None) -> dict:
    tx = Transaction.load(txid, tx_root)
    # A transaction whose restore stopped halfway (or that was interrupted) can be tried again
    if tx.manifest.get("status") not in ("applied", *UNFINISHED):
        return {"ok": False, "results": [], "error": f"Transaction {txid} is {tx.manifest.get('status')}"}
    retry = tx.manifest.get("status") in UNFINISHED  # half-restored files differ on purpose
    drifted = [] if retry else tx.drifted_files()
    if drifted and not force:
        return {
            "ok": False,
            "results": [],
            "drifted": drifted,
            "error": "Files changed since this transaction (later change or package update): " + ", ".join(drifted),
        }
    # The rollback is itself a transaction, so it can be undone too
    undo = Transaction.new(uid, tx_root)
    undo.manifest["actions"] = [f"Roll back transaction {txid}"]
    undo.manifest["rollback_of"] = txid
    for key in tx.manifest["files"]:
        undo.snapshot_file(Path(key))
    for svc in tx.manifest["services"]:
        undo.snapshot_service(svc)
    undo.manifest["reload_profiles"] = list(tx.manifest["reload_profiles"])
    undo.save()

    errors = tx.restore()
    undo.record_post_state()
    undo.manifest["status"] = "applied" if not errors else "partial"
    undo.save()
    tx.manifest["status"] = "partial" if errors else "reverted"
    tx.manifest["restore_errors"] = errors
    tx.manifest["reverted_by"] = undo.txid
    tx.save()
    journal_log(f"Blocker transaction {txid} rolled back as {undo.txid}", MESSAGE_ID_ROLLED_BACK, txid=txid, uid=uid)
    return {
        "ok": not errors,
        "results": [{"description": f"Roll back transaction {txid}", "ok": not errors, "message": "; ".join(errors)}],
        "txid": undo.txid,
        "error": "; ".join(errors),
    }


@contextlib.contextmanager
def locked():
    """One transaction at a time, whether pkexec or the system service runs it."""
    STATE_DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    with (STATE_DIR / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def main() -> int:
    os.environ["PATH"] = SAFE_PATH
    os.umask(0o022)
    uid = os.environ.get("PKEXEC_UID", str(os.getuid()))
    raw = sys.stdin.read()
    if not raw.strip():
        print(json.dumps({"ok": False, "results": [], "error": "Empty plan received on stdin"}))
        return 1
    try:
        plan = json.loads(raw)
        actions = plan.get("actions", [])
        if not isinstance(actions, list) or not all(isinstance(a, dict) for a in actions):
            raise ValueError("actions must be a list of objects")
    except (json.JSONDecodeError, ValueError, AttributeError) as exc:
        print(json.dumps({"ok": False, "results": [], "error": f"Invalid JSON plan: {exc}"}))
        return 1

    try:
        with locked():
            if len(actions) == 1 and actions[0].get("kind") == "rollback_transaction":
                out = rollback_transaction(str(actions[0].get("txid", "")), uid, force=bool(actions[0].get("force")))
            else:
                out = apply_plan(actions, uid)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        out = {"ok": False, "results": [], "error": str(exc)}
    print(json.dumps(out))
    return 0 if out.get("ok") else 2


if __name__ == "__main__":
    raise SystemExit(main())
