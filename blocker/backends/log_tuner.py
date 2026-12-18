"""AppArmor journalctl denial/complaint parser and safe local/ allow-rule suggester."""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

_AA_EVENT_RE = re.compile(
    r"^(\d+(?:\.\d+)?)\s+.*apparmor=\"(DENIED|ALLOWED)\""
    r"(.*)$"
)
_KV_RE = re.compile(r'(\b[a-z_]+)=(?:"([^"]*)"|([^\s]+))')
_HEX_RE = re.compile(r"(?:[0-9A-F]{2}){2,}")

SENSITIVE_PATH_FRAGMENTS = (
    "/.ssh",
    "/.gnupg",
    "/.aws",
    "/.kube",
    "/.pki",
    "/kwalletd",
    "/keyrings",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
)


@dataclass
class AppArmorLogSuggestion:
    """Aggregated DENIED/ALLOWED event for a profile with a suggested local/ allow rule."""

    profile: str
    event_type: str  # "DENIED" or "ALLOWED"
    operation: str
    target_display: str
    suggested_rule: str
    count: int = 1
    last_ts: float = 0.0
    sensitive_warning: str = ""


# Characters with meaning in AppArmor path rules (globs, alternations, variables, comments, quoting)
_AA_SPECIAL_CHARS = frozenset('*?[]{}^@#,"\\')


def escape_apparmor_literal(text: str) -> str:
    """Backslash-escape AppArmor metacharacters so a logged filename can never act as a glob.

    A confined app controls the names of files it touches; without escaping, a file literally
    named `*` or `{,**}` would turn a one-file allow rule into a wildcard.
    """
    return "".join(f"\\{ch}" if ch in _AA_SPECIAL_CHARS else ch for ch in text)


def parse_audit_kv(tail: str) -> dict[str, str]:
    """Parse audit key=value pairs, decoding hex-encoded values (used for names with spaces etc.)."""
    kv: dict[str, str] = {}
    for k, quoted, bare in _KV_RE.findall(tail):
        val = quoted if quoted != "" else bare
        if not quoted and k in ("name", "comm", "profile", "peer", "target") and _HEX_RE.fullmatch(bare or ""):
            with contextlib.suppress(ValueError, UnicodeDecodeError):
                val = bytes.fromhex(bare).decode("utf-8")
        kv[k] = val
    return kv


def _normalize_apparmor_path(raw_path: str, fsuid: str = "", ouid: str = "") -> tuple[str, bool]:
    """Normalize concrete runtime/home/proc paths to AppArmor variables, escaping the literal rest."""
    p = raw_path.strip().replace("\n", "").replace("\r", "")
    if not p.startswith("/"):
        return "", False

    uid = str(os.getuid())
    home = str(Path.home()).rstrip("/")
    is_owner = bool(fsuid and ouid and fsuid == ouid)
    prefix, rest = "", p

    if home and home != "/" and (p == home or p.startswith(f"{home}/")):
        prefix, rest = "@{HOME}", p[len(home) :] or "/"
        is_owner = True
    elif p.startswith(f"/run/user/{uid}/"):
        prefix, rest = "@{run}/user/@{uid}/", p[len(f"/run/user/{uid}/") :]
        is_owner = True
    elif m := re.match(r"^/proc/\d+/", p):
        prefix, rest = "@{PROC}/@{pid}/", p[m.end() :]

    return prefix + escape_apparmor_literal(rest), is_owner


def _map_file_mask(raw_mask: str, path: str) -> str:
    """Convert kernel audit denied_mask/requested_mask into safe AppArmor file permissions."""
    m = raw_mask.lower()
    is_dir = path.endswith("/")
    perms = ""
    if "r" in m or "a" in m or "w" in m or "c" in m or "d" in m:
        if "r" in m:
            perms += "r"
        if any(ch in m for ch in ("w", "a", "c", "d")) and not is_dir:
            perms += "w"
    if "k" in m and not is_dir:
        perms += "k"
    if "m" in m and not is_dir:
        perms += "m"
    if "x" in m and not is_dir:
        # Suggest safe inherit-exec rather than unconfined ux
        perms = perms.replace("x", "") + "ix"
    return perms or "r"


def suggest_rule_from_kv(kv: dict[str, str]) -> tuple[str, str, str]:
    """Return (target_display, suggested_rule, sensitive_warning) from parsed audit key-values."""
    op = kv.get("operation", "")
    cls = kv.get("class", "")

    # 1. Linux capability
    capname = kv.get("capname", "").strip()
    if capname and re.fullmatch(r"[a-z0-9_]+", capname):
        warn = (
            "High-impact root capability — grant only if strictly required."
            if capname in ("sys_admin", "sys_ptrace", "sys_module", "dac_override", "net_admin")
            else ""
        )
        return f"capability:{capname}", f"capability {capname},", warn

    # 2. Network socket
    family = kv.get("family", "").strip()
    sock_type = kv.get("sock_type", "").strip()
    if (cls == "net" or op in ("create", "connect", "bind", "sendmsg", "recvmsg")) and family:
        if family == "unix":
            st = sock_type if sock_type in ("stream", "dgram", "seqpacket") else "stream"
            return f"network:unix {st}", f"network unix {st},", ""
        if re.fullmatch(r"[a-z0-9_]+", family):
            st_part = f" {sock_type}" if sock_type and re.fullmatch(r"[a-z0-9_]+", sock_type) else ""
            return f"network:{family}{st_part}", f"network {family}{st_part},", ""

    # 3. File / path access
    name = kv.get("name", "").strip()
    if name.startswith("/"):
        norm_path, is_owner = _normalize_apparmor_path(
            name,
            fsuid=kv.get("fsuid", ""),
            ouid=kv.get("ouid", ""),
        )
        if not norm_path or norm_path == "/":
            return "", "", ""
        mask = kv.get("denied_mask") or kv.get("requested_mask") or "r"
        perms = _map_file_mask(mask, norm_path)
        fmt_path = f'"{norm_path}"' if " " in norm_path else norm_path
        prefix = "owner " if is_owner else ""
        warn = ""
        if any(frag in name for frag in SENSITIVE_PATH_FRAGMENTS):
            warn = "Sensitive credential/system path — review carefully before allowing."
        return norm_path, f"{prefix}{fmt_path} {perms},", warn

    return "", "", ""


def parse_apparmor_log_suggestions(lines: list[str]) -> dict[str, list[AppArmorLogSuggestion]]:
    """Parse `journalctl -o short-unix` lines into deduplicated per-profile rule suggestions."""
    grouped: dict[tuple[str, str], AppArmorLogSuggestion] = {}

    for line in lines:
        m = _AA_EVENT_RE.match(line.strip())
        if not m:
            continue
        ts_s, ev_type, tail = m.groups()
        kv = parse_audit_kv(tail)
        raw_prof = kv.get("profile", "").strip()
        if not raw_prof:
            continue
        base_prof = raw_prof.split("//", 1)[0]
        target_disp, rule, warn = suggest_rule_from_kv(kv)
        if not rule:
            continue

        ts = float(ts_s)
        key = (base_prof, rule)
        existing = grouped.get(key)
        if existing is None:
            grouped[key] = AppArmorLogSuggestion(
                profile=base_prof,
                event_type=ev_type,
                operation=kv.get("operation", "access"),
                target_display=target_disp,
                suggested_rule=rule,
                count=1,
                last_ts=ts,
                sensitive_warning=warn,
            )
        else:
            existing.count += 1
            existing.last_ts = max(existing.last_ts, ts)
            if ev_type == "DENIED":
                existing.event_type = "DENIED"

    by_prof: dict[str, list[AppArmorLogSuggestion]] = {}
    for item in grouped.values():
        by_prof.setdefault(item.profile, []).append(item)
    for lst in by_prof.values():
        # Sort DENIED before ALLOWED, then highest count first
        lst.sort(key=lambda x: (0 if x.event_type == "DENIED" else 1, -x.count, x.suggested_rule))
    return by_prof


def scan_apparmor_log_suggestions(window_days: int = 7) -> dict[str, list[AppArmorLogSuggestion]]:
    """Query journalctl for recent AppArmor DENIED/ALLOWED events and generate rule suggestions."""
    if not shutil.which("journalctl"):
        return {}
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        res = subprocess.run(
            [
                "journalctl",
                "--since",
                f"{window_days} days ago",
                "-g",
                'apparmor="(DENIED|ALLOWED)"',
                "-n",
                "500",
                "--no-pager",
                "-o",
                "short-unix",
            ],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        return parse_apparmor_log_suggestions(res.stdout.splitlines())
    return {}
