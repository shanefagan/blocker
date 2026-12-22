"""AI confinement suggestions inbox (opt-in, review-only).

Suggestions arrive from an MCP client through `blocker-mcp`. They are *data*: a restricted,
validated vocabulary of Bubblewrap and AppArmor settings plus a plain-text rationale. Nothing is
ever applied from here. The GUI loads an accepted suggestion into the normal editors, where the
user saves it (Bubblewrap) or reviews the diff and authenticates (AppArmor).

The MCP server is off until the user enables it in the GUI ("Enable MCP");
there is deliberately no MCP tool or CLI flag that turns it on. Enabling it never accepts
anything: every suggestion is shown as an "AI suggestion" in the app list and must be reviewed
(as a diff) and accepted individually. There is no bulk accept.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

INBOX_DIR = Path.home() / ".local" / "share" / "blocker" / "suggestions"
AI_CONFIG_PATH = Path.home() / ".config" / "blocker" / "ai.json"
MAX_PENDING = 50
MAX_RATIONALE = 2000
_ID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}-[0-9a-f]{6}$")
_APP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,200}$")
XDG_FOLDERS = ("Downloads", "Documents", "Pictures", "Music", "Videos", "Desktop")

# Bubblewrap keys a suggestion may set. Hardening switches (seccomp, Landlock, secret scrubbing),
# raw arguments, extra binds and the unfiltered session bus are intentionally absent.
BWRAP_BOOL_KEYS = (
    "share_net",
    "unshare_user",
    "unshare_pid",
    "unshare_ipc",
    "clear_env",
    "wayland",
    "x11",
    "audio_pipewire",
    "dbus_session",
    "gpu_dri",
    "camera",
    "usb_devices",
    "wayland_control",
    "hide_others",
)
BWRAP_ENUM_KEYS = {
    "home_mode": ("sandbox", "tmpfs", "real_ro"),
    "network_isolation": ("host", "pasta"),
    "drives": ("none", "ro", "rw"),
}
# Keys where True grants *more* access (shown as "loosens" in the review dialog)
BWRAP_LOOSENING_TRUE = (
    "share_net",
    "x11",
    "audio_pipewire",
    "dbus_session",
    "gpu_dri",
    "camera",
    "usb_devices",
    "wayland_control",
)

AA_BOOL_KEYS = (
    "deny_network_ipv4",
    "deny_network_ipv6",
    "deny_network_raw",
    "deny_x11",
    "deny_camera",
    "deny_audio",
    "deny_usb",
    "deny_ssh_gpg",
    "deny_private_files",
)
AA_MODES = ("complain", "enforce")


@dataclass
class Suggestion:
    id: str
    app_id: str
    rationale: str
    created_at: float
    source: str = "mcp"
    client: str = ""
    bwrap: dict = field(default_factory=dict)
    apparmor: dict = field(default_factory=dict)
    status: str = "pending"  # pending | applied | dismissed


def mcp_enabled(path: Path | None = None) -> bool:
    """Is the optional MCP suggestion server switched on (in the GUI)?"""
    path = path or AI_CONFIG_PATH
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return bool(data.get("mcp_enabled", data.get("accept_suggestions", False)))
    except (OSError, json.JSONDecodeError, AttributeError):
        return False


def set_mcp_enabled(enabled: bool, path: Path | None = None) -> None:
    """Only the GUI calls this; the MCP server can read but never change the setting."""
    path = path or AI_CONFIG_PATH
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"mcp_enabled": bool(enabled)}) + "\n", encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)


def _clean_text(text: object, limit: int) -> str:
    raw = str(text or "")
    # Plain text only: drop control characters except newlines/tabs; the UI renders it as PlainText
    return "".join(ch for ch in raw if ch in "\n\t" or ord(ch) >= 0x20)[:limit].strip()


def validate_bwrap(raw: object) -> dict:
    if raw in (None, {}):
        return {}
    if not isinstance(raw, dict):
        raise ValueError("bwrap must be an object")
    out: dict = {}
    for k, v in raw.items():
        if k in BWRAP_BOOL_KEYS:
            if not isinstance(v, bool):
                raise ValueError(f"bwrap.{k} must be true or false")
            out[k] = v
        elif k in BWRAP_ENUM_KEYS:
            if v not in BWRAP_ENUM_KEYS[k]:
                raise ValueError(f"bwrap.{k} must be one of {BWRAP_ENUM_KEYS[k]}")
            out[k] = v
        elif k == "xdg_folders":
            if not isinstance(v, dict) or any(
                f not in XDG_FOLDERS or a not in ("none", "ro", "rw") for f, a in v.items()
            ):
                raise ValueError("bwrap.xdg_folders maps Downloads/Documents/... to none, ro or rw")
            out[k] = dict(v)
        else:
            raise ValueError(f"bwrap.{k} cannot be suggested")
    return out


def validate_apparmor(raw: object) -> dict:
    if raw in (None, {}):
        return {}
    if not isinstance(raw, dict):
        raise ValueError("apparmor must be an object")
    out: dict = {}
    for k, v in raw.items():
        if k == "mode":
            if v not in AA_MODES:
                raise ValueError(f"apparmor.mode must be one of {AA_MODES}")
            out[k] = v
        elif k in AA_BOOL_KEYS:
            if not isinstance(v, bool):
                raise ValueError(f"apparmor.{k} must be true or false")
            out[k] = v
        elif k == "xdg_access":
            ok_vals = ("default", "deny", "allow_ro", "allow_rw")
            if not isinstance(v, dict) or any(f not in XDG_FOLDERS or a not in ok_vals for f, a in v.items()):
                raise ValueError(
                    "apparmor.xdg_access maps Downloads/Documents/... to default, deny, allow_ro, allow_rw"
                )
            out[k] = dict(v)
        else:
            raise ValueError(f"apparmor.{k} cannot be suggested")
    return out


def create_suggestion(
    app_id: str, rationale: str, bwrap: object = None, apparmor: object = None, *, client: str = ""
) -> Suggestion:
    if not _APP_ID_RE.match(app_id or ""):
        raise ValueError("Invalid app_id")
    b = validate_bwrap(bwrap)
    a = validate_apparmor(apparmor)
    if not b and not a:
        raise ValueError("A suggestion must change at least one bwrap or apparmor setting")
    text = _clean_text(rationale, MAX_RATIONALE)
    if not text:
        raise ValueError("A rationale is required so the user can judge the suggestion")
    sid = time.strftime("%Y%m%dT%H%M%S") + "-" + secrets.token_hex(3)
    return Suggestion(
        id=sid,
        app_id=app_id,
        rationale=text,
        created_at=time.time(),
        client=_clean_text(client, 80),
        bwrap=b,
        apparmor=a,
    )


def save_suggestion(sug: Suggestion, inbox: Path | None = None) -> Path:
    inbox = inbox or INBOX_DIR
    inbox.mkdir(parents=True, exist_ok=True, mode=0o700)
    pending = [s for s in list_suggestions(inbox) if s.status == "pending"]
    if len(pending) >= MAX_PENDING:
        raise ValueError(f"Inbox full ({MAX_PENDING} pending suggestions); review or dismiss some in Blocker")
    path = inbox / f"{sug.id}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(asdict(sug), fh, indent=2)
    return path


def load_suggestion(path: Path) -> Suggestion | None:
    """Re-validate on load: the inbox is user-writable, so files are untrusted input too."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not _ID_RE.match(str(data.get("id", ""))):
            return None
        if not _APP_ID_RE.match(str(data.get("app_id", ""))):
            return None
        return Suggestion(
            id=str(data["id"]),
            app_id=str(data["app_id"]),
            rationale=_clean_text(data.get("rationale", ""), MAX_RATIONALE),
            created_at=float(data.get("created_at", 0.0)),
            source=_clean_text(data.get("source", "mcp"), 20),
            client=_clean_text(data.get("client", ""), 80),
            bwrap=validate_bwrap(data.get("bwrap")),
            apparmor=validate_apparmor(data.get("apparmor")),
            status=str(data.get("status", "pending"))
            if data.get("status") in ("pending", "applied", "dismissed")
            else "pending",
        )
    except (OSError, json.JSONDecodeError, ValueError, TypeError, KeyError):
        return None


def list_suggestions(inbox: Path | None = None, app_id: str = "") -> list[Suggestion]:
    inbox = inbox or INBOX_DIR
    out: list[Suggestion] = []
    with contextlib.suppress(OSError):
        for path in sorted(inbox.glob("*.json")):
            sug = load_suggestion(path)
            if sug is not None and (not app_id or sug.app_id == app_id):
                out.append(sug)
    return out


def set_status(sug_id: str, status: str, inbox: Path | None = None) -> None:
    if not _ID_RE.match(sug_id) or status not in ("applied", "dismissed"):
        raise ValueError("Invalid suggestion id or status")
    path = (inbox or INBOX_DIR) / f"{sug_id}.json"
    sug = load_suggestion(path)
    if sug is None:
        return
    sug.status = status
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(asdict(sug), indent=2), encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)


def describe_changes(sug: Suggestion, current_bwrap: dict | None = None) -> list[tuple[str, bool]]:
    """Human-readable lines for review: (text, loosens_access)."""
    lines: list[tuple[str, bool]] = []
    cur = current_bwrap or {}
    for k, v in sug.bwrap.items():
        if k == "xdg_folders":
            for folder, acc in v.items():
                was = (cur.get("xdg_folders") or {}).get(folder, "?")
                loosens = {"none": 0, "ro": 1, "rw": 2}.get(acc, 0) > {"none": 0, "ro": 1, "rw": 2}.get(was, 0)
                lines.append((f"Bubblewrap: {folder} folder {was} → {acc}", loosens))
            continue
        was = cur.get(k, "?")
        loosens = (k in BWRAP_LOOSENING_TRUE and v is True) or (k.startswith("unshare_") and v is False)
        loosens = loosens or (k == "home_mode" and v == "real_ro") or (k == "network_isolation" and v == "host")
        loosens = loosens or (k == "hide_others" and v is False) or (k == "drives" and v != "none" and v != was)
        lines.append((f"Bubblewrap: {k} {was} → {v}", loosens))
    for k, v in sug.apparmor.items():
        if k == "xdg_access":
            for folder, acc in v.items():
                lines.append((f"AppArmor: {folder} folder → {acc}", acc.startswith("allow")))
            continue
        loosens = (k.startswith("deny_") and v is False) or (k == "mode" and v == "complain")
        lines.append((f"AppArmor: {k} → {v}", loosens))
    return lines
