"""XDG Desktop Portal permission store inspector & revoker via session D-Bus (`busctl`)."""

from __future__ import annotations

import contextlib
import json
import shutil
import subprocess
from dataclasses import dataclass

PORTAL_DEST = "org.freedesktop.impl.portal.PermissionStore"
PORTAL_PATH = "/org/freedesktop/impl/portal/PermissionStore"
PORTAL_IFACE = "org.freedesktop.impl.portal.PermissionStore"

PORTAL_TABLES: tuple[tuple[str, str, bool], ...] = (
    ("screencast", "Screen Capture (ScreenCast)", True),
    ("remote-desktop", "Remote Desktop & Input Control", True),
    ("screenshot", "Screenshots", True),
    ("devices", "Hardware Devices (Camera / Mic / Audio)", True),
    ("global-shortcuts", "Global Keylogging / Shortcuts", True),
    ("usb", "USB Device Portal", True),
    ("location", "Geolocation", True),
    ("background", "Run in Background", False),
    ("inhibit", "Inhibit Suspend / Idle", False),
    ("notifications", "Desktop Notifications", False),
)


@dataclass
class PortalGrant:
    """Single XDG Desktop Portal permission entry granted or denied to an app."""

    table: str
    table_label: str
    resource_id: str
    app_id: str
    permissions: list[str]
    sensitive: bool = False

    @property
    def is_allowed(self) -> bool:
        low = [p.lower() for p in self.permissions]
        return any(p in ("yes", "allow", "ask") or p not in ("no", "deny", "none") for p in low)

    @property
    def display_scope(self) -> str:
        if self.table == "devices" and self.resource_id:
            return f"{self.table_label} — {self.resource_id}"
        if self.resource_id and self.resource_id != self.table and len(self.resource_id) <= 18:
            return f"{self.table_label} ({self.resource_id})"
        if self.table == "screencast":
            return f"{self.table_label} (saved session token)"
        return self.table_label


def parse_busctl_list_json(raw_json: str) -> list[str]:
    """Parse `busctl --user --json=short call ... List s <table>` output."""
    with contextlib.suppress(json.JSONDecodeError, KeyError, IndexError, TypeError):
        obj = json.loads(raw_json)
        data = obj.get("data", [])
        if data and isinstance(data[0], list):
            return [str(x) for x in data[0] if x]
    return []


def parse_busctl_lookup_json(raw_json: str) -> dict[str, list[str]]:
    """Parse `busctl --user --json=short call ... Lookup ss <table> <id>` output."""
    with contextlib.suppress(json.JSONDecodeError, KeyError, IndexError, TypeError):
        obj = json.loads(raw_json)
        data = obj.get("data", [])
        if data and isinstance(data[0], dict):
            return {
                str(app_k): [str(v) for v in vals]
                for app_k, vals in data[0].items()
                if app_k and isinstance(vals, list)
            }
    return {}


def scan_all_portal_grants() -> list[PortalGrant]:
    """Query XDG PermissionStore across standard tables without blocking on inactive sessions."""
    busctl = shutil.which("busctl")
    if not busctl:
        return []

    grants: list[PortalGrant] = []
    for table, label, sensitive in PORTAL_TABLES:
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            res_list = subprocess.run(
                [busctl, "--user", "--json=short", "call", PORTAL_DEST, PORTAL_PATH, PORTAL_IFACE, "List", "s", table],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if res_list.returncode != 0:
                continue
            ids = parse_busctl_list_json(res_list.stdout)
            for rid in ids[:40]:
                res_lu = subprocess.run(
                    [
                        busctl,
                        "--user",
                        "--json=short",
                        "call",
                        PORTAL_DEST,
                        PORTAL_PATH,
                        PORTAL_IFACE,
                        "Lookup",
                        "ss",
                        table,
                        rid,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=2,
                    check=False,
                )
                if res_lu.returncode != 0:
                    continue
                app_map = parse_busctl_lookup_json(res_lu.stdout)
                for app_key, perms in app_map.items():
                    grants.append(
                        PortalGrant(
                            table=table,
                            table_label=label,
                            resource_id=rid,
                            app_id=app_key,
                            permissions=perms,
                            sensitive=sensitive,
                        )
                    )
    return grants


def match_portal_grants_for_app(
    app_id: str,
    desktop_filename: str,
    binary_name: str,
    all_grants: list[PortalGrant],
) -> list[PortalGrant]:
    """Match XDG PermissionStore entries to a native DesktopApp."""
    stem = desktop_filename[:-8] if desktop_filename.endswith(".desktop") else desktop_filename
    candidates = {
        app_id.lower(),
        stem.lower(),
        binary_name.lower(),
    }
    candidates.discard("")

    matched: list[PortalGrant] = []
    for g in all_grants:
        gk = g.app_id.lower()
        gk_tail = gk.rsplit(".", 1)[-1]
        if gk in candidates or (len(gk_tail) >= 4 and gk_tail in candidates):
            matched.append(g)
    return matched


def revoke_portal_grant(table: str, resource_id: str, app_id: str) -> tuple[bool, str]:
    """Delete a persisted XDG Desktop Portal permission entry via session D-Bus."""
    busctl = shutil.which("busctl")
    if not busctl:
        return False, "busctl not found on system."
    if not table or not resource_id or not app_id:
        return False, "Invalid portal permission identifier."
    try:
        res = subprocess.run(
            [
                busctl,
                "--user",
                "call",
                PORTAL_DEST,
                PORTAL_PATH,
                PORTAL_IFACE,
                "DeletePermission",
                "sss",
                table,
                resource_id,
                app_id,
            ],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)

    if res.returncode == 0:
        return True, f"Revoked '{table}' ({resource_id}) portal permission for {app_id}."
    return False, res.stderr.strip() or f"DeletePermission exited with {res.returncode}"
