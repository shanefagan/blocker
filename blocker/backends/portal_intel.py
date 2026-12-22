"""XDG Desktop Portal permission store: what apps were granted, and revoking it.

Talks to the store over one session-bus connection with jeepney (pure Python, no Qt, so the
CLI can use it too), instead of spawning a busctl process per call. Every call has a timeout,
and callers run it off the GUI thread.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from blocker.backends import screen_grants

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
    scope: list[tuple[str, str]] = field(default_factory=list)  # screencast: see screen_grants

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
            return f"{self.table_label}: {screen_grants.describe(self.scope) or 'without asking again'}"
        return self.table_label


class PortalStoreUnavailable(Exception):
    """No session bus, jeepney missing, or the permission store did not answer."""


class PermissionStore:
    """The portal permission store over one session-bus connection (use as a context manager)."""

    def __init__(self, timeout: float = 2.0) -> None:
        self.timeout = timeout
        self._conn: Any = None

    def __enter__(self) -> PermissionStore:
        try:
            from jeepney.io.blocking import open_dbus_connection

            self._conn = open_dbus_connection(bus="SESSION")
        except ImportError as exc:
            raise PortalStoreUnavailable("python jeepney is not installed") from exc
        except (OSError, KeyError, ValueError, TimeoutError) as exc:
            raise PortalStoreUnavailable(f"no session bus ({exc})") from exc
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def _call(self, method: str, signature: str, *args: str) -> tuple:
        from jeepney import DBusAddress, new_method_call
        from jeepney.wrappers import unwrap_msg

        addr = DBusAddress(PORTAL_PATH, bus_name=PORTAL_DEST, interface=PORTAL_IFACE)
        reply = self._conn.send_and_get_reply(new_method_call(addr, method, signature, args), timeout=self.timeout)
        return unwrap_msg(reply)  # raises jeepney.wrappers.DBusErrorResponse for D-Bus errors

    def list_ids(self, table: str) -> list[str]:
        return [str(x) for x in self._call("List", "s", table)[0] if x]

    def lookup(self, table: str, resource_id: str) -> tuple[dict[str, list[str]], Any]:
        """({app ID: permissions}, the entry's data). An app the portal couldn't name has the ID ''."""
        perms, data = self._call("Lookup", "ss", table, resource_id)
        return {str(app): [str(v) for v in vals] for app, vals in perms.items()}, data

    def delete(self, table: str, resource_id: str, app_id: str) -> None:
        self._call("DeletePermission", "sss", table, resource_id, app_id)


def _dbus_error() -> type[Exception]:
    try:
        from jeepney.wrappers import DBusErrorResponse
    except ImportError:  # pragma: no cover - jeepney missing means the store never opens
        return PortalStoreUnavailable
    return DBusErrorResponse


def scan_all_portal_grants(store: Callable[[], PermissionStore] = PermissionStore) -> list[PortalGrant]:
    """Every grant in the standard portal tables; [] when the store is unreachable (never blocks long)."""
    grants: list[PortalGrant] = []
    dbus_error = _dbus_error()
    try:
        with store() as ps:
            for table, label, sensitive in PORTAL_TABLES:
                try:
                    ids = ps.list_ids(table)
                except dbus_error:
                    continue  # a table this store does not have
                for rid in ids[:40]:
                    try:
                        app_map, data = ps.lookup(table, rid)
                    except dbus_error:
                        continue
                    grants.extend(
                        PortalGrant(
                            table=table,
                            table_label=label,
                            resource_id=rid,
                            app_id=app_key,
                            permissions=perms,
                            sensitive=sensitive,
                            scope=screen_grants.scope(data) if table == "screencast" else [],
                        )
                        for app_key, perms in app_map.items()
                    )
    except (PortalStoreUnavailable, OSError, TimeoutError):
        pass  # no session bus, or the store stopped answering: show what was read so far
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
        if (gk and gk in candidates) or (len(gk_tail) >= 4 and gk_tail in candidates):
            matched.append(g)
    return matched


def revoke_portal_grant(
    table: str, resource_id: str, app_id: str, store: Callable[[], PermissionStore] = PermissionStore
) -> tuple[bool, str]:
    """Delete a saved portal permission, so the app has to ask again."""
    if not table or not resource_id:
        return False, "Invalid portal permission identifier."
    try:
        with store() as ps:
            ps.delete(table, resource_id, app_id)
    except PortalStoreUnavailable as exc:
        return False, f"The portal permission store is not reachable: {exc}."
    except TimeoutError:
        return False, "The portal permission store did not answer in time."
    except OSError as exc:
        return False, f"Lost the connection to the session bus: {exc}."
    except _dbus_error() as exc:
        name = getattr(exc, "name", "") or "error"
        detail = " ".join(str(d) for d in getattr(exc, "data", ()) if d)
        return False, f"The portal permission store refused ({name}){': ' + detail if detail else ''}."
    return True, f"Revoked '{table}' ({resource_id}) portal permission for {app_id}."
