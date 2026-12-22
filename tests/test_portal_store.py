"""The portal permission store client: scanning, revoking, and a real D-Bus round trip."""

from __future__ import annotations

import contextlib
import os
import threading
from typing import ClassVar

import pytest

from blocker.backends import portal_intel
from blocker.backends.portal_intel import PortalStoreUnavailable, revoke_portal_grant, scan_all_portal_grants

jeepney = pytest.importorskip("jeepney")
from jeepney.wrappers import DBusErrorResponse  # noqa: E402


class FakeStore:
    tables: ClassVar[dict] = {"devices": {"camera": {"com.obsproject.Studio": ["yes"], "org.kde.kamoso": ["no"]}}}
    deleted: ClassVar[list] = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def list_ids(self, table):
        if table not in self.tables:
            raise DBusErrorResponse(_error_msg("org.freedesktop.portal.Error.NotFound"))
        return list(self.tables[table])

    def lookup(self, table, rid):
        return self.tables[table][rid], ("y", 0)

    def delete(self, table, rid, app):
        self.deleted.append((table, rid, app))


def _error_msg(name):
    from jeepney import DBusAddress, new_error, new_method_call

    call = new_method_call(DBusAddress("/x", bus_name="x.y", interface="x.y"), "Call")
    return new_error(call, name)


def test_scan_reads_every_table_and_skips_missing_ones():
    grants = scan_all_portal_grants(FakeStore)
    assert [(g.table, g.resource_id, g.app_id, g.permissions) for g in grants] == [
        ("devices", "camera", "com.obsproject.Studio", ["yes"]),
        ("devices", "camera", "org.kde.kamoso", ["no"]),
    ]
    assert grants[0].sensitive and grants[0].table_label.startswith("Hardware Devices")


def test_unreachable_store_means_no_grants_and_a_readable_error():
    class Gone:
        def __enter__(self):
            raise PortalStoreUnavailable("no session bus (DBUS_SESSION_BUS_ADDRESS)")

        def __exit__(self, *exc):
            return None

    assert scan_all_portal_grants(Gone) == []
    ok, msg = revoke_portal_grant("devices", "camera", "x", Gone)
    assert not ok and msg.startswith("The portal permission store is not reachable")


def test_revoke():
    FakeStore.deleted = []
    ok, _msg = revoke_portal_grant("devices", "camera", "com.obsproject.Studio", FakeStore)
    assert ok and FakeStore.deleted == [("devices", "camera", "com.obsproject.Studio")]
    assert revoke_portal_grant("", "camera", "x", FakeStore)[0] is False


def test_no_session_bus(monkeypatch):
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/nonexistent")
    assert scan_all_portal_grants() == []


def _serve_store(ready: threading.Event, stop: threading.Event, deleted: list):
    from jeepney import MessageType, new_error, new_method_return
    from jeepney.bus_messages import message_bus
    from jeepney.io.blocking import open_dbus_connection

    data = {"devices": {"camera": {"com.obsproject.Studio": ["yes"]}}}
    with open_dbus_connection(bus="SESSION") as conn:
        conn.send_and_get_reply(message_bus.RequestName(portal_intel.PORTAL_DEST))
        ready.set()
        while not stop.is_set():
            with contextlib.suppress(TimeoutError):
                msg = conn.receive(timeout=0.2)
                if msg.header.message_type != MessageType.method_call:
                    continue
                member = msg.header.fields.get(jeepney.low_level.HeaderFields.member)
                args = msg.body
                if member == "List" and args[0] in data:
                    conn.send(new_method_return(msg, "as", (list(data[args[0]]),)))
                elif member == "Lookup" and args[0] in data and args[1] in data[args[0]]:
                    conn.send(new_method_return(msg, "a{sas}v", (data[args[0]][args[1]], ("y", 0))))
                elif member == "DeletePermission":
                    deleted.append(tuple(args))
                    conn.send(new_method_return(msg))
                else:
                    conn.send(new_error(msg, "org.freedesktop.portal.Error.NotFound", "s", ("no such table",)))


def test_real_dbus_round_trip(session_bus):
    ready, stop, deleted = threading.Event(), threading.Event(), []
    t = threading.Thread(target=_serve_store, args=(ready, stop, deleted), daemon=True)
    t.start()
    assert ready.wait(5)
    try:
        grants = scan_all_portal_grants()
        assert [(g.table, g.resource_id, g.app_id) for g in grants] == [("devices", "camera", "com.obsproject.Studio")]
        assert revoke_portal_grant("devices", "camera", "com.obsproject.Studio") == (
            True,
            "Revoked 'devices' (camera) portal permission for com.obsproject.Studio.",
        )
        assert deleted == [("devices", "camera", "com.obsproject.Studio")]
        assert revoke_portal_grant("nope", "x", "y", lambda: portal_intel.PermissionStore(timeout=2))[0]
    finally:
        stop.set()
        t.join(2)
    assert os.environ["DBUS_SESSION_BUS_ADDRESS"] == session_bus
