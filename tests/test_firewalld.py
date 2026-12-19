"""firewalld: reading zones over D-Bus, staged commands, and the helper's validation and rollback."""

from __future__ import annotations

import json
from typing import ClassVar

import pytest

from blocker.backends import firewalld as fw
from blocker.backends.polkit import collect_batch_warnings
from blocker.helper import privileged_apply as pa
from blocker.models import PrivilegedAction

jeepney = pytest.importorskip("jeepney")


def _err(name):
    from jeepney import DBusAddress, new_error, new_method_call
    from jeepney.wrappers import DBusErrorResponse

    return DBusErrorResponse(new_error(new_method_call(DBusAddress("/x", "x.y", "x.y"), "Call"), name))


class FakeFirewalld:
    """Replies shaped like jeepney's: a{sv} values arrive as (signature, value) pairs."""

    old_api = False
    calls: ClassVar[list] = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def call(self, interface, method, signature="", *args):
        type(self).calls.append(method)
        if method == "getDefaultZone":
            return "public"
        if method == "getActiveZones":
            return {"public": {"interfaces": ["wlan0"]}, "trusted": {"interfaces": ["tailscale0"]}}
        if method == "getZoneSettings2":
            if self.old_api:
                raise _err("org.freedesktop.DBus.Error.UnknownMethod")
            if args[0] == "public":
                return {
                    "target": ("s", "default"),
                    "services": ("as", ["ssh", "dhcpv6-client"]),
                    "ports": ("a(ss)", [("1714-1764", "tcp"), ("1714-1764", "udp")]),
                    "rules_str": ("as", ['rule family="ipv4" source address="10.0.0.0/8" accept']),
                }
            return {"target": ("s", "ACCEPT")}
        if method == "getServices":
            return ["ssh"]
        if method == "getPorts":
            return [["8080", "tcp"]]
        if method == "getRichRules":
            return []
        if method == "listServices":
            return ["ssh", "http", "dhcpv6-client"]
        if method == "getServiceSettings2":
            ports = {"ssh": [("22", "tcp")], "dhcpv6-client": [("546", "udp")]}
            return {"short": ("s", args[0].upper()), "ports": ("a(ss)", ports.get(args[0], []))}
        raise AssertionError(method)


def test_reads_zones_services_and_ports():
    st = fw.load_firewalld_state(FakeFirewalld)
    assert st.running and st.error == ""
    assert st.shown_zones == ["public", "trusted"]
    pub = st.zones["public"]
    assert pub.services == ["ssh", "dhcpv6-client"]
    assert pub.ports == [("1714-1764", "tcp"), ("1714-1764", "udp")]
    assert pub.rich_rules and pub.target == "default"
    assert st.zones["trusted"].target == "ACCEPT"
    assert st.services["ssh"].ports_label == "22/tcp"
    assert st.available_services == ["dhcpv6-client", "http", "ssh"]


def test_falls_back_to_the_pre_0_9_api():
    class Old(FakeFirewalld):
        old_api = True

    st = fw.load_firewalld_state(Old)
    assert st.zones["public"].services == ["ssh"] and st.zones["public"].ports == [("8080", "tcp")]


@pytest.mark.parametrize(
    ("error", "message"),
    [
        ("org.freedesktop.DBus.Error.ServiceUnknown", "firewalld is not running"),
        ("org.freedesktop.DBus.Error.AccessDenied", "refused to share its settings"),
    ],
)
def test_errors_read_as_sentences(error, message):
    class Broken(FakeFirewalld):
        def call(self, *a, **k):
            raise _err(error)

    st = fw.load_firewalld_state(Broken)
    assert not st.running and message in st.error


def test_no_system_bus(monkeypatch):
    class Gone:
        def __enter__(self):
            raise fw.FirewalldUnavailable("no system bus (refused)")

        def __exit__(self, *exc):
            return None

    assert fw.load_firewalld_state(Gone).error == "no system bus (refused)"


def test_argv_builders_validate_and_invert():
    argv = fw.build_firewalld_argv("add", "public", port="1714:1764", proto="tcp")
    assert argv == ["firewall-cmd", "--permanent", "--zone=public", "--add-port=1714-1764/tcp"]
    assert fw.inverse_firewalld_argv(argv)[3] == "--remove-port=1714-1764/tcp"
    svc = fw.build_firewalld_argv("remove", "home", service="ssh")
    assert fw.inverse_firewalld_argv(svc)[3] == "--add-service=ssh"
    assert fw.describe_argv(svc) == "firewalld: Stop allowing service ssh in zone home"
    for bad in (
        {"port": "0", "proto": "tcp"},
        {"port": "70000", "proto": "tcp"},
        {"port": "90-80", "proto": "tcp"},
        {"port": "80", "proto": "icmp"},
        {"service": "ssh; rm -rf /"},
    ):
        with pytest.raises(ValueError):
            fw.build_firewalld_argv("add", "public", **bad)
    with pytest.raises(ValueError):
        fw.build_firewalld_argv("add", "a-zone-name-that-is-too-long", service="ssh")


def test_removing_ssh_warns():
    act = PrivilegedAction(
        kind="firewalld_cmd", description="x", argv=fw.build_firewalld_argv("remove", "public", service="ssh")
    )
    assert any("remote sessions" in w for w in collect_batch_warnings([act]))


# --- the root helper --------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "argv",
    [
        ["firewall-cmd", "--permanent", "--zone=public", "--add-port=8080/tcp"],
        ["firewall-cmd", "--permanent", "--zone=home", "--remove-service=ssh"],
        ["firewall-cmd", "--permanent", "--zone=work", "--add-port=1714-1764/udp"],
    ],
)
def test_helper_accepts_port_and_service_changes(argv):
    pa.validate_action({"kind": "firewalld_cmd", "argv": argv})


@pytest.mark.parametrize(
    "argv",
    [
        ["firewall-cmd", "--zone=public", "--add-port=8080/tcp"],  # runtime only: the helper adds that itself
        ["firewall-cmd", "--permanent", "--zone=public", "--add-rich-rule=rule family=ipv4 accept"],
        ["firewall-cmd", "--permanent", "--zone=public", "--set-target=ACCEPT"],
        ["firewall-cmd", "--permanent", "--zone=../../etc", "--add-service=ssh"],
        ["firewall-cmd", "--permanent", "--zone=public", "--add-port=99999/tcp"],
        ["firewall-cmd", "--permanent", "--zone=public", "--add-port=8080/tcp", "--add-service=ssh"],
        ["firewall-cmd", "--permanent", "--zone=public", "--panic-on"],
        ["iptables", "--permanent", "--zone=public", "--add-port=8080/tcp"],
    ],
)
def test_helper_refuses_everything_else(argv):
    with pytest.raises(ValueError):
        pa.validate_action({"kind": "firewalld_cmd", "argv": argv})


@pytest.fixture
def fake_firewalld_root(tmp_path, monkeypatch):
    zones = tmp_path / "etc" / "firewalld" / "zones"
    zones.mkdir(parents=True)
    monkeypatch.setattr(pa, "FIREWALLD_ZONES_DIR", zones)
    monkeypatch.setattr(pa, "STATE_DIR", tmp_path / "var" / "lib" / "blocker")
    monkeypatch.setattr(pa, "journal_log", lambda *a, **k: None)
    monkeypatch.setattr(pa, "_tool", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(pa.shutil, "which", lambda name, path=None: f"/usr/bin/{name}")
    ran: list[list[str]] = []

    def run(argv, timeout=30):
        ran.append(argv)
        if "--fail" in " ".join(argv) or argv[-1] == "--add-port=6666/tcp":
            return False, "Error: INVALID_PORT"
        if "--permanent" in argv:  # firewalld writes the zone file
            (zones / f"{argv[2].removeprefix('--zone=')}.xml").write_text(f"<zone>{argv[3]}</zone>")
        return True, ""

    monkeypatch.setattr(pa, "_run_checked", run)
    return zones, ran


def _fw(item, zone="public"):
    return {
        "kind": "firewalld_cmd",
        "description": item,
        "argv": ["firewall-cmd", "--permanent", f"--zone={zone}", item],
    }


def test_helper_applies_permanently_and_to_the_running_firewall(fake_firewalld_root, tmp_path):
    zones, ran = fake_firewalld_root
    out = pa.apply_plan([_fw("--add-port=8080/tcp")], uid="1000", tx_root=tmp_path / "tx")
    assert out["ok"], out
    assert ran == [
        ["/usr/bin/firewall-cmd", "--permanent", "--zone=public", "--add-port=8080/tcp"],
        ["/usr/bin/firewall-cmd", "--zone=public", "--add-port=8080/tcp"],
    ]
    manifest = json.loads((tmp_path / "tx" / out["txid"] / "manifest.json").read_text())
    assert str(zones / "public.xml") in manifest["files"]


def test_helper_restores_the_zone_file_and_reloads_on_failure(fake_firewalld_root, tmp_path):
    zones, ran = fake_firewalld_root
    (zones / "home.xml").write_text("<zone>original</zone>")
    out = pa.apply_plan(
        [_fw("--add-service=http", zone="home"), _fw("--add-port=8080/tcp"), _fw("--add-port=6666/tcp", zone="work")],
        uid="1000",
        tx_root=tmp_path / "tx",
    )
    assert not out["ok"] and out["rolled_back"]
    assert (zones / "home.xml").read_text() == "<zone>original</zone>"
    assert not (zones / "public.xml").exists()  # created by the batch, so removed again
    assert ran[-1] == ["/usr/bin/firewall-cmd", "--reload"]


def test_history_records_the_inverse(tmp_path, monkeypatch):
    from blocker.backends.history_db import build_inverse_privileged_actions

    act = PrivilegedAction(
        kind="firewalld_cmd", description="d", argv=fw.build_firewalld_argv("add", "public", service="http")
    )
    [(_, meta)] = build_inverse_privileged_actions([act])
    inv = meta["inverse_actions"][0]
    assert inv["argv"][3] == "--remove-service=http"


def test_real_dbus_round_trip(session_bus):
    """The a{sv} and a(ss) shapes as jeepney really delivers them, through a fake firewalld service."""
    import contextlib
    import threading

    from jeepney import MessageType, new_error, new_method_return
    from jeepney.bus_messages import message_bus
    from jeepney.io.blocking import open_dbus_connection
    from jeepney.low_level import HeaderFields

    ready, stop = threading.Event(), threading.Event()

    def serve():
        replies = {
            "getDefaultZone": ("s", ("public",)),
            "getActiveZones": ("a{sa{sas}}", ({"public": {"interfaces": ["eth0"]}},)),
            "getZoneSettings2": ("a{sv}", ({"services": ("as", ["ssh"]), "ports": ("a(ss)", [("8080", "tcp")])},)),
            "listServices": ("as", (["ssh", "http"],)),
            "getServiceSettings2": ("a{sv}", ({"ports": ("a(ss)", [("22", "tcp")]), "short": ("s", "SSH")},)),
        }
        with open_dbus_connection(bus="SESSION") as conn:
            conn.send_and_get_reply(message_bus.RequestName(fw.BUS_NAME))
            ready.set()
            while not stop.is_set():
                with contextlib.suppress(TimeoutError):
                    msg = conn.receive(timeout=0.2)
                    if msg.header.message_type != MessageType.method_call:
                        continue
                    member = msg.header.fields.get(HeaderFields.member)
                    if member in replies:
                        conn.send(new_method_return(msg, *replies[member]))
                    else:
                        conn.send(new_error(msg, "org.freedesktop.DBus.Error.UnknownMethod"))

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    assert ready.wait(5)
    try:
        st = fw.load_firewalld_state(lambda: fw.FirewalldClient(bus="SESSION"))
    finally:
        stop.set()
        t.join(2)
    assert st.error == "" and st.default_zone == "public"
    assert st.zones["public"].services == ["ssh"] and st.zones["public"].ports == [("8080", "tcp")]
    assert st.services["ssh"].ports_label == "22/tcp" and st.services["ssh"].short == "SSH"
