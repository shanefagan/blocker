"""Regressions from the 0.24 review: each of these let through more than Blocker said it did."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from blocker import cli, policy
from blocker.backends import autostart_intel, bwrap, inbound, networks, sandbox_launch
from blocker.backends.networks import Interface, NetworkView, TrustedNetwork
from blocker.backends.ufw import parse_tuple_line
from blocker.helper import privileged_apply as pa
from blocker.models import AppNetworkReport, BwrapProfile, DesktopApp, UfwState

ROOT = Path(__file__).resolve().parent.parent
ROUTER = "2a:70:4e:37:55:28"
HOME_NET = TrustedNetwork("192.168.1.0/24", ROUTER, "Home")
ENO1 = Interface("eno1", ("192.168.1.237/24",), "192.168.1.1", ROUTER)
VPN = Interface("wg0", ("10.8.0.2/24", "fd00::2/64"))
LAN = ("allow any any 0.0.0.0/0 any 192.168.1.0/24 in", False)


# --- a writable real home can't be used to leave the sandbox ---------------------------------------
def test_startup_files_stay_read_only_in_a_real_sandbox(tmp_path, monkeypatch):
    exe = shutil.which("bwrap")
    if not exe or subprocess.run([exe, "--ro-bind", "/", "/", "true"], capture_output=True, check=False).returncode:
        pytest.skip("bwrap can't run here")
    home = tmp_path / "home"
    for rel in (".config/blocker/policy.d", ".local/share/blocker", ".config/fish", "Downloads"):
        (home / rel).mkdir(parents=True)
    (home / ".bashrc").write_text("original\n")
    monkeypatch.setattr(Path, "home", lambda: home)
    prof = BwrapProfile(app_id="org.example.App", home_mode="real_rw")
    argv = bwrap._startup_args(prof, home, ensure_dirs=True)

    def run(script: str) -> str:
        cmd = [exe, "--ro-bind", "/", "/", "--dev", "/dev", "--bind", str(home), str(home), *argv, "--chdir", str(home)]
        return subprocess.run([*cmd, "/bin/sh", "-c", script], capture_output=True, text=True, check=False).stdout

    attempts = """
    t() { sh -c "$1" 2>/dev/null && echo "ESCAPED: $1"; }
    t 'echo x >> .bashrc'; t 'rm .bashrc'; t 'mv .bashrc b'
    t 'echo x > .config/blocker/policy.d/a.yaml'; t 'echo x > .config/autostart/a.desktop'
    t 'echo x > .local/share/applications/a.desktop'; t 'echo x > .config/systemd/user/a.service'
    t 'mv .config c && mkdir -p .config/autostart && echo x > .config/autostart/a.desktop'
    t 'mv .config/systemd s'; t 'mv .local l'; t 'mv .local/share s'
    echo ok > Downloads/f && echo ok > .config/apprc && echo "app can still work"
    """
    assert run(attempts).splitlines() == ["app can still work"]
    assert (home / ".bashrc").read_text() == "original\n" and (home / ".config/apprc").exists()


def test_startup_files_can_be_allowed_but_never_blockers_own(tmp_path):
    prof = BwrapProfile(app_id="org.kde.kate", home_mode="real_rw", protect_startup=False)
    assert bwrap.startup_paths(prof) == list(bwrap.BLOCKER_HOME_DIRS)
    assert bwrap.startup_paths(BwrapProfile(app_id="x", home_mode="sandbox")) == []
    assert any(sev == "danger" and "files.startup" in text for sev, text in bwrap.lint_bwrap_profile(prof))
    assert policy.ACCESS["files.startup"] == ("read-only", "allow")


# --- UFW: every way in counts, not just the first matching rule -------------------------------------
def _port(*rules, ifaces=(ENO1, VPN), address="0.0.0.0"):
    parsed = [parse_tuple_line(f"### tuple ### {text}", i + 1, v6) for i, (text, v6) in enumerate(rules)]
    state = UfwState(enabled_in_conf=True, service_active=True, default_input="DROP", rules=parsed)
    view = inbound.FirewallView("ufw", state, networks=NetworkView(list(ifaces), [HOME_NET]))
    app = DesktopApp(app_id="x", desktop_filename="x.desktop", desktop_path="", name="X", binary_name="x")
    app.net_report = AppNetworkReport(listeners=[("udp", address, 4002)])
    return inbound.inbound_report(app, view).ports[0]


def test_a_later_allow_from_anywhere_is_not_hidden_by_a_lan_rule():
    assert _port(LAN).trusted
    port = _port(LAN, ("allow udp 4002 0.0.0.0/0 any 0.0.0.0/0 in", False))
    assert port.exposed and port.rule == "ufw allow 4002/udp"  # the rule that lets in the most


def test_ipv6_rules_count_for_ipv6_sockets():
    v6 = ("allow udp 4002 ::/0 any ::/0 in", True)
    assert _port(LAN, v6, address="::").exposed
    assert "(IPv6)" in _port(LAN, v6, address="::").rule
    assert _port(LAN, v6, address="0.0.0.0").trusted  # an IPv4-only socket
    assert _port(LAN, v6, address="::", ifaces=(ENO1,)).trusted  # no IPv6 address on this machine


def test_interface_and_source_rules_only_apply_to_what_they_name():
    bridge = Interface("waydroid0", ("192.168.240.1/24",))
    only_bridge = ("allow any any 0.0.0.0/0 any 0.0.0.0/0 in_waydroid0", False)
    assert _port(only_bridge, ifaces=(ENO1, bridge)).firewall == "blocked"
    assert _port(("allow any any 0.0.0.0/0 any 0.0.0.0/0 in_eno1", False)).trusted
    assert _port(("allow any any 0.0.0.0/0 any 0.0.0.0/0 in_wg0", False)).exposed
    one_host = ("deny any any 0.0.0.0/0 any 192.168.1.9 in", False)
    assert _port(one_host, ("allow udp 4002 0.0.0.0/0 any 0.0.0.0/0 in", False)).exposed
    everyone = ("deny any any 0.0.0.0/0 any 0.0.0.0/0 in", False)
    assert _port(everyone, ("allow udp 4002 0.0.0.0/0 any 0.0.0.0/0 in", False)).firewall == "blocked"


def test_an_idle_second_card_shares_its_twins_router(monkeypatch):
    def link(name, addr):
        info = [{"local": addr, "prefixlen": 24, "scope": "global"}]
        return {"ifname": name, "flags": ["UP"], "operstate": "UP", "addr_info": info}

    replies = {
        "route": [{"dev": d, "gateway": "192.168.1.1"} for d in ("eno1", "wlan0")],
        "neigh": [{"dst": "192.168.1.1", "dev": "eno1", "lladdr": ROUTER}],
        "addr": [link("eno1", "192.168.1.237"), link("wlan0", "192.168.1.153")],
    }
    monkeypatch.setattr(networks, "_ip_json", lambda *args: replies[args[0]])
    assert [i.gateway_mac for i in networks.read_interfaces()] == [ROUTER, ROUTER]
    replies["addr"][1] = link("wlan0", "10.0.0.5")  # another network that only shares the gateway's address
    assert networks.read_interfaces()[1].gateway_mac == ""


# --- the rest ---------------------------------------------------------------------------------------
def test_internet_only_without_pasta_gets_no_network(monkeypatch):
    monkeypatch.setattr(sandbox_launch, "pasta_command", lambda: None)
    prof = BwrapProfile(app_id="x", exec_cmd="true", network_isolation="pasta", dbus_session=False)
    with sandbox_launch.prepare_launch(prof) as launch:
        assert "--unshare-net" in launch.argv and "--share-net" not in launch.argv
        assert any("without any network" in w for w in launch.warnings)


def test_a_rollback_that_failed_halfway_can_be_tried_again(tmp_path, monkeypatch):
    monkeypatch.setattr(pa, "journal_log", lambda *a, **k: None)
    target = tmp_path / "file"
    target.write_text("old")
    tx = pa.Transaction.new("1000", tmp_path)
    tx.snapshot_file(target)
    target.write_text("new")
    tx.record_post_state()
    tx.manifest["status"] = "applied"
    tx.save()
    real = pa._atomic_write_nofollow

    def full(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(pa, "_atomic_write_nofollow", full)
    assert not pa.rollback_transaction(tx.txid, "1000", tx_root=tmp_path)["ok"]
    monkeypatch.setattr(pa, "_atomic_write_nofollow", real)
    assert pa.rollback_transaction(tx.txid, "1000", tx_root=tmp_path)["ok"]
    assert target.read_text() == "old"
    assert not pa.rollback_transaction(tx.txid, "1000", tx_root=tmp_path)["ok"]  # and only once


def test_signal_is_not_signalrgb():
    raw = autostart_intel.BackgroundUnitInfo("autostart", "signalrgb.desktop", "/x", "/opt/signalrgb/SignalRgb")
    wrapped = autostart_intel.BackgroundUnitInfo(
        "autostart", "signalrgb.desktop", "/x", "/usr/bin/blocker-bwrap-exec --app-id signalrgb -- --silent"
    )
    match = autostart_intel.match_background_units_for_app
    for unit in (raw, wrapped):
        assert match("signal", "signal.desktop", "signal-desktop", [unit]) == []
        assert match("signalrgb", "signalrgb.desktop", "SignalRgb", [unit]) == [unit]


def test_digest_records_use_under_a_profile(monkeypatch):
    seen = []
    monkeypatch.setattr(cli, "_record_confined_use", lambda: seen.append(1))
    assert cli.main(["digest"]) == 0 and seen


def test_blockers_profile_allows_every_tool_the_app_runs():
    """A tool missing here fails silently in the confined app and works in blockerctl."""
    profile = ROOT / "packaging" / "apparmor" / "blocker"
    if not profile.is_file():
        pytest.skip("packaging/ isn't in this source tree")
    allowed = set(re.findall(r"^  /usr/bin/([\w.-]+)\*? (?:ix|p?ux),", profile.read_text(), re.M))
    elsewhere = {
        "aa-exec", "aa-install", "firewall-cmd", "ufw", "semodule",  # only looked for, or run by the root helper
        "notify-send", "busctl", "blocker",
        "ssh-keygen", "dconf", "gsettings",  # run by blocker-bwrap-exec from a menu, or inside a sandbox
    }  # fmt: skip
    used: set[str] = set()
    for src in (ROOT / "blocker").rglob("*.py"):
        if "helper" not in src.parts:
            used |= set(re.findall(r'shutil\.which\("([\w.-]+)"', src.read_text()))
    assert used - allowed - elsewhere == set()
