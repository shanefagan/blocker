"""Trusted networks: which networks this machine is on, which you trust, and what that does to risk."""

from __future__ import annotations

import pytest

from blocker import cli
from blocker.backends import inbound, networks, risk
from blocker.backends.networks import Interface, NetworkView, TrustedNetwork
from blocker.models import AppNetworkReport, DesktopApp, UfwRule, UfwState

ROUTER = "2a:70:4e:37:55:28"
HOME = TrustedNetwork("192.168.1.0/24", ROUTER, "Home")
ENO1 = Interface("eno1", ("192.168.1.237/24", "fd50:95a4:be26:db15::2/64"), "192.168.1.1", ROUTER)
WLAN0 = Interface("wlan0", ("192.168.1.153/24",), "192.168.1.1", ROUTER)


def test_a_port_only_the_trusted_network_reaches():
    view = NetworkView([ENO1, WLAN0], [HOME])
    assert view.only_trusted_reach("0.0.0.0") == HOME
    assert view.only_trusted_reach("*") == HOME
    assert view.only_trusted_reach("192.168.1.153") == HOME
    assert view.only_trusted_reach("224.0.0.251") == HOME  # multicast: every interface, all trusted

    # a bridge to this machine's containers doesn't make anything less private ...
    docker = Interface("docker0", ("172.17.0.1/16",))
    assert NetworkView([ENO1, docker], [HOME]).only_trusted_reach("0.0.0.0") == HOME
    # ... a VPN or a public IPv6 address does, and so does nothing being trusted
    vpn = Interface("wg0", ("10.8.0.2/24",))
    assert NetworkView([ENO1, vpn], [HOME]).only_trusted_reach("0.0.0.0") is None
    assert NetworkView([ENO1, vpn], [HOME]).only_trusted_reach("192.168.1.237") == HOME
    public6 = Interface("eno1", ("192.168.1.237/24", "2a02:8084::5/64"), "192.168.1.1", ROUTER)
    assert NetworkView([public6], [HOME]).only_trusted_reach("0.0.0.0") is None
    assert NetworkView([ENO1, WLAN0], []).only_trusted_reach("0.0.0.0") is None


def test_trust_follows_the_router():
    cafe = Interface("wlan0", ("192.168.1.40/24",), "192.168.1.1", "de:ad:be:ef:00:01")
    assert NetworkView([cafe], [HOME]).only_trusted_reach("0.0.0.0") is None
    anywhere = TrustedNetwork("192.168.1.0/24")  # trusted behind any router
    assert NetworkView([cafe], [anywhere]).only_trusted_reach("0.0.0.0") == anywhere


def test_a_firewall_rule_limited_to_the_trusted_network():
    view = NetworkView([ENO1, Interface("wg0", ("10.8.0.2/24",))], [HOME])
    assert view.only_trusted_reach("0.0.0.0") is None
    assert view.trusted_source("192.168.1.0/24") == HOME
    assert view.trusted_source("192.168.1.10") == HOME
    assert view.trusted_source("192.168.0.0/16") is None  # wider than the trusted range
    assert view.trusted_source("") is None
    away = NetworkView([Interface("wlan0", ("10.0.0.5/24",), "10.0.0.1", "aa:bb:cc:dd:ee:ff")], [HOME])
    assert away.trusted_source("192.168.1.0/24") is None  # not on the trusted network now


def test_interfaces_come_from_ip_json(monkeypatch):
    replies = {
        ("route", "show", "default"): [{"dst": "default", "gateway": "192.168.1.1", "dev": "eno1"}],
        ("neigh", "show"): [{"dst": "192.168.1.1", "dev": "eno1", "lladdr": ROUTER, "state": ["REACHABLE"]}],
        ("addr", "show"): [
            {"ifname": "lo", "flags": ["LOOPBACK", "UP"], "addr_info": [{"local": "127.0.0.1", "prefixlen": 8}]},
            {
                "ifname": "eno1",
                "flags": ["UP"],
                "operstate": "UP",
                "addr_info": [
                    {"family": "inet", "local": "192.168.1.237", "prefixlen": 24, "scope": "global"},
                    {"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"},
                ],
            },
            {"ifname": "wlan0", "flags": [], "operstate": "DOWN", "addr_info": []},
        ],
    }
    monkeypatch.setattr(networks, "_ip_json", lambda *args: replies.get(args, []))
    assert networks.read_interfaces() == [Interface("eno1", ("192.168.1.237/24",), "192.168.1.1", ROUTER)]


def test_trusting_and_untrusting_are_saved():
    view = NetworkView([ENO1, WLAN0], [])
    assert networks.current_networks(view) == [TrustedNetwork("192.168.1.0/24", ROUTER)]
    entry = networks.trust("192.168.1.5/24", view, "Home")
    assert entry == HOME and networks.trusted_networks() == [HOME]
    networks.trust("10.0.0.0/8", view)
    assert [t.cidr for t in networks.trusted_networks()] == ["192.168.1.0/24", "10.0.0.0/8"]
    assert networks.trusted_networks()[1].gateway_mac == ""  # not on it now: behind any router
    assert networks.untrust("10.0.0.0/8") and not networks.untrust("10.0.0.0/8")
    with pytest.raises(ValueError):
        networks.trust("not-a-network", view)


def _app_listening(*listeners) -> DesktopApp:
    app = DesktopApp(
        app_id="steam", desktop_filename="steam.desktop", desktop_path="", name="Steam", binary_name="steam"
    )
    app.net_report = AppNetworkReport(listeners=list(listeners))
    return app


def _lan_rule() -> UfwRule:
    return UfwRule(
        index=1,
        ipv6=False,
        action="allow",
        direction="in",
        protocol="any",
        dst_port="any",
        dst_addr="0.0.0.0/0",
        src_port="any",
        src_addr="192.168.1.0/24",
    )


def test_risk_counts_a_trusted_network_much_less():
    app = _app_listening(("tcp", "0.0.0.0", 27036))
    state = UfwState(enabled_in_conf=True, service_active=True, default_input="DROP", rules=[_lan_rule()])
    untrusted = inbound.FirewallView(backend="ufw", ufw=state)
    (part,) = risk._inbound_reasons(inbound.inbound_report(app, untrusted))
    assert part.points == 3 and "other machines" in part.text()

    view = inbound.FirewallView(backend="ufw", ufw=state, networks=NetworkView([ENO1, WLAN0], [HOME]))
    report = inbound.inbound_report(app, view)
    assert report.ports[0].trusted == "Home (192.168.1.0/24)" and not report.ports[0].exposed
    assert "your trusted network Home (192.168.1.0/24)" in report.ports[0].summary()
    (part,) = risk._inbound_reasons(report)
    assert part.points == 1 and "trusted network Home (192.168.1.0/24)" in part.text()
    assert report.ports[0].as_dict()["trusted_network"] == "Home (192.168.1.0/24)"


def test_cli_lists_and_trusts_networks(monkeypatch, capsys):
    monkeypatch.setattr(networks, "read_interfaces", lambda: [ENO1, WLAN0])
    networks._cache.clear()
    assert cli.main(["networks"]) == 0
    out = capsys.readouterr().out
    assert "eno1" in out and "not trusted" in out and "--trust current" in out
    assert cli.main(["networks", "--trust", "current", "--name", "Home"]) == 0
    out = capsys.readouterr().out
    assert f"Trusted Home (192.168.1.0/24) behind router {ROUTER}" in out
    assert "trusted: Home (192.168.1.0/24)" in out
    assert cli.main(["networks", "--trust", "nonsense"]) == 1
    assert cli.main(["networks", "--untrust", "192.168.1.0/24"]) == 0
    assert "No longer trusted" in capsys.readouterr().out
