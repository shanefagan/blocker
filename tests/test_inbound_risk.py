"""Incoming connections per app (ports, usual services, firewall verdicts), inbound policy and risk."""

from __future__ import annotations

import json
import textwrap

import pytest

from blocker import cli, plan, policy, policy_render
from blocker.backends import inbound, risk
from blocker.backends.firewalld import FirewalldService, FirewalldState, FirewalldZone
from blocker.models import (
    AppNetworkReport,
    AppPrivilegeReport,
    DesktopApp,
    PortalGrantEntry,
    PrivilegeTier,
    UfwAppPreset,
    UfwRule,
    UfwState,
)


def _app(app_id="org.example.App", listeners=(), **kw) -> DesktopApp:
    base = {"desktop_filename": f"{app_id}.desktop", "desktop_path": "", "name": "App", "binary_name": "app"}
    base.update(kw)
    app = DesktopApp(app_id=app_id, **base)
    app.net_report = AppNetworkReport(listeners=list(listeners))
    return app


def _rule(action="allow", port="", proto="any", src="0.0.0.0/0", app_name="", index=1) -> UfwRule:
    return UfwRule(
        index=index,
        ipv6=False,
        action=action,
        direction="in",
        protocol=proto,
        dst_port=port,
        dst_addr="0.0.0.0/0",
        src_port="any",
        src_addr=src,
        app_name=app_name,
    )


def _ufw(*rules, default="DROP", on=True, presets=()) -> inbound.FirewallView:
    state = UfwState(
        enabled_in_conf=on, service_active=on, default_input=default, rules=list(rules), app_presets=list(presets)
    )
    return inbound.FirewallView(backend="ufw", ufw=state)


def _policy(layers_root, app_id: str, body: str) -> None:
    d = layers_root / "user" / "policy.d"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{app_id}.yaml").write_text(textwrap.dedent(body))
    policy_render._cache.update(sig=None, store=None)


# --- known ports ----------------------------------------------------------------------------------
def test_known_ports_name_the_usual_service():
    assert inbound.port_info(22, "tcp").name == "SSH"
    assert inbound.port_info(6890, "udp").name == "BitTorrent"
    assert inbound.port_info(22, "udp") is None
    assert inbound.port_info(5353, "udp").discovery
    for info in inbound.KNOWN_PORTS:
        assert 1 <= info.lo <= info.hi <= 65535 and info.proto in ("tcp", "udp", "both"), info


def test_expected_service_matches_the_app():
    ssh = inbound.port_info(22, "tcp")
    assert inbound.expected_for(ssh, _app("sshd", binary_name="sshd")) is True
    assert inbound.expected_for(ssh, _app("org.example.Game", binary_name="game")) is False
    assert inbound.expected_for(inbound.port_info(5353, "udp"), _app()) is None  # discovery: anyone may
    assert inbound.expected_for(None, _app()) is None


# --- firewall verdicts ----------------------------------------------------------------------------
def test_ufw_verdicts_follow_rule_order_and_the_default():
    view = _ufw(_rule("deny", "6881", "tcp", index=1), _rule("allow", "6881:6889", "tcp", index=2))
    assert inbound.firewall_verdict(view, 6881, "tcp")[0] == "blocked"
    assert inbound.firewall_verdict(view, 6885, "tcp") == ("allowed", "ufw allow 6881:6889/tcp")
    assert inbound.firewall_verdict(view, 6885, "udp")[0] == "blocked"  # falls to the default
    assert inbound.firewall_verdict(_ufw(default="ACCEPT"), 9, "tcp")[0] == "open"
    assert inbound.firewall_verdict(_ufw(on=False), 9, "tcp") == ("open", "UFW is off")

    lan = _ufw(_rule("allow", src="192.168.1.0/24"))
    verdict, text = inbound.firewall_verdict(lan, 27036, "udp")
    assert verdict == "allowed" and "from 192.168.1.0/24" in text


def test_ufw_app_presets_count():
    preset = UfwAppPreset(
        name="KDE Connect", title="", description="", ports="1714:1764/udp|1714:1764/tcp", source_file=""
    )
    view = _ufw(_rule(app_name="KDE Connect"), presets=[preset])
    assert inbound.firewall_verdict(view, 1716, "udp")[0] == "allowed"
    assert inbound.firewall_verdict(view, 1800, "udp")[0] == "blocked"


def test_firewalld_verdicts():
    fw = FirewalldState(
        running=True,
        default_zone="home",
        zones={"home": FirewalldZone("home", ports=[("6881", "tcp")], services=["ssh"])},
        services={"ssh": FirewalldService("ssh", ports=[("22", "tcp")])},
    )
    view = inbound.FirewallView(backend="firewalld", firewalld=fw)
    assert inbound.firewall_verdict(view, 6881, "tcp")[0] == "allowed"
    assert inbound.firewall_verdict(view, 22, "tcp")[0] == "allowed"
    assert inbound.firewall_verdict(view, 8080, "tcp")[0] == "blocked"
    fw.zones["home"].target = "ACCEPT"
    assert inbound.firewall_verdict(view, 8080, "tcp")[0] == "allowed"
    assert inbound.firewall_verdict(inbound.FirewallView(backend="nftables"), 1, "tcp")[0] == "unknown"


# --- per-app report -------------------------------------------------------------------------------
def test_inbound_report_scopes_ports_and_skips_client_sockets(_isolated_policy_layers):
    app = _app(
        "org.kde.ktorrent",
        binary_name="ktorrent",
        listeners=[
            ("tcp", "0.0.0.0", 6881),
            ("tcp", "::", 6881),  # same port on IPv6: one row
            ("udp", "0.0.0.0", 5353),
            ("tcp", "127.0.0.1", 9999),
            ("udp", "0.0.0.0", 45000),  # ephemeral, unknown: a client socket
            ("tcp", "192.168.1.5", 8080),
        ],
    )
    report = inbound.inbound_report(app, _ufw(_rule("allow", "6881", "tcp")))
    got = {(p.port, p.scope, p.firewall) for p in report.ports}
    assert got == {
        (6881, "network", "allowed"),
        (5353, "network", "blocked"),
        (9999, "local", "local"),
        (8080, "address", "blocked"),
    }
    torrent = next(p for p in report.ports if p.port == 6881)
    assert torrent.service.name == "BitTorrent" and torrent.expected is True and torrent.reachable
    assert [p.port for p in report.services] == [6881]
    assert report.ports[0].port == 6881  # reachable first
    assert json.dumps([p.as_dict() for p in report.ports])


def test_unreadable_firewall_counts_as_reachable():
    report = inbound.inbound_report(_app(listeners=[("tcp", "0.0.0.0", 8080)]), inbound.FirewallView("nftables"))
    assert report.ports[0].firewall == "unknown" and report.ports[0].reachable


# --- policy key -----------------------------------------------------------------------------------
def test_inbound_policy_entries_are_checked_and_normalized():
    got = policy._check_inbound(
        [6881, "7881/udp", {"port": "6881-6889", "proto": "both"}, {"port": 22, "from": "192.168.1.7/24"}], "x"
    )
    assert got == [
        {"port": "6881", "proto": "tcp", "from": "any"},
        {"port": "7881", "proto": "udp", "from": "any"},
        {"port": "6881-6889", "proto": "both", "from": "any"},
        {"port": "22", "proto": "tcp", "from": "192.168.1.0/24"},
    ]
    bad_entries = (
        0,
        70000,
        "9-1",
        "80/sctp",
        True,
        {"port": 1, "proto": "sctp"},
        {"port": 1, "from": "lan"},
        {"port": 1, "x": 1},
    )
    for bad in bad_entries:
        with pytest.raises(policy.PolicyError):
            policy._check_inbound([bad], "inbound")


def test_policy_inbound_resolves_and_survives_user_edits(_isolated_policy_layers):
    root = _isolated_policy_layers
    _policy(root, "org.example.App", "app: org.example.App\npermissions:\n  inbound:\n    - 6881\n")
    app = _app()
    assert inbound.policy_inbound(app) == [{"port": "6881", "proto": "tcp", "from": "any"}]

    policy_render.add_user_inbound("org.example.App", {"port": 6881, "proto": "udp"})
    policy_render.add_user_inbound("org.example.App", {"port": 6881, "proto": "udp"})  # no duplicate
    policy_render._cache.update(sig=None, store=None)
    entries = inbound.policy_inbound(app)
    assert entries == [
        {"port": "6881", "proto": "tcp", "from": "any"},
        {"port": "6881", "proto": "udp", "from": "any"},
    ]
    report = inbound.inbound_report(_app(listeners=[("udp", "0.0.0.0", 6881)]), _ufw())
    assert report.ports[0].in_policy

    # A later permission change through the UI keeps the inbound list
    policy.write_user_policy("org.example.App", {"display.x11": "block"})
    policy_render._cache.update(sig=None, store=None)
    assert len(inbound.policy_inbound(app)) == 2


# --- plan -----------------------------------------------------------------------------------------
def test_plan_opens_blocked_inbound_ports(_isolated_policy_layers):
    _policy(
        _isolated_policy_layers,
        "org.example.App",
        "app: org.example.App\npermissions:\n  inbound:\n    - 6881/both\n    - {port: 22, from: 192.168.1.0/24}\n",
    )
    apps = [_app()]
    p = plan.build_plan(apps, {}, firewall=_ufw(_rule("allow", "22", "tcp", src="192.168.1.0/24")))
    (item,) = p.items
    assert item.layer == "firewall" and item.needs_root and "6881/tcp+udp" in item.change
    assert "org.example.App.yaml" in item.reason
    argvs = [a.argv for a in item.actions]
    assert [a.kind for a in item.actions] == ["ufw_cmd", "ufw_cmd"]
    assert any("tcp" in argv and "6881" in argv for argv in argvs) and any("udp" in argv for argv in argvs)

    # Already allowed: nothing to do
    allowed = _ufw(_rule("allow", "6881"), _rule("allow", "22", "tcp", src="192.168.1.0/24", index=2))
    assert plan.build_plan(apps, {}, firewall=allowed).items == []

    # Multiple inbound ports on one app must stay distinguishable in still_planned()
    _policy(
        _isolated_policy_layers,
        "org.example.App",
        "app: org.example.App\npermissions:\n  inbound:\n    - 6881/tcp\n    - 22/tcp\n",
    )
    both_blocked = plan.build_plan(apps, {}, firewall=_ufw())
    assert len(both_blocked.items) == 2
    only_22_left = plan.build_plan(apps, {}, firewall=_ufw(_rule("allow", "6881", "tcp")))
    remaining = plan.still_planned(both_blocked.items, only_22_left)
    assert len(remaining) == 1 and "22/tcp" in remaining[0].change

    # No firewall / firewall off: reachable already, a note only
    for view in (inbound.FirewallView("none"), _ufw(on=False)):
        p = plan.build_plan(apps, {}, firewall=view)
        assert p.items == [] and any("reachable already" in n for n in p.notes)
    # Without a firewall view the plan leaves the firewall alone
    assert plan.build_plan(apps, {}).items == []


def test_plan_uses_firewalld_zone(_isolated_policy_layers):
    _policy(_isolated_policy_layers, "org.example.App", "app: org.example.App\npermissions:\n  inbound:\n    - 6881\n")
    fw = FirewalldState(running=True, default_zone="home", zones={"home": FirewalldZone("home")})
    p = plan.build_plan([_app()], {}, firewall=inbound.FirewallView(backend="firewalld", firewalld=fw))
    (item,) = p.items
    assert item.actions[0].argv == ["firewall-cmd", "--permanent", "--zone=home", "--add-port=6881/tcp"]


# --- risk -----------------------------------------------------------------------------------------
def _risky_app(**kw) -> DesktopApp:
    app = _app(listeners=[("tcp", "0.0.0.0", 27036)], binary_name="steam", **kw)
    app.net_report.uses_network = True
    return app


def test_risk_levels_add_up_and_explain_themselves():
    quiet = risk.assess(_app(), "Sandbox + kernel")
    assert quiet.level == "low" and quiet.score == 0

    app = _risky_app(display_session="xwayland")
    report = inbound.inbound_report(app, _ufw(_rule("allow")))
    r = risk.assess(app, "None", report)
    assert r.level == "high" and r.score == 3 + 1 + 2 + 1
    assert r.reasons[0].startswith("other machines can connect to it (27036/tcp)")
    assert r.as_dict()["level"] == "high"

    # The same app behind a firewall that blocks it, sandboxed: medium at most
    blocked = inbound.inbound_report(app, _ufw())
    assert risk.assess(app, "Sandboxed", blocked).level == "low"


def test_root_and_outside_instances_raise_risk():
    root = _app()
    root.priv_report = AppPrivilegeReport(tier=PrivilegeTier.ROOT)
    assert risk.assess(root, "None").level == "high"
    assert "a copy is running outside its sandbox" in risk.assess(_app(), "⚠ Outside").reasons


def test_discovery_listeners_count_less_than_services():
    app = _app(listeners=[("udp", "0.0.0.0", 5353)])
    r = risk.assess(app, "Kernel", inbound.inbound_report(app, _ufw(_rule("allow"))))
    assert r.score == 1 and "local network discovery" in r.reasons[0]


def test_sensitive_portal_grants_and_autostart_count():
    app = _app()
    app.portal_grants = [PortalGrantEntry("screencast", "Screen cast", "", "org.example.App", sensitive=True)]
    app.background_helpers = [object()]
    r = risk.assess(app, "Kernel")
    assert r.score == 2 and any("Screen cast" in why for why in r.reasons)


def test_app_risk_uses_the_profile_the_kernel_applies():
    from blocker.models import AppArmorProfile

    prof = AppArmorProfile(
        filename="app", file_path="/etc/apparmor.d/app", profile_name="app", attachment="/usr/bin/app"
    )
    app = _app(matched_apparmor=["app"])
    r, report = risk.app_risk(app, {"app": prof}, _ufw())
    assert r.level == "low" and report.ports == []
    r2, _ = risk.app_risk(app, {"app": prof}, _ufw(), apparmor=False)
    assert r2.score > r.score


# --- CLI ------------------------------------------------------------------------------------------
def test_cli_risk(monkeypatch, capsys):
    apps = [_risky_app(app_id="steam", name="Steam"), _app("org.example.Quiet", name="Quiet")]
    monkeypatch.setattr(cli, "_discover", lambda: (apps, {}))
    monkeypatch.setattr(inbound, "load_firewall_view", lambda: _ufw(_rule("allow")))
    assert cli.main(["--risk"]) == 0
    out = capsys.readouterr().out
    assert out.index("Steam") < out.index("Quiet") and "other machines can connect" in out
    assert "1 high" not in out or "high" in out

    assert cli.main(["--risk", "steam", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["app_id"] == "steam" and doc["inbound"][0]["port"] == 27036 and doc["level"] in risk.LEVELS

    assert cli.main(["--risk", "steam"]) == 0
    assert "Incoming connections:" in capsys.readouterr().out
    assert cli.main(["--risk", "nope"]) == 1
