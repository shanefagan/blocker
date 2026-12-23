"""AppArmor features only exist where AppArmor is usable; Bubblewrap always stands on its own."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from blocker import suggestions as sg
from blocker.backends import apparmor, mac, system_posture
from blocker.models import BwrapProfile


def test_apparmor_needs_the_kernel_and_its_tools(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(apparmor, "APPARMOR_DIR", tmp_path)
    monkeypatch.setattr(mac.shutil, "which", lambda name, path=None: f"/usr/sbin/{name}")
    monkeypatch.setattr(apparmor, "is_apparmor_lsm_enabled", lambda: True)
    assert mac.detect_mac_support() == mac.MacSupport(apparmor=True)
    monkeypatch.setattr(apparmor, "is_apparmor_lsm_enabled", lambda: False)  # booted without it
    assert mac.detect_mac_support().apparmor is False and mac.detect_mac_support().names == []
    monkeypatch.setattr(apparmor, "is_apparmor_lsm_enabled", lambda: True)
    monkeypatch.setattr(mac.shutil, "which", lambda name, path=None: None)  # no apparmor_parser
    assert mac.detect_mac_support().apparmor is False


def test_posture_never_asks_for_a_mac_layer(monkeypatch, tmp_path) -> None:
    lsm = tmp_path / "lsm"
    lsm.write_text("lockdown,capability,landlock,yama,bpf")
    monkeypatch.setattr(system_posture, "LSM_PATH", lsm)
    chk, _ = system_posture._check_lsm_stack()
    assert chk.variant == "green" and "lsm=" not in chk.guidance and "AppArmor" not in chk.guidance


@pytest.fixture
def mcp_without_apparmor(tmp_path, monkeypatch):
    from blocker import mcp_server
    from blocker.backends import bwrap

    monkeypatch.setattr(sg, "INBOX_DIR", tmp_path / "inbox")
    monkeypatch.setattr(sg, "AI_CONFIG_PATH", tmp_path / "ai.json")
    sg.set_mcp_enabled(True)
    app = SimpleNamespace(
        app_id="org.example.Viewer",
        name="Viewer",
        categories=["Graphics"],
        binary_name="viewer",
        mime_types=[],
        matched_apparmor=["viewer"],
        is_bwrap_overridden=False,
        has_saved_bwrap=False,
        net_report=SimpleNamespace(uses_network=False, signals=[]),
        records=[],
        recorded={},
        portal_grants=[],
        desktop_powers=frozenset(),
    )
    monkeypatch.setattr(mcp_server, "_apps", lambda: [app])
    monkeypatch.setitem(mcp_server._cache, "apparmor", False)
    monkeypatch.setattr(bwrap, "load_bwrap_profile", lambda a: BwrapProfile(app_id=a.app_id))
    return mcp_server


def test_mcp_never_mentions_or_accepts_apparmor_when_unusable(mcp_without_apparmor) -> None:
    srv = mcp_without_apparmor
    assert "AppArmor" not in srv.instructions(False) and "AppArmor" in srv.instructions(True)
    assert "apparmor_profiles" not in srv.list_apps()[0]
    conf = srv.get_app_confinement("org.example.Viewer")
    assert "apparmor" not in conf
    assert conf["permissions"] and not any("kernel" in r["enforced_by"] for r in conf["permissions"])
    assert not any(k.startswith("apparmor") for k in conf["suggestable_settings"])
    with pytest.raises(ValueError, match="Only Bubblewrap"):
        srv.suggest_confinement("org.example.Viewer", "x", apparmor={"deny_network_ipv4": True})
    assert srv.suggest_confinement("org.example.Viewer", "offline", bwrap={"share_net": False})["queued"]
    # an AppArmor-only suggestion queued earlier (when it was usable) is not offered any more
    sg.save_suggestion(sg.create_suggestion("org.example.Viewer", "x", None, {"deny_network_ipv4": True}))
    pending = srv.list_pending_suggestions()
    assert len(pending) == 1 and "apparmor" not in pending[0]
