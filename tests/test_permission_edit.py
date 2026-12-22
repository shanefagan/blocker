"""Editing the permission list maps each choice onto Bubblewrap and Blocker's AppArmor rules."""

from __future__ import annotations

import pytest

from blocker import permission_edit as pe
from blocker.models import AppArmorManagedOverrides, AppArmorProfile, BwrapProfile
from blocker.permissions import KERNEL, LAUNCH_WRAPPED, LAUNCHER, permission_rows


def _aa(flags=None, **kw) -> AppArmorProfile:
    return AppArmorProfile(
        filename="ktorrent",
        file_path="/etc/apparmor.d/ktorrent",
        profile_name="ktorrent",
        attachment="/usr/bin/ktorrent",
        flags=flags or [],
        **kw,
    )


def _pick(key: str, label: str, kernel: bool) -> pe.Choice:
    return next(c for c in pe.choices_for(key, kernel) if c.label == label)


def test_kernel_choices_only_where_apparmor_confines() -> None:
    assert [c.label for c in pe.choices_for("network", False)] == ["Allowed", "Internet only", "Blocked"]
    assert pe.choices_for("network", True)[-1].label == "Blocked, also in kernel"
    assert pe.choices_for("gpu", True)[-1].label == "Blocked"  # AppArmor has no GPU switch
    assert [c.label for c in pe.choices_for("private", False)] == ["Allowed", "Hidden", "Only its own"]
    assert pe.choices_for("private", True)[-1].label == "Only its own, also in kernel"
    assert [c.label for c in pe.choices_for("drives", True)] == ["Hidden", "Read-only", "Allowed"]
    assert pe.choices_for("extra", True) == []
    assert pe.kernel_capable(_aa()) and pe.kernel_capable(_aa(["complain"]))
    assert not pe.kernel_capable(_aa(["unconfined"])) and not pe.kernel_capable(None)


def test_current_choice_reflects_settings() -> None:
    net = pe.choices_for("network", True)
    ov = AppArmorManagedOverrides()
    assert pe.current_index(net, BwrapProfile(app_id="x"), ov) == 0
    assert pe.current_index(net, BwrapProfile(app_id="x", network_isolation="pasta"), ov) == 1
    deny = AppArmorManagedOverrides(deny_network_ipv4=True, deny_network_ipv6=True)
    assert pe.current_index(net, BwrapProfile(app_id="x", share_net=False), deny) == 3
    bus = pe.choices_for("session_bus", False)
    assert pe.current_index(bus, BwrapProfile(app_id="x", dbus_unfiltered=True), None) == -1


def test_apply_and_read_back() -> None:
    bw, ov = BwrapProfile(app_id="x", x11=True), AppArmorManagedOverrides()
    picks = [
        _pick("x11", "Blocked, also in kernel", True),
        _pick("xdg:Documents", "Hidden, also in kernel", True),
        _pick("keys", "Hidden", True),
        _pick("syscalls", "Blocked", True),
    ]
    new_bw, new_ov = pe.apply_choices(bw, ov, picks)
    assert bw.x11 and not ov.deny_x11 and ov.xdg_access["Documents"] == "default"  # inputs untouched
    assert not new_bw.x11 and new_ov.deny_x11
    assert new_bw.xdg_folders["Documents"] == "none" and new_ov.xdg_access["Documents"] == "deny"
    assert new_bw.hide_ssh_gpg and new_bw.seccomp
    rows = {r.key: r for r in permission_rows(new_bw, LAUNCH_WRAPPED, _aa(managed_overrides=new_ov))}
    assert rows["x11"].enforced_by == (LAUNCHER, KERNEL)
    assert rows["xdg:Documents"].access == "Blocked"
    # a launcher-only choice also lifts the matching Blocker deny rule
    _, lifted = pe.apply_choices(new_bw, new_ov, [_pick("x11", "Allowed", True)])
    assert not lifted.deny_x11
    # without AppArmor the overrides stay untouched (None in, None out)
    assert pe.apply_choices(bw, None, picks)[1] is None


def test_kernel_changes_become_reviewed_actions(tmp_path, monkeypatch) -> None:
    local = tmp_path / "local" / "ktorrent"
    prof = _aa(local_include="local/ktorrent", local_file_path=str(local))
    monkeypatch.setattr(pe, "validate_profile_text", lambda *a, **k: (True, ""))
    acts = pe.local_override_actions(prof, AppArmorManagedOverrides(deny_camera=True), "(t)")
    assert [a.kind for a in acts] == ["write_file", "reload_apparmor"] and "deny" in acts[0].new_content
    monkeypatch.setattr(pe, "validate_profile_text", lambda *a, **k: (False, "syntax error at line 3"))
    with pytest.raises(ValueError, match="do not compile"):
        pe.local_override_actions(prof, AppArmorManagedOverrides(deny_usb=True), "(t)")
