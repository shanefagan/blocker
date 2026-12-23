"""The per-app permission list: honest about which layer enforces each limit."""

from __future__ import annotations

from blocker import permission_edit
from blocker.models import AppArmorManagedOverrides, AppArmorProfile, BwrapProfile
from blocker.permissions import (
    KERNEL,
    LAUNCH_NONE,
    LAUNCH_ON_DEMAND,
    LAUNCH_WRAPPED,
    LAUNCHER,
    enforced_label,
    launch_mode,
    launch_summary,
    permission_rows,
)


def _aa(flags=None, **deny) -> AppArmorProfile:
    return AppArmorProfile(
        filename="ktorrent",
        file_path="/etc/apparmor.d/ktorrent",
        profile_name="ktorrent",
        attachment="/usr/bin/ktorrent",
        flags=flags or [],
        managed_overrides=AppArmorManagedOverrides(**deny),
    )


def _row(rows, label):
    return next(r for r in rows if r.label == label)


def test_no_sandbox_and_no_kernel_profile_restricts_nothing() -> None:
    rows = permission_rows(BwrapProfile(app_id="x", share_net=False), LAUNCH_NONE)
    assert all(not r.restricted and r.access == "Allowed" for r in rows)
    assert enforced_label(_row(rows, "Network access")) == "Nothing"


def test_launcher_limits_apply_through_the_sandbox() -> None:
    rows = permission_rows(BwrapProfile(app_id="x", share_net=False), LAUNCH_WRAPPED)
    net = _row(rows, "Network access")
    assert net.access == "Blocked" and net.enforced_by == (LAUNCHER,)
    assert _row(rows, "X11 (XWayland)").access == "Blocked"
    assert _row(rows, "Downloads").access == "Allowed"
    assert _row(rows, "Documents").access == "Hidden"
    assert _row(rows, "SSH, GPG and cloud keys").access == "Hidden"
    on_demand = _row(permission_rows(BwrapProfile(app_id="x", share_net=False), LAUNCH_ON_DEMAND), "Network access")
    assert on_demand.restricted and on_demand.enforced_by == (LAUNCHER,)
    assert "through Run Sandboxed" in launch_summary("X", LAUNCH_ON_DEMAND, None)


def test_kernel_limits_count_only_in_enforce_mode() -> None:
    deny = {"deny_network_ipv4": True, "deny_network_ipv6": True, "deny_ssh_gpg": True}
    rows = permission_rows(BwrapProfile(app_id="x"), LAUNCH_NONE, _aa(**deny))
    assert _row(rows, "Network access").enforced_by == (KERNEL,)
    assert _row(rows, "SSH, GPG and cloud keys").access == "Blocked"
    both = _row(
        permission_rows(BwrapProfile(app_id="x", share_net=False), LAUNCH_WRAPPED, _aa(**deny)), "Network access"
    )
    assert enforced_label(both) == "Sandbox + Kernel"
    # Blocker's rules are explicit denies: the kernel enforces them in Complain mode too
    complain = _row(permission_rows(BwrapProfile(app_id="x"), LAUNCH_NONE, _aa(["complain"], **deny)), "Network access")
    assert complain.enforced_by == (KERNEL,)
    stub = _row(permission_rows(BwrapProfile(app_id="x"), LAUNCH_NONE, _aa(["unconfined"], **deny)), "Network access")
    assert not stub.restricted


def test_softer_limits_are_named() -> None:
    pasta = _row(permission_rows(BwrapProfile(app_id="x", network_isolation="pasta"), LAUNCH_WRAPPED), "Network access")
    assert pasta.access == "Internet only" and "localhost" in pasta.note
    raw_bus = _row(permission_rows(BwrapProfile(app_id="x", dbus_unfiltered=True), LAUNCH_WRAPPED), "Session bus")
    assert not raw_bus.restricted and "outside the sandbox" in raw_bus.note
    real_home = permission_rows(BwrapProfile(app_id="x", home_mode="real_rw", hide_ssh_gpg=False), LAUNCH_WRAPPED)
    assert _row(real_home, "Home folder").access == "Allowed"
    assert _row(real_home, "SSH, GPG and cloud keys").access == "Allowed"


def test_summary_says_what_the_list_covers() -> None:
    assert launch_mode(wrapped=False, saved=True) == LAUNCH_ON_DEMAND
    text = launch_summary("KTorrent", LAUNCH_WRAPPED, _aa(["complain"]), outside=2)
    assert "KTorrent always starts in its sandbox" in text and "deny rules still block" in text
    assert "2 running instances are" in text
    assert "without a sandbox" in launch_summary("Kate", LAUNCH_NONE, None)


def test_protection_labels_are_plain_outcomes():
    from blocker.models import AppArmorMode
    from blocker.permissions import LAUNCH_NONE, LAUNCH_ON_DEMAND, LAUNCH_WRAPPED, protection

    cases = [
        (LAUNCH_NONE, None, False, "None"),
        (LAUNCH_NONE, AppArmorMode.UNCONFINED, False, "None"),
        (LAUNCH_NONE, AppArmorMode.COMPLAIN, False, "Logging"),
        (LAUNCH_ON_DEMAND, None, False, "On demand"),
        (LAUNCH_WRAPPED, None, False, "Sandboxed"),
        (LAUNCH_NONE, AppArmorMode.ENFORCE, False, "Kernel"),
        (LAUNCH_WRAPPED, AppArmorMode.ENFORCE, False, "Sandbox + kernel"),
        (LAUNCH_WRAPPED, AppArmorMode.ENFORCE, True, "⚠ Outside"),
    ]
    ranks = []
    for launch, mode, outside, label in cases:
        p = protection(launch=launch, aa_mode=mode, outside=outside)
        assert p.label == label and p.detail.endswith(".")
        ranks.append(p.rank)
    assert protection(launch=LAUNCH_WRAPPED, aa_mode=None, outside=True).rank == 0
    assert ranks[:-1] == sorted(ranks[:-1])  # stronger protection sorts higher


def test_style_sheets_follow_a_colour_scheme_switch():
    from PySide6.QtGui import QColor, QPalette
    from PySide6.QtWidgets import QApplication, QFrame, QLabel, QVBoxLayout

    from blocker.ui import theme
    from blocker.ui.widgets import StatusBadge

    app = QApplication.instance() or QApplication([])
    before = app.palette()
    frame = QFrame()
    frame.setStyleSheet("QFrame { border: 1px solid gray; }")
    lay = QVBoxLayout(frame)
    inner = QLabel("text")
    inner.setStyleSheet("background: transparent;")
    lay.addWidget(inner)
    badge = StatusBadge("x", "green")
    lay.addWidget(badge)
    frame.show()
    app.processEvents()
    try:
        dark = QPalette(before)
        dark.setColor(QPalette.ColorRole.Window, QColor("#202326"))
        dark.setColor(QPalette.ColorRole.WindowText, QColor("#fcfcfc"))
        app.setPalette(dark)
        app.processEvents()
        theme.repolish(frame)
        app.processEvents()
        assert inner.palette().color(QPalette.ColorRole.WindowText).name() == "#fcfcfc"
        assert theme.TONES["green"][0] in badge.styleSheet()  # the dark tone, restyled on the change
    finally:
        app.setPalette(before)
        frame.close()


def test_a_home_of_its_own_leaves_nothing_to_choose() -> None:
    own, real = BwrapProfile(app_id="x"), BwrapProfile(app_id="x", home_mode="real_rw")
    assert (
        _row(permission_rows(own, LAUNCH_WRAPPED, None), "Start-up files and settings with commands").access == "Hidden"
    )
    for key in ("private", "startup"):
        assert permission_edit.held_by_home(key, own, False)
        assert not permission_edit.held_by_home(key, real, False)
        assert not permission_edit.held_by_home(key, own, True)  # the kernel's rule is still a choice
    assert not permission_edit.held_by_home("network", own, False)
