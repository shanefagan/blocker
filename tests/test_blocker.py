"""Automated tests for Blocker (Network Intelligence, AppArmor, UFW, Bubblewrap, Polkit, CLI & Qt6 UI)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from blocker import selfcheck
from blocker.app import main as app_main
from blocker.backends.apparmor import (
    build_confined_desktop_profile,
    extract_header_comments,
    load_all_profiles,
    parse_local_override_file,
    serialize_local_override,
    update_blocker_flags_conf_text,
    update_profile_mode_in_text,
    validate_profile_text,
)
from blocker.backends.autostart_intel import (
    match_background_units_for_app,
    scan_background_units,
    set_user_autostart_enabled,
)
from blocker.backends.bwrap import build_bwrap_argv, profile_path_for
from blocker.backends.desktop_apps import _is_valid_executable, load_kmenuedit_hidden_desktops
from blocker.backends.enforce_advisor import (
    assess_promotion,
    parse_allowed_journal_lines,
)
from blocker.backends.history_db import (
    HistoryDB,
    build_inverse_privileged_actions,
)
from blocker.backends.log_tuner import parse_apparmor_log_suggestions
from blocker.backends.net_intel import (
    LiveExeSockets,
    analyze_app_network,
    read_elf_needed_libs,
)
from blocker.backends.polkit import ChangeQueue, collect_batch_warnings
from blocker.backends.portal_intel import (
    PortalGrant,
    match_portal_grants_for_app,
)
from blocker.backends.priv_intel import (
    analyze_app_privilege,
    get_current_user_context,
    read_file_capabilities,
)
from blocker.backends.sync_bundle import (
    RulesetBundle,
    export_bundle_to_file,
    load_bundle_from_file,
    load_bundle_from_folder,
    stage_and_apply_bundle,
    sync_bundle_to_folder,
)
from blocker.backends.system_posture import (
    collect_system_posture,
    parse_efi_bool_var,
    parse_lockdown_text,
)
from blocker.backends.ufw import (
    build_ufw_add_argv,
    build_ufw_delete_argv,
    load_ufw_state,
    parse_tuple_line,
)
from blocker.helper.ebpf_monitor import (
    build_sock_tracepoint_prog,
    resolve_skc_family_offset,
)
from blocker.helper.ebpf_monitor import (
    main as ebpf_monitor_main,
)
from blocker.helper.privileged_apply import _assert_inside_apparmor, execute_action
from blocker.models import (
    AppArmorManagedOverrides,
    AppArmorMode,
    AppArmorProfile,
    BwrapProfile,
    CustomAppArmorPath,
    DesktopApp,
    EbpfExeTraffic,
    NetExposure,
    PrivilegedAction,
    PrivilegeTier,
)


def test_apparmor_local_override_roundtrip_and_unmanaged_preservation() -> None:
    unmanaged = "# Custom hand-written rule\nowner @{HOME}/vault/** rw,"
    ov = AppArmorManagedOverrides(
        deny_network_ipv4=True,
        deny_ssh_gpg=True,
        deny_camera=True,
    )
    ov.xdg_access["Documents"] = "deny"
    ov.xdg_access["Downloads"] = "allow_rw"
    ov.custom_paths.append(CustomAppArmorPath(path="@{HOME}/Projects/**", access="rwk"))
    ov.extra_raw_rules = "deny ptrace,"

    rendered = serialize_local_override(unmanaged, ov)
    assert "owner @{HOME}/vault/** rw," in rendered
    assert "audit deny network inet," in rendered
    assert "audit deny @{HOME}/.ssh/{,**} rwlkm," in rendered
    assert "# @blocker:audit_denials=true" in rendered

    parsed_unmanaged, parsed_ov = parse_local_override_file(rendered)
    assert parsed_unmanaged == unmanaged
    assert parsed_ov.audit_denials is True
    assert parsed_ov.deny_network_ipv4 is True
    assert parsed_ov.deny_network_ipv6 is False
    assert parsed_ov.deny_ssh_gpg is True
    assert parsed_ov.deny_camera is True
    assert parsed_ov.xdg_access["Documents"] == "deny"
    assert parsed_ov.xdg_access["Downloads"] == "allow_rw"
    assert len(parsed_ov.custom_paths) == 1
    assert parsed_ov.custom_paths[0].path == "@{HOME}/Projects/**"
    assert parsed_ov.extra_raw_rules == "deny ptrace,"

    # Opting out of audit_denials produces quiet `deny` rules
    ov_quiet = AppArmorManagedOverrides(audit_denials=False, deny_network_ipv4=True)
    rendered_quiet = serialize_local_override("", ov_quiet)
    assert "  deny network inet," in rendered_quiet
    assert "audit deny network inet," not in rendered_quiet
    assert "# @blocker:audit_denials=false" in rendered_quiet
    _, parsed_quiet = parse_local_override_file(rendered_quiet)
    assert parsed_quiet.audit_denials is False
    assert parsed_quiet.deny_network_ipv4 is True


def test_apparmor_preserves_gplv2_copyright_headers() -> None:
    original_profile = (
        "# apparmor.d - Full set of apparmor profiles\n"
        "# Copyright (C) 2023-2024 Alexandre Pujol <alexandre@pujol.io>\n"
        "# SPDX-License-Identifier: GPL-2.0-only\n"
        "\n"
        "abi <abi/4.0>,\n"
        "include <tunables/global>\n"
        "profile demo /usr/bin/demo flags=(unconfined) {\n"
        "  include if exists <local/demo>\n"
        "}\n"
    )
    header = extract_header_comments(original_profile)
    assert "Copyright (C) 2023-2024 Alexandre Pujol" in header
    assert "SPDX-License-Identifier: GPL-2.0-only" in header

    rebuilt = build_confined_desktop_profile(
        profile_name="demo",
        attachment="/usr/bin/demo",
        local_include="local/demo",
        mode=AppArmorMode.COMPLAIN,
        preserve_header_from=original_profile,
    )
    assert rebuilt.startswith("# apparmor.d - Full set of apparmor profiles\n")
    assert "# Copyright (C) 2023-2024 Alexandre Pujol <alexandre@pujol.io>" in rebuilt
    assert "# SPDX-License-Identifier: GPL-2.0-only" in rebuilt
    assert "Modified by Blocker: replaced policy body" in rebuilt

    stub = AppArmorProfile(
        filename="demo",
        file_path="/etc/apparmor.d/demo",
        profile_name="demo",
        attachment="/usr/bin/demo",
        flags=["unconfined"],
        local_include="local/demo",
        raw_content=original_profile,
    )
    upgraded = update_profile_mode_in_text(stub, AppArmorMode.ENFORCE)
    assert "# Copyright (C) 2023-2024 Alexandre Pujol <alexandre@pujol.io>" in upgraded
    assert "# SPDX-License-Identifier: GPL-2.0-only" in upgraded
    assert "flags=(attach_disconnected)" in upgraded


def test_apparmor_complain_to_enforce_strips_complain_flag_with_brace_globs() -> None:
    btop_raw = (
        "# SPDX-License-Identifier: GPL-2.0-only\n"
        "abi <abi/4.0>,\n"
        "include <tunables/global>\n"
        "profile btop /{,usr/}bin/btop flags=(complain) {\n"
        "  include <abstractions/base>\n"
        "  include if exists <local/btop>\n"
        "}\n"
    )
    btop_prof = AppArmorProfile(
        filename="btop",
        file_path="/etc/apparmor.d/btop",
        profile_name="btop",
        attachment="/{,usr/}bin/btop",
        flags=["complain"],
        local_include="local/btop",
        raw_content=btop_raw,
    )
    enforced_btop = update_profile_mode_in_text(btop_prof, AppArmorMode.ENFORCE)
    assert "profile btop /{,usr/}bin/btop {" in enforced_btop
    assert "flags=(complain)" not in enforced_btop

    dolphin_raw = (
        "abi <abi/4.0>,\n"
        "profile dolphin /{,usr/}bin/dolphin "
        "flags=(attach_disconnected,attach_disconnected.path=@{att},mediate_deleted,complain) {\n"
        "  include if exists <local/dolphin>\n"
        "}\n"
    )
    dolphin_prof = AppArmorProfile(
        filename="dolphin",
        file_path="/etc/apparmor.d/dolphin",
        profile_name="dolphin",
        attachment="/{,usr/}bin/dolphin",
        flags=["attach_disconnected", "attach_disconnected.path=@{att}", "mediate_deleted", "complain"],
        local_include="local/dolphin",
        raw_content=dolphin_raw,
    )
    enforced_dolphin = update_profile_mode_in_text(dolphin_prof, AppArmorMode.ENFORCE)
    assert (
        "profile dolphin /{,usr/}bin/dolphin "
        "flags=(attach_disconnected,attach_disconnected.path=@{att},mediate_deleted) {"
    ) in enforced_dolphin
    assert ",complain" not in enforced_dolphin


def test_aa_install_flags_conf_persistence_and_helper_allowlist() -> None:
    txt = update_blocker_flags_conf_text("", "btop", AppArmorMode.ENFORCE)
    assert "btop enforce" in txt
    txt = update_blocker_flags_conf_text(txt, "dolphin", AppArmorMode.ENFORCE)
    assert "btop enforce" in txt
    assert "dolphin enforce" in txt
    txt = update_blocker_flags_conf_text(txt, "btop", AppArmorMode.COMPLAIN)
    assert "btop complain" in txt
    assert "btop enforce" not in txt
    txt = update_blocker_flags_conf_text(txt, "btop", AppArmorMode.DISABLED)
    assert "btop" not in txt
    assert "dolphin enforce" in txt

    if Path("/etc/apparmor").exists():
        allowed = _assert_inside_apparmor("/etc/apparmor/flags.d/99-blocker.conf")
        assert str(allowed) == "/etc/apparmor/flags.d/99-blocker.conf"
        with pytest.raises(ValueError):
            _assert_inside_apparmor("/etc/apparmor/flags.d/00-other.conf")
        with pytest.raises(ValueError):
            _assert_inside_apparmor("/etc/apparmor/parser.conf")


def test_root_launcher_wins_over_a_non_root_setuid_owner(monkeypatch) -> None:
    from blocker.backends import priv_intel

    monkeypatch.setattr(priv_intel, "_binary_privileges", lambda path: ("games", "", []))
    app = DesktopApp(
        app_id="org.example.tool",
        desktop_filename="tool.desktop",
        desktop_path="/usr/share/applications/tool.desktop",
        name="Tool",
        exec_line="pkexec /usr/bin/tool",
        binary_path="/usr/bin/tool",
        binary_name="tool",
    )
    rep = analyze_app_privilege(app, get_current_user_context(), polkit_index=[], profiles_by_file={})
    assert (rep.tier, rep.run_uid) == (PrivilegeTier.ROOT, 0)  # was shown as Elevated while running as root
    assert "Always runs as games (setuid)" in rep.reasons


def test_privilege_intelligence_tiers_and_unshare_user() -> None:
    host_ctx = get_current_user_context()
    assert host_ctx.username
    assert host_ctx.uid >= 0

    # Root-level app via pkexec
    root_app = DesktopApp(
        app_id="org.kde.partitionmanager",
        desktop_filename="org.kde.partitionmanager.desktop",
        desktop_path="/usr/share/applications/org.kde.partitionmanager.desktop",
        name="KDE Partition Manager",
        exec_line="pkexec /usr/bin/partitionmanager",
        binary_path="/usr/bin/partitionmanager",
        binary_name="partitionmanager",
    )
    rep_root = analyze_app_privilege(root_app, host_ctx, polkit_index=[], profiles_by_file={})
    assert rep_root.tier == PrivilegeTier.ROOT
    assert rep_root.escalation_cmd == "pkexec"
    assert any("pkexec" in r for r in rep_root.reasons)

    # Polkit-elevated app
    polkit_app = DesktopApp(
        app_id="gparted",
        desktop_filename="gparted.desktop",
        desktop_path="/usr/share/applications/gparted.desktop",
        name="GParted",
        exec_line="/usr/bin/gparted",
        binary_path="/usr/bin/gparted",
        binary_name="gparted",
    )
    rep_polkit = analyze_app_privilege(
        polkit_app,
        host_ctx,
        polkit_index=[("org.gnome.gparted", "gparted", "/usr/bin/gparted")],
        profiles_by_file={},
    )
    assert rep_polkit.tier == PrivilegeTier.ELEVATED
    assert "org.gnome.gparted" in rep_polkit.polkit_actions

    # Standard user app vs Bubblewrap --unshare-user
    user_app = DesktopApp(
        app_id="org.kde.kcalc",
        desktop_filename="org.kde.kcalc.desktop",
        desktop_path="/usr/share/applications/org.kde.kcalc.desktop",
        name="KCalc",
        exec_line="/usr/bin/kcalc",
        binary_path="/usr/bin/kcalc",
        binary_name="kcalc",
    )
    rep_user = analyze_app_privilege(user_app, host_ctx, polkit_index=[], profiles_by_file={})
    assert rep_user.tier == PrivilegeTier.USER
    assert rep_user.groups_isolated_by_bwrap is False

    isolated_app = DesktopApp(
        app_id="org.kde.kcalc",
        desktop_filename="org.kde.kcalc.desktop",
        desktop_path="/usr/share/applications/org.kde.kcalc.desktop",
        name="KCalc",
        exec_line="/usr/bin/kcalc",
        binary_path="/usr/bin/kcalc",
        binary_name="kcalc",
        is_bwrap_overridden=True,
        bwrap_unshares_user=True,
    )
    rep_iso = analyze_app_privilege(isolated_app, host_ctx, polkit_index=[], profiles_by_file={})
    assert rep_iso.tier == PrivilegeTier.USER
    assert rep_iso.groups_isolated_by_bwrap is True
    assert "no groups" in rep_iso.short_label
    isolated_app.is_bwrap_overridden, isolated_app.has_saved_bwrap = False, True  # it doesn't start in it
    on_demand = analyze_app_privilege(isolated_app, host_ctx, polkit_index=[], profiles_by_file={})
    assert on_demand.groups_isolated_by_bwrap is False

    # Ensure read_file_capabilities handles missing binaries safely
    assert read_file_capabilities(Path("/nonexistent/binary/path")) == []


def test_enforce_advisor_quiet_vs_noisy_complain_profiles() -> None:
    now = 1796100000.0
    sample_lines = [
        '1796032800.100000 host kernel: audit: type=1400 audit(1.0:1): apparmor="ALLOWED" '
        'operation="open" profile="noisy_app" name="/etc/foo" comm="noisy"',
        '1796036400.200000 host kernel: audit: type=1400 audit(2.0:2): apparmor="ALLOWED" '
        'operation="connect" profile="noisy_app" name="net" comm="noisy"',
    ]
    activity = parse_allowed_journal_lines(sample_lines)
    assert "noisy_app" in activity
    assert activity["noisy_app"].complaint_count == 2
    assert activity["noisy_app"].last_complaint_ts == pytest.approx(1796036400.2)

    quiet_prof = AppArmorProfile(
        filename="quiet_app",
        file_path="/etc/apparmor.d/quiet_app",
        profile_name="quiet_app",
        attachment="/usr/bin/quiet_app",
        flags=["complain"],
    )

    def _days(*ago: int) -> list[str]:
        return [time.strftime("%Y-%m-%d", time.localtime(now - d * 86400)) for d in ago]

    used = {"quiet_app": _days(9, 5, 1)}
    # 1. Newly created profile (< 7 days old) -> NOT ready yet
    adv_young = assess_promotion(
        quiet_prof,
        activity,
        window_days=7,
        observed_runs={"quiet_app": now - 3600},
        now=now,
        profile_mtime=now - 2 * 86400,
        confined_days=used,
        log_blind=False,
    )
    assert adv_young.ready is False
    assert "for 2.0 of 7 days" in adv_young.summary

    # 1b. Old profile, but AppArmor only applied it recently (it was off before) -> NOT ready
    recent = assess_promotion(
        quiet_prof,
        activity,
        window_days=7,
        observed_runs={"quiet_app": now - 3600},
        now=now,
        profile_mtime=now - 30 * 86400,
        confined_days={"quiet_app": _days(0)},
        log_blind=False,
    )
    assert recent.ready is False and "of 7 days" in recent.summary
    # 1c. Long enough, but used on only two days -> NOT ready
    sparse = assess_promotion(
        quiet_prof,
        activity,
        window_days=7,
        observed_runs={"quiet_app": now - 3600},
        now=now,
        profile_mtime=now - 30 * 86400,
        confined_days={"quiet_app": _days(9, 1)},
        log_blind=False,
    )
    assert sparse.ready is False and "2 days" in sparse.summary

    # 2. Old enough (>= 7 days), 0 complaints, but NEVER observed running -> NOT ready yet
    adv_unseen = assess_promotion(
        quiet_prof,
        activity,
        window_days=7,
        observed_runs={},
        now=now,
        profile_mtime=now - 10 * 86400,
        confined_days={},
        log_blind=False,
    )
    assert adv_unseen.ready is False
    assert "hasn't seen this app run under the profile" in adv_unseen.summary

    # 3. Old enough (>= 7 days), observed running recently, 0 complaints -> READY
    adv_quiet = assess_promotion(
        quiet_prof,
        activity,
        window_days=7,
        observed_runs={"quiet_app": now - 3600},
        now=now,
        profile_mtime=now - 10 * 86400,
        confined_days=used,
        log_blind=False,
    )
    assert adv_quiet.ready is True
    assert adv_quiet.complaint_count == 0
    assert adv_quiet.observed_recently is True

    # 4. Noisy profile with active ALLOWED complaints -> NOT ready
    noisy_prof = AppArmorProfile(
        filename="noisy_app",
        file_path="/etc/apparmor.d/noisy_app",
        profile_name="noisy_app",
        attachment="/usr/bin/noisy_app",
        flags=["complain"],
    )
    adv_noisy = assess_promotion(
        noisy_prof,
        activity,
        window_days=7,
        observed_runs={"noisy_app": now - 3600},
        now=now,
        profile_mtime=now - 10 * 86400,
    )
    assert adv_noisy.ready is False
    assert adv_noisy.complaint_count == 2


def test_polkit_helper_rejects_disallowed_pacman_package() -> None:
    with pytest.raises(ValueError, match="Disallowed package"):
        execute_action({"kind": "pacman_install", "argv": ["pacman", "-S", "base-devel"]})


def test_collect_batch_warnings_surfaces_ufw_and_apparmor_risks() -> None:
    safe = [
        PrivilegedAction(
            kind="ufw_cmd",
            description="Allow LocalSend",
            argv=["ufw", "allow", "in", "from", "192.168.1.0/24", "to", "any", "app", "LocalSend"],
        )
    ]
    assert collect_batch_warnings(safe) == []

    risky = [
        PrivilegedAction(
            kind="ufw_cmd",
            description="Default deny outgoing",
            argv=["ufw", "default", "deny", "outgoing"],
        ),
        PrivilegedAction(
            kind="ufw_cmd",
            description="Disable UFW",
            argv=["ufw", "disable"],
        ),
        PrivilegedAction(
            kind="write_file",
            description="Enforce noisy profile",
            target_path="/etc/apparmor.d/demo",
            warnings=["AppArmor 'demo' logged 3 ALLOWED complaint(s) in the last 7 days."],
        ),
    ]
    warns = collect_batch_warnings(risky)
    assert any("Default Outgoing" in w for w in warns)
    assert any("Disabling UFW" in w for w in warns)
    assert any("3 ALLOWED" in w for w in warns)


def test_system_posture_parsers_and_report() -> None:
    assert parse_efi_bool_var(b"\x06\x00\x00\x00\x01") is True
    assert parse_efi_bool_var(b"\x06\x00\x00\x00\x00") is False
    assert parse_efi_bool_var(b"\x01") is None

    assert parse_lockdown_text("[none] integrity confidentiality") == "none"
    assert parse_lockdown_text("none [integrity] confidentiality") == "integrity"
    assert parse_lockdown_text("none integrity [confidentiality]") == "confidentiality"

    rep = collect_system_posture()
    assert rep.kernel_release
    assert len(rep.checks) >= 8
    ids = {c.check_id for c in rep.checks}
    assert {"secure_boot", "tpm2", "lockdown", "iommu", "lsm"} <= ids
    md = rep.format_text_report()
    assert "Secure Boot" in md
    assert "**TPM**" in md


@pytest.mark.skipif(
    not Path("/etc/apparmor.d/abi/4.0").exists() or not shutil.which("apparmor_parser"),
    reason="AppArmor 4 (abi/4.0) or apparmor_parser not installed on this host",
)
def test_apparmor_stub_upgrade_compiles_cleanly_with_apparmor_parser() -> None:
    stub = AppArmorProfile(
        filename="obsidian",
        file_path="/etc/apparmor.d/obsidian",
        profile_name="obsidian",
        attachment="/opt/Obsidian/obsidian",
        flags=["unconfined"],
        local_include="local/obsidian",
        raw_content=(
            "abi <abi/4.0>,\ninclude <tunables/global>\n"
            "profile obsidian /opt/Obsidian/obsidian flags=(unconfined) {\n"
            "  userns,\n  include if exists <local/obsidian>\n}\n"
        ),
    )
    upgraded = update_profile_mode_in_text(stub, AppArmorMode.COMPLAIN)
    assert "flags=(attach_disconnected,complain)" in upgraded
    assert "include <abstractions/wayland>" in upgraded

    ov = AppArmorManagedOverrides(deny_network_ipv4=True, deny_ssh_gpg=True)
    local_txt = serialize_local_override("", ov)
    valid, err = validate_profile_text(upgraded, staged_rel_files={"local/obsidian": local_txt})
    assert valid, f"Expected apparmor_parser validation to pass, got: {err}"


@pytest.mark.skipif(
    not Path("/etc/apparmor.d/abi/4.0").exists() or not shutil.which("apparmor_parser"),
    reason="AppArmor 4 (abi/4.0) or apparmor_parser not installed on this host",
)
def test_blocker_own_apparmor_profile_compiles_cleanly() -> None:
    prof_path = Path(__file__).resolve().parents[1] / "packaging" / "apparmor" / "blocker"
    assert prof_path.is_file()
    raw = prof_path.read_text(encoding="utf-8")
    assert "audit deny network inet," in raw
    assert "include if exists <local/blocker>" in raw
    valid, err = validate_profile_text(raw)
    assert valid, f"Blocker's own AppArmor profile failed apparmor_parser validation: {err}"


def test_ufw_tuple_parsing_hex_comments_and_app_names() -> None:
    r1 = parse_tuple_line(
        "### tuple ### allow udp 1714:1764 0.0.0.0/0 any 0.0.0.0/0 KDE%20Connect - in",
        index=1,
        ipv6=False,
    )
    assert r1 is not None
    assert r1.app_name == "KDE Connect"
    assert r1.dst_port == "1714:1764"
    assert r1.direction == "in"

    r2 = parse_tuple_line(
        "### tuple ### allow udp 27031:27036 0.0.0.0/0 any 192.168.1.0/24 in comment=537465616d2052656d6f746520506c6179",
        index=2,
        ipv6=False,
    )
    assert r2 is not None
    assert r2.comment == "Steam Remote Play"
    assert r2.src_addr == "192.168.1.0/24"

    assert build_ufw_delete_argv(r2) == [
        "ufw",
        "--force",
        "delete",
        "allow",
        "in",
        "from",
        "192.168.1.0/24",
        "to",
        "0.0.0.0/0",
        "port",
        "27031:27036",
        "proto",
        "udp",
    ]
    assert build_ufw_add_argv("allow", "in", app_preset="LocalSend", peer_addr="192.168.1.0/24") == [
        "ufw",
        "allow",
        "in",
        "from",
        "192.168.1.0/24",
        "to",
        "any",
        "app",
        "LocalSend",
    ]


def test_elf_reader_and_network_exposure_classification() -> None:
    py_libs = read_elf_needed_libs(Path(sys.executable).resolve())
    assert isinstance(py_libs, list)

    # Known network app via metadata + live socket
    app_live = DesktopApp(
        app_id="org.kde.ktorrent",
        desktop_filename="org.kde.ktorrent.desktop",
        desktop_path="/usr/share/applications/org.kde.ktorrent.desktop",
        name="KTorrent",
        binary_path="/usr/bin/ktorrent",
        binary_name="ktorrent",
        categories=["Network", "P2P"],
        mime_types=["x-scheme-handler/magnet"],
    )
    live_map = {"/usr/bin/ktorrent": LiveExeSockets(active_count=12, listening_ports={6881}, remote_ports={443})}
    rep_live = analyze_app_network(
        app=app_live,
        profiles_by_file={},
        live_sockets=live_map,
        observed_history={},
        elf_cache={"/usr/bin/ktorrent": (["libQt6Network.so.6"], False)},
    )
    assert rep_live.exposure == NetExposure.LIVE
    assert rep_live.uses_network is True
    assert 6881 in rep_live.listening_ports
    assert any("open connection" in s for s in rep_live.signals)

    # Burst network traffic detected solely via live eBPF monitor
    app_ebpf = DesktopApp(
        app_id="mystery_tool",
        desktop_filename="mystery_tool.desktop",
        desktop_path="/usr/share/applications/mystery_tool.desktop",
        name="Mystery Tool",
        binary_path="/usr/bin/mystery_tool",
        binary_name="mystery_tool",
    )
    rep_ebpf = analyze_app_network(
        app=app_ebpf,
        profiles_by_file={},
        live_sockets={},
        observed_history={},
        elf_cache={"/usr/bin/mystery_tool": (["libc.so.6"], False)},
        ebpf_traffic={
            "/usr/bin/mystery_tool": EbpfExeTraffic(
                tx_bytes=4096, rx_bytes=16384, tx_pkts=8, rx_pkts=14, tx_rate_bps=512.0, rx_rate_bps=2048.0
            )
        },
    )
    assert rep_ebpf.exposure == NetExposure.LIVE
    assert rep_ebpf.has_ebpf_traffic is True
    assert any("monitor started" in s for s in rep_ebpf.signals)

    # Blocked app via bwrap --unshare-net
    app_blocked = DesktopApp(
        app_id="discord",
        desktop_filename="discord.desktop",
        desktop_path="/usr/share/applications/discord.desktop",
        name="Discord",
        binary_path="/usr/bin/discord",
        binary_name="discord",
        categories=["Network", "InstantMessaging"],
        is_bwrap_overridden=True,
        bwrap_shares_net=False,
    )
    rep_blocked = analyze_app_network(app_blocked, {}, {}, {}, {})
    assert rep_blocked.exposure == NetExposure.BLOCKED
    assert rep_blocked.is_blocked is True
    app_blocked.is_bwrap_overridden, app_blocked.has_saved_bwrap = False, True  # it doesn't start in it
    assert not analyze_app_network(app_blocked, {}, {}, {}, {}).is_blocked

    # Purely local app
    app_local = DesktopApp(
        app_id="org.kde.kcalc",
        desktop_filename="org.kde.kcalc.desktop",
        desktop_path="/usr/share/applications/org.kde.kcalc.desktop",
        name="KCalc",
        binary_path="/usr/bin/kcalc",
        binary_name="kcalc",
        categories=["Utility", "Calculator"],
    )
    rep_local = analyze_app_network(
        app_local,
        {},
        {},
        {},
        {"/usr/bin/kcalc": (["libQt6Widgets.so.6", "libc.so.6"], False)},
    )
    assert rep_local.exposure == NetExposure.LOCAL
    assert rep_local.uses_network is False


def test_ebpf_bytecode_assembler_and_btf_offset() -> None:
    off = resolve_skc_family_offset()
    assert 8 <= off <= 64
    tx_bytes, tx_cnt = build_sock_tracepoint_prog(map_fd=4, is_tx=True, skc_family_off=off)
    rx_bytes, rx_cnt = build_sock_tracepoint_prog(map_fd=4, is_tx=False, skc_family_off=off)
    assert len(tx_bytes) == tx_cnt * 8
    assert len(rx_bytes) == rx_cnt * 8
    # Last instruction must be BPF_EXIT (0x95)
    assert tx_bytes[-8] == 0x95
    assert rx_bytes[-8] == 0x95
    assert ebpf_monitor_main(["--self-test-bytecode"]) == 0


def test_live_bwrap_execution_if_userns_available() -> None:
    if not shutil.which("bwrap"):
        pytest.skip("bwrap not installed")
    py_bin = shutil.which("python3") or "/usr/bin/python3"
    prof = BwrapProfile(
        app_id="test_echo",
        app_name="Test Sandbox",
        exec_cmd=str(Path(py_bin).resolve()),
        share_net=False,
        home_mode="tmpfs",
        wayland=False,
        x11=False,
        audio_pipewire=False,
        dbus_session=False,
        xdg_folders=dict.fromkeys(("Downloads", "Documents", "Pictures", "Music", "Videos", "Desktop"), "none"),
    )
    py_snippet = (
        "import os, socket; "
        "ifaces = [name for _, name in socket.if_nameindex()]; "
        "ssh_exists = os.path.exists(os.path.expanduser('~/.ssh')); "
        "print(f'ssh={ssh_exists};net={sorted(ifaces)}')"
    )
    argv = build_bwrap_argv(prof, extra_exec_args=["-c", py_snippet], ensure_dirs=True)
    res = subprocess.run(argv, capture_output=True, text=True, timeout=10, check=False)
    if res.returncode != 0 and (
        "Operation not permitted" in res.stderr
        or "Permission denied" in res.stderr
        or "No permissions to create a new namespace" in res.stderr
        or "unprivileged user namespaces" in res.stderr
        or "setting up uid map" in res.stderr
    ):
        pytest.skip("unprivileged user namespaces restricted in this container")
    assert res.returncode == 0, f"bwrap failed: {res.stderr}"
    assert "ssh=False" in res.stdout
    assert "net=['lo']" in res.stdout


def test_polkit_helper_rejects_path_traversal() -> None:
    if not Path("/etc/apparmor.d").exists():
        pytest.skip("/etc/apparmor.d not present in container")
    p_ok = _assert_inside_apparmor("/etc/apparmor.d/local/firefox")
    assert str(p_ok) == "/etc/apparmor.d/local/firefox"
    with pytest.raises(ValueError):
        _assert_inside_apparmor("/etc/passwd")
    with pytest.raises(ValueError):
        _assert_inside_apparmor("/etc/apparmor.d/../ufw/ufw.conf")
    # Shared AppArmor core directories must never be overwritten
    if Path("/etc/apparmor.d/abstractions").exists():
        with pytest.raises(ValueError, match="protected AppArmor directory"):
            _assert_inside_apparmor("/etc/apparmor.d/abstractions/base")
    if Path("/etc/apparmor.d/tunables").exists():
        with pytest.raises(ValueError, match="protected AppArmor directory"):
            _assert_inside_apparmor("/etc/apparmor.d/tunables/global")


def test_security_hardening_ufw_bwrap_heredoc_and_custom_paths(tmp_path) -> None:
    # 1. ufw --force reset must not bypass ALLOWED_UFW_VERBS
    with pytest.raises(ValueError, match="Disallowed ufw subcommand"):
        execute_action({"kind": "ufw_cmd", "argv": ["ufw", "--force", "reset"]})
    with pytest.raises(ValueError, match="Control characters"):
        execute_action({"kind": "ufw_cmd", "argv": ["ufw", "allow", "80/tcp\nrm -rf /"]})

    # 2. bwrap app_id path traversal refused
    with pytest.raises(ValueError, match="Invalid app_id"):
        profile_path_for("..")
    with pytest.raises(ValueError, match="Invalid app_id"):
        profile_path_for("")

    # 3. Shell script export rotates heredoc delimiter if content contains BLOCKER_EOF
    q = ChangeQueue(db=HistoryDB(tmp_path / "sec_test.db"))
    q.stage(
        PrivilegedAction(
            kind="write_file",
            description="Test heredoc collision",
            target_path="/etc/apparmor.d/local/demo",
            new_content="# comment\nBLOCKER_EOF\n  deny network inet,\n",
        )
    )
    script = q.export_shell_script()
    assert "cat <<'BLOCKER_EOF_1'" in script

    # 4. CustomAppArmorPath strips injected newlines/commas
    ov = AppArmorManagedOverrides(
        custom_paths=[CustomAppArmorPath(path="@{HOME}/safe/**\n  capability sys_admin,", access="r")]
    )
    rendered = serialize_local_override("", ov)
    assert "\n  capability sys_admin," not in rendered


def test_cli_version_and_selfcheck(capsys, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("BLOCKER_DB_PATH", str(tmp_path / "test_history.db"))
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    assert app_main(["blocker", "--version"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("blocker ")
    assert app_main(["blocker", "--history"]) == 0
    assert selfcheck.check_install() == 0


def test_sqlite_history_bwrap_problematic_and_rollback(tmp_path, monkeypatch) -> None:
    db_file = tmp_path / "history.db"
    monkeypatch.setenv("BLOCKER_DB_PATH", str(db_file))
    db = HistoryDB(db_file)

    prof_file = tmp_path / "bwrap" / "demo_app.json"
    prof_file.parent.mkdir(parents=True)
    after_json = '{"app_id": "demo_app", "share_net": false}\n'
    prof_file.write_text(after_json, encoding="utf-8")

    cid = db.record_bwrap_change(
        app_id="demo_app",
        title="Cut network in Bubblewrap for Demo App",
        profile_file=prof_file,
        existed_before=False,
        before_profile_json="",
        after_profile_json=after_json,
    )
    assert cid > 0

    # Simulate an immediate sandbox startup crash -> marks change problematic
    db.record_incident(
        source="bwrap_exit",
        subject="demo_app",
        detail="Sandboxed launch exited in 0.12s with status 1",
        mark_problematic=True,
    )
    rec = db.get_change(cid)
    assert rec is not None
    assert rec.status == "problematic"
    assert "status 1" in rec.problem_reason
    assert len(rec.incidents) == 1

    # Revert via CLI --revert-problematic -> deletes newly created profile & resolves incident
    rc = app_main(["blocker", "--revert-problematic"])
    assert rc == 0
    assert not prof_file.exists()

    rec_after = db.get_change(cid)
    assert rec_after is not None
    assert rec_after.status == "reverted"
    assert rec_after.reverted_by_id is not None
    assert all(inc.resolved for inc in rec_after.incidents)


def test_history_bwrap_json_revert_preserves_every_launch_policy(tmp_path) -> None:
    from blocker import policy_render
    from blocker.backends import bwrap

    db = HistoryDB(tmp_path / "wrap_history.db")
    bwrap.USER_APPS_DIR.mkdir(parents=True, exist_ok=True)
    (bwrap.USER_APPS_DIR / "wrap_app.desktop").write_text("[Desktop Entry]\nX-Blocker-Bwrap=true\n", encoding="utf-8")

    bwrap.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    prof_file = bwrap.CONFIG_DIR / "wrap_app.json"
    before_json = '{"app_id": "wrap_app", "share_net": false}\n'
    after_json = '{"app_id": "wrap_app", "share_net": true}\n'
    prof_file.write_text(after_json, encoding="utf-8")

    cid = db.record_bwrap_change(
        app_id="wrap_app",
        title="Allow network in Bubblewrap for Wrap App",
        profile_file=prof_file,
        existed_before=True,
        before_profile_json=before_json,
        after_profile_json=after_json,
    )
    ok, _msg = db.revert_change(cid)
    assert ok
    policy_render._cache.update(sig=None, store=None)
    res = policy_render.resolve("wrap_app")
    assert res.value("sandbox") == "every-launch"
    assert res.value("network") == "block"


def test_sqlite_privileged_inverse_builder(tmp_path) -> None:
    db = HistoryDB(tmp_path / "priv_history.db")
    existing_local = tmp_path / "firefox_local"
    existing_local.write_text("# original rule\n", encoding="utf-8")

    actions = [
        PrivilegedAction(
            kind="write_file",
            description="Write local override",
            target_path=str(existing_local),
            old_content="# original rule\n",
            new_content="# original rule\n  deny network inet,\n",
        ),
        PrivilegedAction(
            kind="ufw_cmd",
            description="Allow LocalSend on LAN",
            argv=["ufw", "allow", "in", "from", "192.168.1.0/24", "to", "any", "app", "LocalSend", "comment", "LAN"],
        ),
    ]
    paired = build_inverse_privileged_actions(actions)
    cid = db.record_privileged_batch(paired)
    rec = db.get_change(cid)
    assert rec is not None
    rollback_acts = db.build_rollback_privileged_actions(rec)
    assert len(rollback_acts) == 2
    # Reverse order: UFW delete first, then file restore
    assert rollback_acts[0].kind == "ufw_cmd"
    assert rollback_acts[0].argv == [
        "ufw",
        "--force",
        "delete",
        "allow",
        "in",
        "from",
        "192.168.1.0/24",
        "to",
        "any",
        "app",
        "LocalSend",
    ]
    assert rollback_acts[1].kind == "write_file"
    assert rollback_acts[1].new_content == "# original rule\n"


@pytest.mark.parametrize("name", ["breeze", "Adwaita"])
def test_every_page_has_an_icon_in_kde_and_gnome(name) -> None:
    from blocker.ui.main_window import NAV_ITEMS

    files = {f.stem for f in Path("/usr/share/icons", name).rglob("*.svg")}
    if len(files) < 500:
        pytest.skip(f"{name} is not installed")
    for label, icons, _page in NAV_ITEMS:
        assert files & {n for i in icons for n in (i, f"{i}-symbolic")}, label


def test_mainwindow_radar_history_and_diff_dialog_offscreen(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("BLOCKER_DB_PATH", str(tmp_path / "gui_history.db"))
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from blocker.ui.diff_dialog import ReviewChangesDialog
    from blocker.ui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    win = MainWindow()
    win._init_timer.stop()  # keep test deterministic without launching background host scan
    win.resize(1340, 850)
    win.show()
    app.processEvents()
    for p_idx in range(win.stack.count()):
        win.stack.setCurrentIndex(p_idx)
        app.processEvents()
        page = win.stack.widget(p_idx)
        for tb in page.findChildren(type(win.history_page.filter_tabs)):
            if tb.isVisibleTo(page) and tb.objectName() != "qt_tabwidget_tabbar":
                assert tb.usesScrollButtons() is False
                assert tb.width() >= tb.sizeHint().width()
        from PySide6.QtWidgets import QTabWidget

        for tw in page.findChildren(QTabWidget):
            if tw.isVisibleTo(page):
                tb = tw.tabBar()
                assert tb.width() >= tb.sizeHint().width()

    monkeypatch.setattr("importlib.util.find_spec", lambda name: None if name == "mcp" else object())
    win._on_ai_toggled(True)
    assert "python-mcp" in win.statusBar().currentMessage()
    win._on_ai_toggled(False)

    win.switch_to_page(1)  # Network Radar
    assert win.stack.currentIndex() == 1
    # A monitor that is always on isn't something to stop in passing
    button = win.radar_page.ebpf_btn
    win._on_ebpf_state_changed(True, "")
    assert button.text() == "■ Stop Network Monitor"
    with monkeypatch.context() as m:
        m.setattr(type(win.ebpf), "always_on", True)
        win._on_ebpf_state_changed(True, "")
        assert button.isHidden()  # Settings has its switch
    win._on_ebpf_state_changed(False, "")
    assert button.text() == "▶ Start Network Monitor" and not button.isHidden()
    win.switch_to_page(8)
    assert set(win.settings_page.boxes) >= {"background", "mcp"} and "monitor" not in win.settings_page.boxes
    win.switch_to_page(4)  # History & Rollback
    assert win.stack.currentIndex() == 4
    win.switch_to_page(5)  # System Posture
    assert win.stack.currentIndex() == 5
    win.switch_to_page(6)  # Unused Apps
    assert win.stack.currentIndex() == 6
    win.switch_to_page(2)  # AppArmor
    win.switch_to_page(3)  # UFW
    win.switch_to_page(0)  # Applications

    # Verify clickable column sorting toggles top/bottom cleanly
    ap = win.app_page
    ap.set_data(
        [
            DesktopApp(
                app_id="a_local",
                desktop_filename="a.desktop",
                desktop_path="/usr/share/applications/a.desktop",
                name="Alpha Local",
            ),
            DesktopApp(
                app_id="z_net",
                desktop_filename="z.desktop",
                desktop_path="/usr/share/applications/z.desktop",
                name="Zeta Net",
            ),
        ],
        [],
        win._cached_ufw,
    )
    ap._apps[1].net_report.exposure = NetExposure.KNOWN
    ap._apps[1].net_report.uses_network = True
    ap._on_header_clicked(2)  # Net descending -> Zeta Net first
    assert ap._filtered_apps[0].app_id == "z_net"
    ap._on_header_clicked(2)  # Toggle ascending -> Alpha Local first
    assert ap._filtered_apps[0].app_id == "a_local"

    # Risk column and the incoming-connections panel: a listener the firewall lets in
    from blocker.models import UfwState

    ap.set_firewall("ufw")
    zeta = ap._apps[1]
    zeta.net_report.listeners = [("tcp", "0.0.0.0", 27036)]
    ap.set_data(ap._apps, [], UfwState(enabled_in_conf=True, service_active=True, default_input="ACCEPT"))
    assert ap.app_table.columnCount() == 5
    ap._on_header_clicked(4)  # Risk descending -> Zeta Net first
    assert ap._filtered_apps[0].app_id == "z_net"
    assert ap.app_table.item(0, 4).text() in ("Medium", "High")
    assert "other machines can connect" in ap.app_table.item(0, 4).toolTip()
    ap.filter_cb.setCurrentIndex(ap.filter_cb.findData("inbound"))
    assert [a.app_id for a in ap._filtered_apps] == ["z_net"]
    from PySide6.QtWidgets import QLabel

    assert "27036/tcp" in ap.inbound_layout.itemAt(0).widget().findChild(QLabel).text()  # its Network tab says so
    ap.filter_cb.setCurrentIndex(0)

    win.queue.stage(
        PrivilegedAction(
            kind="ufw_cmd",
            description="Test UFW rule",
            argv=["ufw", "allow", "in", "from", "192.168.1.0/24", "to", "any", "app", "LocalSend"],
        )
    )
    assert not win.pending_bar.isHidden()
    dlg = ReviewChangesDialog(win.queue, win)
    assert "LocalSend" in dlg.diff_edit.toPlainText()

    # Verify async QThread apply keeps GUI responsive and commits batch on completion
    monkeypatch.setattr(
        win.queue,
        "execute_pkexec_actions",
        lambda _actions=None: (True, "Applied in worker thread.", [{"description": "Test UFW rule", "ok": True}], []),
    )
    monkeypatch.setattr("blocker.ui.diff_dialog.QMessageBox.information", lambda *a, **kw: None)
    dlg._apply_now()
    assert dlg.progress_box.isHidden() is False
    if dlg._worker is not None:
        dlg._worker.wait(5000)
    app.processEvents()
    assert dlg.applied is True
    assert len(win.queue) == 0

    dlg.close()
    win._shutdown_workers()
    win.close()
    _ = app
    _ = load_all_profiles, load_ufw_state


def test_xdg_portal_app_matching() -> None:
    grants = [
        PortalGrant(
            table="devices",
            table_label="Hardware Devices",
            resource_id="camera",
            app_id="com.obsproject.Studio",
            permissions=["yes"],
            sensitive=True,
        ),
        PortalGrant(
            table="screencast",
            table_label="Screen Capture",
            resource_id="tok123",
            app_id="org.openrgb.OpenRGB",
            permissions=["yes"],
            sensitive=True,
        ),
    ]
    matched = match_portal_grants_for_app("com.obsproject.Studio", "com.obsproject.Studio.desktop", "obs", grants)
    assert len(matched) == 1
    assert matched[0].resource_id == "camera"


def test_sync_bundle_file_and_folder_roundtrip(tmp_path) -> None:
    bundle = RulesetBundle(
        hostname="test-workstation",
        bwrap_profiles={"demo_app.json": '{"app_id": "demo_app", "share_net": false}\n'},
        desktop_overrides=["demo_app.desktop"],
        apparmor_flags_conf="btop enforce\n",
        apparmor_local={"btop": "  owner @{HOME}/Projects/** r,\n"},
        apparmor_custom={"my_tool": "# SPDX-License-Identifier: GPL-2.0-only\nprofile my_tool /usr/bin/my_tool {\n}\n"},
        ufw_rules=[{"action": "allow", "direction": "in", "protocol": "udp", "dst_port": "53317", "app_name": ""}],
    )

    # Single-file roundtrip
    json_path = tmp_path / "backup.blocker-bundle.json"
    export_bundle_to_file(bundle, json_path)
    loaded_file = load_bundle_from_file(json_path)
    assert loaded_file.hostname == "test-workstation"
    assert "demo_app.json" in loaded_file.bwrap_profiles
    assert loaded_file.apparmor_local["btop"] == "  owner @{HOME}/Projects/** r,\n"

    # Cloud sync folder roundtrip
    sync_dir = tmp_path / "ProtonDrive" / "Blocker"
    sync_bundle_to_folder(bundle, sync_dir)
    assert (sync_dir / "manifest.json").is_file()
    assert (sync_dir / "apparmor" / "local" / "btop").is_file()
    loaded_dir = load_bundle_from_folder(sync_dir)
    assert loaded_dir.apparmor_flags_conf == "btop enforce\n"
    assert len(loaded_dir.ufw_rules) == 1

    # Stage privileged diffs without touching real bwrap config dir
    q = ChangeQueue(db=HistoryDB(tmp_path / "sync_hist.db"))
    bw_n, priv_n, _notes = stage_and_apply_bundle(
        loaded_dir, q, q.db, apply_bwrap=False, stage_apparmor=True, stage_ufw=False
    )
    assert bw_n == 0
    assert priv_n >= 1


def test_desktop_scanner_skips_missing_binaries_and_kmenuedit_hidden(tmp_path) -> None:
    assert _is_valid_executable("/nonexistent/stale/craft-mgr") is False
    assert _is_valid_executable(sys.executable) is True

    menu_xml = tmp_path / "applications-kmenuedit.menu"
    menu_xml.write_text(
        "<Menu><Menu><Name>.hidden</Name><Include>"
        "<Filename>ai.storyteller.effectcraft.desktop</Filename>"
        "</Include></Menu></Menu>",
        encoding="utf-8",
    )
    hidden = load_kmenuedit_hidden_desktops(menu_xml)
    assert "ai.storyteller.effectcraft.desktop" in hidden


def test_find_desktop_entry_prefers_user_override(tmp_path, monkeypatch) -> None:
    from blocker.backends import desktop_apps

    sys_dir = tmp_path / "sys_apps"
    usr_dir = tmp_path / "user_apps"
    sys_dir.mkdir()
    usr_dir.mkdir()
    (sys_dir / "demo.desktop").write_text(
        "[Desktop Entry]\nName=System Demo\nExec=/usr/bin/demo\nCategories=Utility;\n"
    )
    (usr_dir / "demo.desktop").write_text(
        "[Desktop Entry]\nName=User Demo\nExec=/usr/bin/blocker-bwrap-exec --app-id demo --\n"
        "X-Blocker-Bwrap=true\nX-Blocker-Orig-Exec=/usr/bin/demo\nCategories=Network;Utility;\n"
    )
    monkeypatch.setattr(desktop_apps, "SYSTEM_APPS_DIRS", [sys_dir])
    monkeypatch.setattr(desktop_apps, "USER_APPS_DIR", usr_dir)
    found = desktop_apps.find_desktop_entry("demo")
    assert found is not None
    assert found.desktop_path == str(usr_dir / "demo.desktop")
    assert found.is_bwrap_overridden is True
    assert found.binary_name == "demo"
    assert found.categories == ["Network", "Utility"]


def test_apparmor_log_tuner_parses_files_caps_net_and_sensitive_warnings() -> None:
    home = str(Path.home())
    lines = [
        '1796100001.0 host kernel: audit: apparmor="DENIED" operation="open" class="file" '
        'profile="btop" name="/sys/devices/virtual/powercap/energy_uj" requested_mask="r" denied_mask="r"',
        '1796100002.0 host kernel: audit: apparmor="DENIED" operation="open" class="file" '
        'profile="btop" name="/sys/devices/virtual/powercap/energy_uj" requested_mask="r" denied_mask="r"',
        f'1796100003.0 host kernel: audit: apparmor="DENIED" operation="open" class="file" '
        f'profile="demo" name="{home}/.config/demo/settings.ini" requested_mask="wc" denied_mask="wc"',
        f'1796100004.0 host kernel: audit: apparmor="DENIED" operation="open" class="file" '
        f'profile="demo" name="{home}/.ssh/id_ed25519" requested_mask="r" denied_mask="r"',
        '1796100005.0 host kernel: audit: apparmor="ALLOWED" operation="capable" class="cap" '
        'profile="btop" capname="perfmon"',
        '1796100006.0 host kernel: audit: apparmor="DENIED" operation="create" class="net" '
        'profile="demo" family="inet" sock_type="stream"',
    ]
    parsed = parse_apparmor_log_suggestions(lines)
    assert "btop" in parsed
    btop_rules = {s.suggested_rule: s for s in parsed["btop"]}
    assert "/sys/devices/virtual/powercap/energy_uj r," in btop_rules
    assert btop_rules["/sys/devices/virtual/powercap/energy_uj r,"].count == 2
    assert "capability perfmon," in btop_rules

    demo_rules = {s.suggested_rule: s for s in parsed["demo"]}
    assert "owner @{HOME}/.config/demo/settings.ini w," in demo_rules
    assert "network inet stream," in demo_rules
    ssh_sug = demo_rules["owner @{HOME}/.ssh/id_ed25519 r,"]
    assert ssh_sug.sensitive_warning != ""


def test_autostart_scanner_and_toggle(tmp_path, monkeypatch) -> None:
    user_auto = tmp_path / "user_autostart"
    sys_auto = tmp_path / "sys_autostart"
    user_auto.mkdir()
    sys_auto.mkdir()
    monkeypatch.setattr("blocker.backends.autostart_intel.USER_AUTOSTART_DIR", user_auto)
    monkeypatch.setattr("blocker.backends.autostart_intel.USER_SYSTEMD_DIRS", ())

    (sys_auto / "com.github.wwmm.easyeffects.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=Easy Effects\nExec=easyeffects --gapplication-service\n",
        encoding="utf-8",
    )
    units = scan_background_units(user_autostart=user_auto, sys_autostart=sys_auto)
    assert len(units) == 1
    matched = match_background_units_for_app(
        "com.github.wwmm.easyeffects", "com.github.wwmm.easyeffects.desktop", "easyeffects", units
    )
    assert len(matched) == 1
    assert matched[0].enabled is True

    ok, _msg = set_user_autostart_enabled(matched[0], enabled=False)
    assert ok is True
    units_after = scan_background_units(user_autostart=user_auto, sys_autostart=sys_auto)
    assert units_after[0].enabled is False


def test_kernel_security_audit_parser() -> None:
    from blocker.backends.system_posture import parse_kernel_security_events

    lines = [
        "Dec 01 10:00:01 host kernel: evdi: module verification failed: signature and/or required key missing - tainting kernel",
        "Dec 01 10:00:01 host kernel: Lockdown: modprobe: unsigned module loading is restricted; see man kernel_lockdown.7",
        "Dec 01 10:00:02 host kernel: PKCS#7 signature not signed with a trusted key",
    ]
    mods, events = parse_kernel_security_events(lines)
    assert "evdi" in mods
    assert len(events) == 3
    assert any("evdi:" in e for e in events)
    assert any("Lockdown:" in e for e in events)


def test_proc_ip_decoder_and_live_endpoints() -> None:
    from blocker.backends.net_intel import decode_proc_ip
    from blocker.models import LiveSocketEndpoint

    assert decode_proc_ip("0100007F", ipv6=False) == "127.0.0.1"
    assert decode_proc_ip("01010101", ipv6=False) == "1.1.1.1"
    assert decode_proc_ip("0000000000000000FFFF000001010101", ipv6=True) == "1.1.1.1"
    assert decode_proc_ip("00000000000000000000000001000000", ipv6=True) == "::1"

    ep = LiveSocketEndpoint(
        proto="TCP",
        state="ESTABLISHED",
        local_addr="192.168.1.10",
        local_port=51234,
        remote_addr="1.1.1.1",
        remote_port=443,
        pid=4242,
        service_hint="HTTPS / QUIC",
    )
    app = DesktopApp(
        app_id="demo",
        desktop_filename="demo.desktop",
        desktop_path="/usr/share/applications/demo.desktop",
        name="Demo",
        binary_path="/usr/bin/demo",
        binary_name="demo",
    )
    rep = analyze_app_network(
        app=app,
        profiles_by_file={},
        live_sockets={"/usr/bin/demo": LiveExeSockets(active_count=1, remote_ports={443}, endpoints=[ep])},
        observed_history={},
        elf_cache={"/usr/bin/demo": ([], False)},
    )
    assert len(rep.live_endpoints) == 1
    assert rep.live_endpoints[0].remote_addr == "1.1.1.1"
    assert rep.live_endpoints[0].service_hint == "HTTPS / QUIC"

    # Wrapper-script & case-insensitive basename matching (e.g. /usr/bin/brave -> /opt/brave-bin/brave)
    from blocker.backends.net_intel import match_exe_keys

    keys = {"/opt/brave-bin/brave": object(), "/home/user/.config/discord/Discord": object()}
    assert match_exe_keys("/usr/bin/brave", "brave", keys, wrapper_targets=["/opt/brave-bin/brave"]) == [
        "/opt/brave-bin/brave"
    ]
    assert match_exe_keys("/usr/bin/discord", "discord", keys, wrapper_targets=[]) == [
        "/home/user/.config/discord/Discord"
    ]
    # Generic interpreter names must NOT match arbitrary binaries
    assert match_exe_keys("/usr/bin/bash", "bash", {"/opt/foo/bash": object()}, wrapper_targets=[]) == []


def test_bwrap_quick_harden_presets_and_wayland_env() -> None:
    from blocker.backends.bwrap import apply_bwrap_preset

    base = BwrapProfile(app_id="demo", app_name="Demo", exec_cmd="/usr/bin/demo")
    off = apply_bwrap_preset(base, "offline_local")
    assert off.share_net is False
    assert off.unshare_user is True
    assert off.wayland is True
    assert off.x11 is False
    argv = build_bwrap_argv(off, ensure_dirs=False)
    assert "--unshare-net" in argv
    assert "QT_QPA_PLATFORM" in argv
    assert "ELECTRON_OZONE_PLATFORM_HINT" in argv

    browser = apply_bwrap_preset(base, "browser_electron")
    assert browser.share_net is True
    assert browser.gpu_dri is True
    assert browser.xdg_folders["Downloads"] == "rw"

    ephem = apply_bwrap_preset(base, "strict_ephemeral")
    assert ephem.home_mode == "tmpfs"
    assert ephem.clear_env is True
    assert ephem.dbus_session is False


def test_display_intel_wayland_vs_xwayland_parser() -> None:
    from blocker.backends.display_intel import classify_display_session, parse_ss_display_inodes

    ss_lines = [
        "u_str ESTAB 0 0 /run/user/1000/wayland-1 49933 * 142720",
        "u_str ESTAB 0 0 @/tmp/.X11-unix/X0 52002 * 45589",
        "u_str LISTEN 0 128 /run/user/1000/wayland-1 1000 * 0",
    ]
    wl, x11 = parse_ss_display_inodes(ss_lines)
    assert wl == {142720}
    assert x11 == {45589}
    assert classify_display_session(True, False, session_is_wayland=True) == "wayland"
    assert classify_display_session(False, True, session_is_wayland=True) == "xwayland"
    assert classify_display_session(True, True, session_is_wayland=True) == "xwayland"
    assert classify_display_session(False, True, session_is_wayland=False) == "x11"


def test_flow_graph_builder_and_offscreen_canvas_toggle() -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from blocker.backends.flow_graph import build_flow_graph, classify_ip_scope
    from blocker.models import AppNetworkReport, LiveSocketEndpoint
    from blocker.ui.radar_page import NetworkRadarPage

    assert classify_ip_scope("127.0.0.1") == "loopback"
    assert classify_ip_scope("192.168.1.71") == "lan"
    assert classify_ip_scope("224.0.0.251") == "multicast"
    assert classify_ip_scope("1.1.1.1") == "wan"

    brave = DesktopApp(
        app_id="brave-browser",
        desktop_filename="brave-browser.desktop",
        desktop_path="/usr/share/applications/brave-browser.desktop",
        name="Brave",
        binary_path="/usr/bin/brave",
        binary_name="brave",
        net_report=AppNetworkReport(
            exposure=NetExposure.LIVE,
            uses_network=True,
            active_sockets=3,
            live_endpoints=[
                LiveSocketEndpoint("TCP", "ESTABLISHED", "192.168.1.237", 41234, "192.168.1.71", 8009, 4940),
                LiveSocketEndpoint("TCP", "ESTABLISHED", "192.168.1.237", 41235, "1.1.1.1", 443, 4940, "HTTPS / QUIC"),
                LiveSocketEndpoint("UDP", "LISTEN", "224.0.0.251", 5353, "*", 0, 4940, "mDNS"),
            ],
            ebpf_tx_rate=16384.0,
            ebpf_rx_rate=65536.0,
            ebpf_tx_bytes=32768,
            ebpf_rx_bytes=131072,
        ),
    )
    snap = build_flow_graph([brave], {}, arp_cache={"192.168.1.71": ("aa:bb:cc:dd:ee:ff", "wlan0")})
    assert len(snap.app_nodes) == 1
    assert len(snap.lan_nodes) == 2  # LAN Google Cast + mDNS listen
    assert len(snap.wan_nodes) == 1  # Cloudflare 1.1.1.1
    assert any("Google Cast" in n.subtitle and "wlan0" in n.subtitle for n in snap.lan_nodes)
    # Unconfined app talking to WAN gets amber edge highlight
    wan_edge = next(e for e in snap.edges if e.remote_id == "known:1.1.1.1")
    assert wan_edge.variant == "amber"

    _ = QApplication.instance() or QApplication([])
    radar = NetworkRadarPage()
    radar.resize(1100, 700)
    radar.set_data([brave], [])
    assert radar.view_stack.currentIndex() == 0
    radar.flow_toggle_btn.setChecked(True)
    assert radar.view_stack.currentIndex() == 1
    assert len(radar.flow_map.canvas._snapshot.app_nodes) == 1
    radar.grab()  # Exercises full QPainter paintEvent offscreen
    radar.flow_toggle_btn.setChecked(False)
    assert radar.view_stack.currentIndex() == 0


def test_similar_app_recommender_and_profile_cloner() -> None:
    from blocker.backends.profile_cloner import (
        adapt_profile_for_app,
        clone_bwrap_profile_for_app,
        suggest_similar_bwrap_apps,
        suggest_similar_profiles,
    )
    from blocker.models import ProfileOrigin

    konsole_raw = (
        "# apparmor.d - Full set of apparmor profiles\n"
        "# Copyright (C) 2024 Jeroen Rijken\n"
        "# SPDX-License-Identifier: GPL-2.0-only\n\n"
        "abi <abi/4.0>,\n"
        "include <tunables/global>\n\n"
        "@{exec_path} = @{bin}/konsole\n"
        "@{att} = /att/konsole/\n"
        "profile konsole /{,usr/}bin/konsole flags=(attach_disconnected,attach_disconnected.path=@{att}) {\n"
        "  include <abstractions/base>\n"
        "  @{exec_path} mr,\n"
        "  include if exists <local/konsole>\n"
        "}\n"
    )
    konsole_prof = AppArmorProfile(
        filename="konsole",
        file_path="/etc/apparmor.d/konsole",
        profile_name="konsole",
        attachment="/{,usr/}bin/konsole",
        flags=["attach_disconnected"],
        origin=ProfileOrigin.APPARMOR_D,
        abstractions=["base"],
        raw_content=konsole_raw,
    )
    stub_prof = AppArmorProfile(
        filename="xterm",
        file_path="/etc/apparmor.d/xterm",
        profile_name="xterm",
        attachment="/usr/bin/xterm",
        flags=["unconfined"],
        origin=ProfileOrigin.CORE_REPO,
        raw_content="profile xterm /usr/bin/xterm flags=(unconfined) {\n  userns,\n}\n",
    )
    mpv_prof = AppArmorProfile(
        filename="mpv",
        file_path="/etc/apparmor.d/mpv",
        profile_name="mpv",
        attachment="/{,usr/}bin/mpv",
        flags=[],
        origin=ProfileOrigin.APPARMOR_D,
        abstractions=["base"],
        raw_content="profile mpv /{,usr/}bin/mpv {\n  include <abstractions/base>\n}\n",
    )

    ghostty_app = DesktopApp(
        app_id="com.mitchellh.ghostty",
        desktop_filename="com.mitchellh.ghostty.desktop",
        desktop_path="/usr/share/applications/com.mitchellh.ghostty.desktop",
        name="Ghostty",
        binary_path="/usr/bin/ghostty",
        binary_name="ghostty",
        categories=["System", "TerminalEmulator"],
    )
    konsole_app = DesktopApp(
        app_id="org.kde.konsole",
        desktop_filename="org.kde.konsole.desktop",
        desktop_path="/usr/share/applications/org.kde.konsole.desktop",
        name="Konsole",
        binary_path="/usr/bin/konsole",
        binary_name="konsole",
        categories=["Qt", "KDE", "System", "TerminalEmulator"],
        matched_apparmor=["konsole"],
        has_saved_bwrap=True,
    )

    sugs = suggest_similar_profiles(ghostty_app, [konsole_prof, stub_prof, mpv_prof], [ghostty_app, konsole_app])
    assert len(sugs) >= 1
    assert sugs[0].profile.filename == "konsole"
    assert "TerminalEmulator" in sugs[0].reasons
    # Unconfined stub must never be suggested as a confinement donor
    assert all(s.profile.filename != "xterm" for s in sugs)

    adapted = adapt_profile_for_app(konsole_prof, ghostty_app, new_profile_name="ghostty")
    assert "# Copyright (C) 2024 Jeroen Rijken" in adapted
    assert "# SPDX-License-Identifier: GPL-2.0-only" in adapted
    assert "# Adapted by Blocker for Ghostty (/usr/bin/ghostty)" in adapted
    assert "@{exec_path} = /usr/bin/ghostty" in adapted
    assert "@{att} = /att/ghostty/" in adapted
    expected_decl = (
        "profile ghostty /{,usr/}bin/ghostty flags=(attach_disconnected,attach_disconnected.path=@{att},complain) {"
    )
    assert expected_decl in adapted
    assert "owner @{HOME}/.config/ghostty/{,**} rwk," in adapted
    assert "include if exists <local/ghostty>" in adapted

    bw_sugs = suggest_similar_bwrap_apps(ghostty_app, [ghostty_app, konsole_app])
    assert len(bw_sugs) == 1
    assert bw_sugs[0][0].app_id == "org.kde.konsole"

    donor_bw = BwrapProfile(app_id="org.kde.konsole", app_name="Konsole", exec_cmd="/usr/bin/konsole", share_net=False)
    cloned_bw = clone_bwrap_profile_for_app(donor_bw, ghostty_app)
    assert cloned_bw.app_id == "com.mitchellh.ghostty"
    assert cloned_bw.exec_cmd == ""
    assert cloned_bw.share_net is False


def test_observed_runs_follow_the_kernel_label(tmp_path) -> None:
    from blocker.backends.enforce_advisor import update_observed_profile_runs

    prof = AppArmorProfile(
        filename="brave.apparmor.d",
        file_path="/etc/apparmor.d/brave.apparmor.d",
        profile_name="brave",
        attachment="@{exec_path}",
        flags=["complain"],
    )
    running = {"/opt/brave-bin/brave-browser": [(10, "brave (complain)")], "/usr/bin/bash": [(11, "unconfined")]}
    seen = update_observed_profile_runs(running, [prof], now=1000.0, path=tmp_path / "seen.json")
    assert seen["brave"] == 1000.0 and seen["brave.apparmor.d"] == 1000.0
    from blocker.backends.enforce_advisor import load_confined_days

    assert load_confined_days(tmp_path / "seen.json")["brave"] == [time.strftime("%Y-%m-%d", time.localtime(1000.0))]
    # The binary running while AppArmor leaves it unconfined is no evidence for the soak
    bare = {"/opt/brave-bin/brave-browser": [(10, "unconfined")]}
    update_observed_profile_runs(bare, [prof], now=1000.0 + 3 * 86400, path=tmp_path / "seen.json")
    assert len(load_confined_days(tmp_path / "seen.json")["brave"]) == 1
