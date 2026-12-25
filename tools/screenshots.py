#!/usr/bin/env python3
"""Render the README screenshots offscreen from a fixed demo machine (never the real one).

    just screenshots          # or: python tools/screenshots.py [OUT_DIR]

HOME, USER and Blocker's history database point at a throwaway folder, and the state refresh
worker is replaced with a demo snapshot, so nothing about the machine running this ends up in
an image: no app list, user name, traffic, network peers, kernel or firmware details.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

OUT = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "docs" / "screenshots")
_tmp = tempfile.mkdtemp(prefix="blocker-shots-")
os.environ.update(
    HOME=_tmp,
    USER="alex",
    LOGNAME="alex",
    QT_QPA_PLATFORM="offscreen",
    BLOCKER_DB_PATH=str(Path(_tmp) / "history.db"),
    XDG_RUNTIME_DIR=_tmp,
)
for var in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "DBUS_SESSION_BUS_ADDRESS"):
    os.environ.pop(var, None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import json  # noqa: E402
import socket  # noqa: E402
import threading  # noqa: E402
from types import SimpleNamespace  # noqa: E402

socket.gethostname = lambda: "workstation"  # the flow map names the host

from PySide6.QtGui import QIcon  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from blocker import problems, review  # noqa: E402
from blocker.backends import apparmor_lost, audit_log, log_digest, netmon_client  # noqa: E402
from blocker.backends.history_db import ChangeRecord, HistoryDB, IncidentRecord  # noqa: E402
from blocker.backends.mac import MacSupport  # noqa: E402
from blocker.backends.risk import Reason, Risk, assess, protection_label  # noqa: E402
from blocker.backends.system_posture import PostureCheck, SystemPostureReport  # noqa: E402
from blocker.backends.unused_apps import PackageMeta, UnusedGroup, UnusedReport  # noqa: E402
from blocker.i18n import count  # noqa: E402
from blocker.models import (  # noqa: E402
    AppArmorProfile,
    AppNetworkReport,
    AppPrivilegeReport,
    DesktopApp,
    LiveSocketEndpoint,
    NetExposure,
    PortalGrantEntry,
    PrivilegeTier,
    ProfileOrigin,
    UfwRule,
    UfwState,
)
from blocker.plan import Plan  # noqa: E402
from blocker.ui import main_window  # noqa: E402
from blocker.ui.audit_log_dialog import LogInfo  # noqa: E402
from blocker.ui.problem_dialog import ProblemDialog  # noqa: E402

NOW = time.time()
GROUPS = [("video", "GPU & V4L2 camera nodes"), ("audio", "direct ALSA sound devices")]


def _user(**kw) -> AppPrivilegeReport:
    isolated = kw.get("groups_isolated_by_bwrap", False)
    reason = (
        "Runs as alex (uid=1000), in a sandbox where your groups count for nothing"
        if isolated
        else "Runs as alex (uid=1000), with what these groups allow: video, audio"
    )
    return AppPrivilegeReport(
        tier=PrivilegeTier.USER,
        run_user="alex",
        primary_group="alex",
        sensitive_groups=list(GROUPS),
        reasons=[reason],
        **kw,
    )


def _net(kind: str, *, peers=(), listen=(), libs=("libQt6Network.so.6",)) -> AppNetworkReport:
    eps = [
        LiveSocketEndpoint("tcp", "ESTABLISHED", "192.168.1.20", 40000 + i, addr, port, 4100 + i, hint)
        for i, (addr, port, hint) in enumerate(peers)
    ]
    exposure = {"live": NetExposure.LIVE, "net": NetExposure.KNOWN, "cut": NetExposure.BLOCKED}.get(
        kind, NetExposure.LOCAL
    )
    signals = []
    ports, listens = sorted({p for _, p, _ in peers}), sorted({p for _, _, p in listen})
    if eps:
        signals.append(f"{count(len(eps), 'open connection')} to port {', '.join(map(str, ports))}")
    if listens:
        signals.append("Listens on " + ", ".join(map(str, listens)))
    if kind != "local":
        signals.append("Uses " + ", ".join(lib.split(".so")[0] for lib in libs))
    return AppNetworkReport(
        exposure=exposure,
        uses_network=kind in ("live", "net"),
        is_blocked=kind == "cut",
        active_sockets=len(eps),
        listening_ports=listens,
        remote_ports=ports,
        live_endpoints=eps,
        listeners=list(listen),
        linked_net_libs=list(libs) if kind != "local" else [],
        signals=signals,
        ebpf_tx_rate=18_000.0 if kind == "live" else 0.0,
        ebpf_rx_rate=240_000.0 if kind == "live" else 0.0,
    )


def _app(app_id: str, name: str, binary: str, icon: str, net: str = "local", **kw) -> DesktopApp:
    net_kw = kw.pop("net_kw", {})
    app = DesktopApp(
        app_id=app_id,
        desktop_filename=f"{app_id}.desktop",
        desktop_path=f"/usr/share/applications/{app_id}.desktop",
        name=name,
        icon_name=icon,
        binary_name=binary,
        binary_path=f"/usr/bin/{binary}",
        exec_line=f"/usr/bin/{binary} %U",
        **kw,
    )
    app.net_report = _net(net, **net_kw)
    if app.priv_report.run_user == "":
        app.priv_report = _user()
    return app


def demo_apps() -> list[DesktopApp]:
    cdn = [("203.0.113.10", 443, "HTTPS"), ("198.51.100.25", 443, "HTTPS"), ("1.1.1.1", 853, "DNS-over-TLS")]
    apps = [
        _app(
            "org.mozilla.firefox",
            "Firefox",
            "firefox",
            "firefox",
            "live",
            net_kw={"peers": cdn},
            matched_apparmor=["firefox"],
            running_pids=[(4100, "firefox (enforce)")],
        ),
        _app(
            "org.kde.ktorrent",
            "KTorrent",
            "ktorrent",
            "ktorrent",
            "live",
            is_bwrap_overridden=True,
            has_saved_bwrap=True,
            policy_sandbox="every-launch",
            net_kw={
                "peers": [("198.51.100.70", 51413, "BitTorrent")],
                "listen": [("tcp", "0.0.0.0", 6881), ("udp", "0.0.0.0", 6881), ("udp", "0.0.0.0", 1900)],
            },
            running_pids=[(4200, "unconfined")],
        ),
        _app("org.kde.dolphin", "Dolphin", "dolphin", "system-file-manager", matched_apparmor=["dolphin"]),
        _app("org.kde.kate", "Kate", "kate", "kate", "net"),
        _app("org.kde.konsole", "Konsole", "konsole", "utilities-terminal", matched_apparmor=["konsole"]),
        _app(
            "org.kde.kdeconnect.app",
            "KDE Connect",
            "kdeconnect-app",
            "kdeconnect",
            "live",
            net_kw={
                "peers": [("192.168.1.31", 1716, "KDE Connect")],
                "listen": [("tcp", "::", 1716), ("udp", "::", 1716)],
            },
            background_helpers=[object()],
        ),
        _app(
            "org.signal.Signal",
            "Signal",
            "signal-desktop",
            "signal-desktop",
            "live",
            net_kw={"peers": [("203.0.113.65", 443, "HTTPS")]},
            matched_apparmor=["signal-desktop"],
            has_saved_bwrap=True,
            is_bwrap_overridden=True,
            policy_sandbox="every-launch",
        ),
        _app("org.gimp.GIMP", "GNU Image Manipulation Program", "gimp", "gimp", matched_apparmor=["gimp"]),
        _app("org.inkscape.Inkscape", "Inkscape", "inkscape", "inkscape"),
        _app(
            "org.libreoffice.LibreOffice.writer",
            "LibreOffice Writer",
            "libreoffice",
            "libreoffice-writer",
            matched_apparmor=["libreoffice"],
        ),
        _app("mpv", "mpv Media Player", "mpv", "mpv", "net", matched_apparmor=["mpv"]),
        _app(
            "steam",
            "Steam",
            "steam",
            "steam",
            "live",
            display_session="xwayland",
            net_kw={"peers": [("198.51.100.88", 443, "HTTPS")], "listen": [("tcp", "0.0.0.0", 27036)]},
        ),
        _app(
            "org.kde.kinfocenter",
            "Info Center",
            "kinfocenter",
            "hwinfo",
            priv_report=AppPrivilegeReport(
                tier=PrivilegeTier.ELEVATED,
                run_user="alex",
                polkit_actions=["org.kde.kinfocenter.dmidecode.exec"],
                reasons=["Has a helper that runs as root: org.kde.kinfocenter.dmidecode.exec"],
            ),
        ),
        _app(
            "org.kde.partitionmanager",
            "KDE Partition Manager",
            "partitionmanager",
            "partitionmanager",
            priv_report=AppPrivilegeReport(
                tier=PrivilegeTier.ROOT, run_user="root", reasons=["Becomes root through pkexec"]
            ),
        ),
        _app(
            "obs",
            "OBS Studio",
            "obs",
            "com.obsproject.Studio",
            "net",
            portal_grants=[
                PortalGrantEntry("screencast", "Screen cast", "obs", "com.obsproject.Studio", ["yes"], sensitive=True)
            ],
        ),
        _app(
            "org.localsend.localsend_app",
            "LocalSend",
            "localsend",
            "localsend",
            "live",
            net_kw={"listen": [("tcp", "0.0.0.0", 53317), ("udp", "0.0.0.0", 53317)]},
        ),
        _app(
            "btop",
            "btop++",
            "btop",
            "btop",
            matched_apparmor=["btop"],
            priv_report=AppPrivilegeReport(
                tier=PrivilegeTier.ELEVATED,
                run_user="alex",
                file_caps=["cap_dac_read_search", "cap_perfmon"],
                reasons=["Has file capabilities: cap_dac_read_search, cap_perfmon"],
            ),
        ),
        _app("vlc", "VLC media player", "vlc", "vlc", "net"),
    ]
    apps[1].priv_report = _user(groups_isolated_by_bwrap=True)
    apps[6].priv_report = _user(groups_isolated_by_bwrap=True)
    return apps


def _profile(name: str, mode: str, origin=ProfileOrigin.APPARMOR_D) -> AppArmorProfile:
    body = (
        "# apparmor.d - Full set of apparmor profiles\n# SPDX-License-Identifier: GPL-2.0-only\n\n"
        f"abi <abi/4.0>,\ninclude <tunables/global>\n\n@{{exec_path}} = @{{bin}}/{name}\n"
        f"profile {name} @{{exec_path}} flags=(attach_disconnected{',complain' if mode == 'complain' else ''}) {{\n"
        "  include <abstractions/base>\n  include <abstractions/kde-strict>\n  include <abstractions/user-download-strict>\n\n"
        "  @{exec_path} mr,\n  owner @{user_config_dirs}/{,**} r,\n\n"
        f"  include if exists <local/{name}>\n}}\n"
    )
    return AppArmorProfile(
        filename=name,
        file_path=f"/etc/apparmor.d/{name}",
        profile_name=name,
        attachment=f"/usr/bin/{name}",
        flags=["attach_disconnected", *(["complain"] if mode == "complain" else [])],
        is_repo_owned=True,
        origin=origin,
        raw_content=body,
        local_include=f"local/{name}",
        local_file_path=f"/etc/apparmor.d/local/{name}",
    )


def demo_profiles() -> list[AppArmorProfile]:
    enforce = ("firefox", "dolphin", "konsole", "signal-desktop", "gimp", "btop", "libreoffice", "mpv")
    complain = ("akonadi", "baloo", "dconf-service", "discord", "ghostty", "kate", "kded", "okular", "spectacle")
    return [_profile(n, "enforce") for n in enforce] + [_profile(n, "complain") for n in complain]


def demo_posture() -> SystemPostureReport:
    rows = [  # as blocker.backends.system_posture words them
        ("secure_boot", "platform", "Secure Boot", "Enabled", "green", "SecureBoot=1",
         "Only a boot loader and kernel signed with keys the firmware knows can start.",
         "On Arch and CachyOS, sbctl or limine-enroll-config look after the keys."),
        ("tpm2", "platform", "TPM", "Active", "green", "TPM 2.0 (/dev/tpmrm0)",
         "It can keep keys, to unlock an encrypted disk for example, and vouch for how the system started.", ""),
        ("lockdown", "platform", "Kernel lockdown", "Integrity", "green", "integrity",
         "Not even root can change the running kernel or load modules nobody signed.", ""),
        ("lsm_stack", "kernel", "Security modules", "6 Active", "green",
         "capability, landlock, lockdown, yama, apparmor, bpf", "What this kernel has to limit programs.", ""),
        ("yama_ptrace", "kernel", "Looking into other processes", "Allowed", "amber", "ptrace_scope = 0",
         "Any of your apps can read what another has in memory, passwords included.", ""),
        ("userns", "kernel", "User namespaces", "Ready", "blue", "max_user_namespaces = 255981",
         "Sandboxes are made with them: Blocker's, Flatpak's and those of browsers.", ""),
        ("iommu", "platform", "Memory protection from devices", "Active", "green", "31 IOMMU groups",
         "Devices, also those plugged in over Thunderbolt, only reach memory meant for them.", ""),
        ("aslr", "hardware", "Memory layout at random (ASLR)", "Full (2)", "green", "randomize_va_space = 2",
         "Programs lie somewhere else in memory at each start, which makes flaws in them harder to use.", ""),
    ]  # fmt: skip
    checks = [PostureCheck(*row) for row in rows]
    return SystemPostureReport(
        kernel_release="6.18.2-arch1-1",
        distro_name="Arch Linux",
        boot_mode="UEFI",
        secure_boot_state="Enabled",
        secure_boot_variant="green",
        tpm_state="TPM 2.0",
        tpm_variant="green",
        lockdown_state="Integrity",
        lockdown_variant="green",
        lsm_list=["capability", "landlock", "lockdown", "yama", "apparmor", "bpf"],
        checks=checks,
    )


def demo_changes() -> list[ChangeRecord]:
    rows = [
        (6, "bwrap", "org.kde.ktorrent", "Start KTorrent in its sandbox", "applied"),
        (5, "apparmor", "signal-desktop", "Set signal-desktop to enforce", "applied"),
        (4, "ufw", "ufw", "UFW ALLOW 6881/tcp from Anywhere (KTorrent inbound)", "applied"),
        (3, "apparmor", "ghostty", "Set ghostty to enforce", "problematic"),
        (2, "bwrap", "org.signal.Signal", "Sandbox Signal on every launch", "applied"),
        (1, "apparmor", "firefox", "Add Blocker's deny rules to local/firefox", "applied"),
    ]
    out = []
    for i, layer, subject, title, status in rows:
        rec = ChangeRecord(i, NOW - (7 - i) * 5400, layer, subject, title, status, txid=f"20261219T1{i}0000-demo{i}")
        if status == "problematic":
            rec.problem_reason = "DENIED exec on /usr/bin/arch-update for profile 'ghostty'"
            rec.incidents = [IncidentRecord(1, NOW, i, problems.DENIED, subject, rec.problem_reason, False)]
        out.append(rec)
    return out


def demo_unused_report(apps: list[DesktopApp]) -> UnusedReport:
    by_id = {a.app_id: a for a in apps}
    prusa_app = DesktopApp(
        app_id="com.prusa3d.PrusaSlicer//beta",
        desktop_filename="com.prusa3d.PrusaSlicer.desktop",
        desktop_path="",
        name="PrusaSlicer (beta)",
        binary_name="prusa-slicer",
    )
    ardour_app = DesktopApp(
        app_id="org.ardour.Ardour",
        desktop_filename="org.ardour.Ardour.desktop",
        desktop_path="",
        name="Ardour",
        binary_name="ardour9",
    )
    audiotool_app = DesktopApp(
        app_id="audiotool",
        desktop_filename="audiotool.desktop",
        desktop_path="/home/alex/.local/share/applications/audiotool.desktop",
        name="AudioTool",
        binary_path="/home/alex/Applications/AudioTool-2.1.AppImage",
        binary_name="AudioTool-2.1.AppImage",
    )
    groups = [
        UnusedGroup(
            key="flatpak:com.prusa3d.PrusaSlicer//beta:system installation (beta branch)",
            title="PrusaSlicer (beta)",
            apps=[prusa_app],
            package=PackageMeta(
                name="com.prusa3d.PrusaSlicer//beta",
                manager="flatpak",
                version="3.0.0",
                installed_size_bytes=345 * 1024**2,
                uninstall_override="flatpak uninstall com.prusa3d.PrusaSlicer//beta",
            ),
            risk=Risk(
                "medium",
                3,
                [
                    Reason(1, "reaches the network (Flatpak permission)"),
                    Reason(2, "Flatpak has broad host or home filesystem access"),
                ],
            ),
            last_seen=0.0,
        ),
        UnusedGroup(
            key="pacman:btop",
            title="btop++",
            apps=[by_id["btop"]],
            package=PackageMeta(
                name="btop",
                manager="pacman",
                version="1.4.2-1",
                installed_size_bytes=2 * 1024**2,
                install_reason="explicit",
            ),
            risk=Risk(
                "medium",
                4,
                [
                    Reason(2, "has extra privileges (file capabilities, setgid or a Polkit helper)"),
                    Reason(2, "nothing confines it"),
                ],
            ),
            last_seen=NOW - 48 * 86400,
            sources=("systemd",),
        ),
        UnusedGroup(
            key="flatpak:org.ardour.Ardour:system installation (stable branch)",
            title="Ardour",
            apps=[ardour_app],
            package=PackageMeta(
                name="org.ardour.Ardour",
                manager="flatpak",
                version="8.12.0",
                installed_size_bytes=169 * 1024**2,
                uninstall_override="flatpak uninstall org.ardour.Ardour",
            ),
            risk=Risk("low", 2, [Reason(1, "reaches the network (Flatpak permission)")]),
            last_seen=NOW - 62 * 86400,
            sources=("kde",),
        ),
        UnusedGroup(
            key="pacman:vlc",
            title="VLC media player",
            apps=[by_id["vlc"]],
            package=PackageMeta("vlc", "pacman", version="3.0.21-1", installed_size_bytes=58 * 1024**2),
            risk=Risk("medium", 3, [Reason(1, "uses the network"), Reason(2, "nothing confines it")]),
            last_seen=NOW - 41 * 86400,
            sources=("kde",),
        ),
        UnusedGroup(
            key="pacman:inkscape",
            title="Inkscape",
            apps=[by_id["org.inkscape.Inkscape"]],
            package=PackageMeta("inkscape", "pacman", version="1.4.0-2", installed_size_bytes=193 * 1024**2),
            risk=Risk("low", 2, [Reason(2, "nothing confines it")]),
            last_seen=NOW - 93 * 86400,
            sources=("kde", "systemd"),
        ),
        UnusedGroup(
            key="pacman:gimp",
            title="GNU Image Manipulation Program",
            apps=[by_id["org.gimp.GIMP"]],
            package=PackageMeta("gimp", "pacman", version="3.0.2-1", installed_size_bytes=142 * 1024**2),
            risk=Risk("low", 1, []),
            last_seen=NOW - 55 * 86400,
            sources=("kde",),
        ),
        UnusedGroup(
            key="appimage:AudioTool-2.1.AppImage",
            title="AudioTool",
            apps=[audiotool_app],
            package=PackageMeta(
                name="AudioTool-2.1.AppImage",
                manager="appimage",
                version="2.1.0",
                installed_size_bytes=128 * 1024**2,
                uninstall_override="rm -f /home/alex/Applications/AudioTool-2.1.AppImage /home/alex/.local/share/applications/audiotool.desktop",
            ),
            risk=Risk("low", 2, [Reason(2, "nothing confines it")]),
            last_seen=0.0,
        ),
        UnusedGroup(
            key="pacman:konsole",
            title="Konsole",
            apps=[by_id["org.kde.konsole"]],
            package=PackageMeta(
                name="konsole",
                manager="pacman",
                version="25.04.0-1",
                installed_size_bytes=11 * 1024**2,
                groups=("kde-applications", "kde-utilities"),
                optional_for=("dolphin", "kate"),
            ),
            risk=Risk("low", 1, []),
            last_seen=NOW - 79 * 86400,
            sources=("kde",),
        ),
        UnusedGroup(
            key="pacman:kinfocenter",
            title="Info Center",
            apps=[by_id["org.kde.kinfocenter"]],
            package=PackageMeta(
                name="kinfocenter",
                manager="pacman",
                version="6.3.4-1",
                installed_size_bytes=4 * 1024**2,
                groups=("plasma",),
                required_by=("plasma-desktop",),
            ),
            risk=Risk("medium", 4, [Reason(2, "has extra privileges (file capabilities, setgid or a Polkit helper)")]),
            last_seen=0.0,
        ),
    ]
    return UnusedReport(
        groups=groups,
        watched_since=NOW - 120 * 86400,
        sources_used=["Blocker", "KDE Activity", "systemd"],
        total_apps=len(apps) + 3,
    )


def demo_snapshot() -> main_window._SystemStateSnapshot:
    ufw = UfwState(
        enabled_in_conf=True,
        service_active=True,
        rules=[
            UfwRule(
                1,
                False,
                "allow",
                "in",
                "tcp",
                "6881",
                "0.0.0.0/0",
                "any",
                "0.0.0.0/0",
                comment="blocker org.kde.ktorrent",
            ),
            UfwRule(
                2, False, "allow", "in", "any", "1714:1764", "0.0.0.0/0", "any", "192.168.1.0/24", comment="KDE Connect"
            ),
        ],
    )
    apps = demo_apps()
    state = audit_log.AuditLogState(running=True, readable=True, log_group="wheel", files=5)
    return main_window._SystemStateSnapshot(
        lost=None,
        svc_ok=True,
        svc_state="active",
        profiles=demo_profiles(),
        mac=MacSupport(apparmor=True),
        ufw_state=ufw,
        apps=apps,
        bwrap_ok=True,
        bwrap_blocked=False,
        complain_activity={},
        observed_runs={},
        log_suggestions={},
        ufw_blocks=[],
        changes=demo_changes(),
        posture=demo_posture(),
        aa_d_in_repo=True,
        firewall_backend="ufw",
        log_info=LogInfo(state=state, watched_since=NOW - 9 * 86400, background=True, growth_mb_day=30.0),
        plan=Plan(items=[]),
        unused_report=demo_unused_report(apps),
    )


def demo_facts(snap: main_window._SystemStateSnapshot) -> review.Facts:
    profiles = {p.filename: p for p in snap.profiles}
    labels = {a.app_id: protection_label(a, profiles, apparmor=snap.lost is None) for a in snap.apps}
    risks = {a.app_id: assess(a, labels[a.app_id]) for a in snap.apps}
    return review.Facts(snap.apps, profiles, labels, risks, snap.unused_report, lost=snap.lost)


def demo_lost(snap: main_window._SystemStateSnapshot) -> apparmor_lost.Lost:
    """AppArmor went off yesterday: an update wrote the boot entry again."""
    limine = Path("/etc/default/limine")
    apparmor_lost.MODULE = Path("/sys")
    apparmor_lost.boot_options = list
    apparmor_lost._place = lambda: SimpleNamespace(
        file=limine, command="sudo limine-update", name="", file_with=lambda options: limine if options else None
    )
    held = apparmor_lost.held(snap.apps, {p.filename: p for p in snap.profiles})
    options = ["apparmor=1", "lsm=landlock,lockdown,yama,integrity,apparmor,bpf"]
    return apparmor_lost.explain(apparmor_lost.Note(NOW - 86400, "7.1", options, 214, held), apparmor_lost.OFF)


def demo_monitor() -> None:
    """The network monitor service, with made-up traffic. (The real one would show this machine's)"""
    path = Path(_tmp) / "monitor.sock"
    netmon_client.SOCKET_PATH = path
    netmon_client.running = lambda: True
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(4)
    rates = {"firefox": (18_000, 240_000), "ktorrent": (96_000, 512_000), "signal-desktop": (1_200, 3_400)}
    exes = {
        f"/usr/bin/{name}": {
            "tx_bytes": tx * 900, "rx_bytes": rx * 900, "tx_pkts": tx, "rx_pkts": rx, "tx_rate": tx, "rx_rate": rx
        }
        for name, (tx, rx) in rates.items()
    }  # fmt: skip

    def serve() -> None:
        while True:
            client, _ = server.accept()
            for msg in (
                {"type": "ready", "always_on": True}, {"type": "history", "days": {}}, {"type": "tick", "exes": exes}
            ):  # fmt: skip
                client.sendall(json.dumps(msg).encode() + b"\n")
            clients.append(client)  # keep it open

    clients: list[socket.socket] = []
    threading.Thread(target=serve, daemon=True).start()


def main() -> int:
    demo_monitor()

    gone: list[bool] = []  # AppArmor went off

    def refresh(worker) -> None:
        snap = demo_snapshot()
        if gone:
            snap.lost, snap.mac = demo_lost(snap), MacSupport()
        worker.snapshotReady.emit(snap)
        facts = demo_facts(snap)
        worker.cardsReady.emit(facts, review.cards(facts))

    main_window._StateRefreshWorker.run = refresh
    main_window._NetTickWorker.run = lambda self: self.reportsReady.emit({})
    log_digest.background_enabled = lambda: True
    app = QApplication(sys.argv)
    QIcon.setThemeSearchPaths(["/usr/share/icons"])  # the offscreen platform has no icon theme of its own
    QIcon.setThemeName("breeze")
    win = main_window.MainWindow()
    win.resize(1440, 860)
    win.show()
    deadline = time.monotonic() + 10
    while not (win._cached_apps and win.review_page._facts) and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.05)
    OUT.mkdir(parents=True, exist_ok=True)

    def shot(name: str) -> None:
        for _ in range(25):  # long enough for the level bar to arrive
            app.processEvents()
            time.sleep(0.02)
        win.grab().save(str(OUT / f"{name}.png"))
        print(OUT / f"{name}.png")

    win.switch_to_page(7)
    page = win.review_page
    page.start_btn.click()
    while page._round[page._at].kind != "sandbox" or page._at < 2:
        page.accept_btn.click() if page.accept_btn.isEnabled() else page.later_btn.click()
    shot("review")
    win.switch_to_page(0)
    win.app_page.select_app_by_id("org.kde.ktorrent")
    shot("applications-workbench")
    win.switch_to_page(6)
    shot("unused-apps")
    win.switch_to_page(1)
    shot("network-radar")
    win.radar_page.flow_toggle_btn.setChecked(True)
    for _ in range(20):
        app.processEvents()
    win.radar_page.flow_map.canvas.set_paused(True)  # a still frame, not mid-animation
    win.radar_page.flow_map.canvas.fit_view()
    shot("visual-flow-map")
    win.radar_page.flow_toggle_btn.setChecked(False)
    win.switch_to_page(2)
    win.apparmor_page.select_profile_by_filename("firefox")
    shot("apparmor-policies")
    win.switch_to_page(4)
    shot("history-rollback")
    win.switch_to_page(5)
    shot("system-posture")
    problems.last_words = lambda _problem: "qt.qpa.xcb: could not connect to display :0"
    crash = IncidentRecord(2, NOW, 1, problems.CLOSED, "org.gimp.GIMP", "exited in 0.17s with status 134", False)
    change = ChangeRecord(1, NOW, "bwrap", "org.gimp.GIMP", "Start GIMP in its sandbox", "problematic")
    change.incidents = [crash]
    closed = problems.explain(change, demo_apps())
    window = ProblemDialog(closed, HistoryDB())
    window.resize(660, 400)
    window.show()
    app.processEvents()
    window.grab().save(str(OUT / "what-can-i-do.png"))
    print(OUT / "what-can-i-do.png")
    gone.append(True)
    win.resize(1200, 640)
    win.show_card(demo_lost(demo_snapshot()).key)
    shot("apparmor-off")
    win._shutdown_workers()
    win.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
