"""Tests for Unused Apps surface analysis, meta-package protection, ignore list, CLI, and UI."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

from blocker.backends import bwrap, desktop_apps, unused_apps
from blocker.backends.risk import Reason, Risk
from blocker.cli import main as cli_main
from blocker.models import DesktopApp


def _app(
    app_id: str,
    name: str,
    *,
    desktop_path: str = "",
    binary_path: str = "",
    running_pids: list[int] | None = None,
) -> DesktopApp:
    bname = Path(binary_path).name if binary_path else app_id
    return DesktopApp(
        app_id=app_id,
        desktop_filename=f"{app_id}.desktop",
        desktop_path=desktop_path or f"/usr/share/applications/{app_id}.desktop",
        name=name,
        binary_path=binary_path,
        binary_name=bname,
        running_pids=list(running_pids or []),
    )


def test_parse_pacman_owners_and_qi() -> None:
    owners = unused_apps.parse_pacman_owners(
        "/usr/share/applications/gimp.desktop is owned by gimp 3.0.2-1\n"
        "/usr/share/applications/kmenuedit.desktop is owned by kmenuedit 6.3.2-1\n"
    )
    assert owners == {
        "/usr/share/applications/gimp.desktop": "gimp",
        "/usr/share/applications/kmenuedit.desktop": "kmenuedit",
    }

    qi = """
Name            : gimp
Version         : 3.0.2-1
Description     : GNU Image Manipulation Program
Groups          : None
Required By     : None
Installed Size  : 142.50 MiB
Install Date    : Wed 14 Jan 2026 09:00:00 AM UTC
Install Reason  : Explicitly installed

Name            : kmenuedit
Version         : 6.3.2-1
Description     : KDE menu editor
Groups          : plasma
Required By     : plasma-desktop
Installed Size  : 2.00 MiB
Install Date    : Wed 14 Jan 2026 09:00:00 AM UTC
Install Reason  : Installed as a dependency for another package
"""
    pkgs = unused_apps.parse_pacman_qi(qi)
    assert pkgs["gimp"].installed_size_bytes == int(142.5 * 1024**2)
    assert pkgs["gimp"].install_reason == "explicit"
    assert pkgs["gimp"].uninstall_cmd == "sudo pacman -Rns gimp"
    assert not pkgs["gimp"].is_protected
    assert not pkgs["gimp"].is_distro_default

    assert pkgs["kmenuedit"].required_by == ("plasma-desktop",)
    assert pkgs["kmenuedit"].groups == ("plasma",)
    assert pkgs["kmenuedit"].install_reason == "dependency"
    assert pkgs["kmenuedit"].is_protected
    assert pkgs["kmenuedit"].is_distro_default
    assert pkgs["kmenuedit"].uninstall_cmd == ""
    assert "plasma-desktop" in pkgs["kmenuedit"].protection_reason

    plasma = unused_apps.PackageMeta("plasma-desktop", "pacman", groups=("plasma",))
    podman = unused_apps.PackageMeta("podman-desktop", "pacman")
    assert plasma.is_protected and plasma.uninstall_cmd == ""
    assert not podman.is_protected and podman.uninstall_cmd == "sudo pacman -Rns podman-desktop"

    # OS/desktop suite defaults & bootloader infrastructure
    limine = unused_apps.PackageMeta("limine-snapper-sync", "pacman", has_system_service=True)
    kernel_mgr = unused_apps.PackageMeta("cachyos-kernel-manager", "pacman", groups=("cachyos",))
    konsole = unused_apps.PackageMeta(
        "konsole", "pacman", groups=("kde-applications", "kde-utilities"), optional_for=("dolphin", "kate")
    )
    assert limine.is_protected and limine.is_distro_default and limine.uninstall_cmd == ""
    assert kernel_mgr.is_distro_default and not kernel_mgr.is_protected
    assert konsole.is_distro_default and "Optional integration" in konsole.protection_reason

    ql = (
        "chimp /usr/bin/chimp\n"
        "chimp /usr/bin/chimpd\n"
        "chimp /usr/lib/systemd/user/chimp.service\n"
        "limine-snapper-sync /usr/bin/limine-snapper-notify\n"
        "limine-snapper-sync /usr/lib/systemd/system/limine-snapper-sync.service\n"
    )
    assets = unused_apps.parse_pacman_ql(ql)
    assert assets["chimp"] == (("chimp", "chimpd"), ("chimp",), False)
    assert assets["limine-snapper-sync"] == (("limine-snapper-notify",), (), True)


def test_background_daemons_scripts_and_systemd_units_count_as_active(tmp_path: Path) -> None:
    now = 1_750_000_000.0
    dashbro = _app("dashbro", "Dashbro", binary_path="/usr/bin/dashbro")
    chimp = _app("chimp", "Chimp", binary_path="/usr/bin/chimp")
    kdeconn = _app("org.kde.kdeconnect.app", "KDE Connect", binary_path="/usr/bin/kdeconnect-app")
    idle_gimp = _app("gimp", "GIMP", binary_path="/usr/bin/gimp")

    pkg_dashbro = unused_apps.PackageMeta("dashbro", "pacman", binaries=("dashbro",), user_services=("dashbro",))
    pkg_chimp = unused_apps.PackageMeta("chimp", "pacman", binaries=("chimp", "chimpd"), user_services=("chimp",))
    pkg_kde = unused_apps.PackageMeta(
        "kdeconnect",
        "pacman",
        binaries=("kdeconnect-app", "kdeconnectd"),
        groups=("kde-applications", "kde-network"),
    )
    pkg_gimp = unused_apps.PackageMeta("gimp", "pacman", binaries=("gimp",))

    report = unused_apps.analyze_unused_apps(
        [dashbro, chimp, kdeconn, idle_gimp],
        {a.app_id: Risk("low", 1, []) for a in (dashbro, chimp, kdeconn, idle_gimp)},
        now=now,
        seen_path=tmp_path / "seen.json",
        kam_db_path=tmp_path / "no_kam.db",
        journal_lines=[
            f"{now - 3600:.6f} host systemd[100]: chimp.service: Consumed 4min CPU time over 23h wall clock time."
        ],
        pkg_map={
            "dashbro": pkg_dashbro,
            "chimp": pkg_chimp,
            "org.kde.kdeconnect.app": pkg_kde,
            "gimp": pkg_gimp,
        },
        settings_path=tmp_path / "settings.json",
        running_names={"dashbro", "kdeconnectd"},
        active_units={"dashbro.service", "dbus-:1.2-org.kde.kdeconnect@0.service"},
    )
    active_keys = {g.key for g in report.active(30, now=now)}
    assert active_keys == {"pacman:chimp", "pacman:dashbro", "pacman:kdeconnect"}
    assert [g.key for g in report.unused(30, now=now)] == ["pacman:gimp"]


def test_parse_dpkg_reverse_deps_and_essential() -> None:
    status_out = (
        "gnome-calculator\t1:46.1-1\t3200\tGNOME desktop calculator\tgnome\tno\toptional\n"
        "gimp\t2.10.38-1\t102400\tGNU Image Manipulation Program\tgraphics\tno\toptional\n"
        "bash\t5.2-1\t2048\tGNU Bourne Again SHell\tshells\tyes\trequired\n"
    )
    metas = unused_apps.parse_dpkg_status(status_out)
    assert metas["gimp"].installed_size_bytes == 102400 * 1024
    assert metas["gimp"].uninstall_cmd == "sudo apt remove gimp"
    assert metas["bash"].essential is True
    assert metas["bash"].uninstall_cmd == ""

    rev_out = (
        "ubuntu-desktop\tinstalled\tgnome-calculator (>= 1:46), gedit | pluma\t\n"
        "gnome-core\tinstalled\tnautilus\tgnome-calculator\n"
        "old-removed-meta\tdeinstall\tgimp\t\n"
    )
    rev = unused_apps.parse_dpkg_reverse_deps(rev_out, {"gnome-calculator", "gimp"})
    assert rev["gnome-calculator"] == {"ubuntu-desktop", "gnome-core"}
    assert "gimp" not in rev  # deinstall state ignored; gedit|pluma OR alternative ignored


def test_parse_rpm_q_and_reverse_deps() -> None:
    q_out = (
        "gnome-calculator\t46.1-1.fc41\t4200000\t1700000000\tApplications/Editors\t"
        "gnome-calculator,application(org.gnome.Calculator.desktop),\tCalculator app\n"
        "gimp\t2.10.38-1.fc41\t98000000\t1700000000\tApplications/Multimedia\t"
        "gimp,libgimp-2.0.so.0()(64bit),\tImage editor\n"
    )
    metas, provides = unused_apps.parse_rpm_q(q_out)
    assert "gimp" in metas
    assert "libgimp-2.0.so.0()(64bit)" not in provides  # .so libraries filtered cleanly
    assert provides["application(org.gnome.Calculator.desktop)"] == {"gnome-calculator"}

    qa_out = (
        "fedora-workstation-backgrounds\tgnome-shell,\n"
        "gnome-session-wayland-session\tapplication(org.gnome.Calculator.desktop),\n"
        "gnome-calculator\tgnome-calculator,\n"
    )
    rev = unused_apps.parse_rpm_reverse_deps(qa_out, provides)
    assert rev == {"gnome-calculator": {"gnome-session-wayland-session"}}


def test_kactivitymanagerd_and_systemd_journal_scans(tmp_path: Path) -> None:
    now = 1_750_000_000.0
    db = tmp_path / "kam.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE ResourceScoreCache (targettedResource TEXT, initiatingAgent TEXT, firstUpdate INT, lastUpdate INT)"
    )
    conn.execute(
        "INSERT INTO ResourceScoreCache VALUES (?, ?, ?, ?)",
        ("applications:org.kde.kate.desktop", "krunner", int(now - 90 * 86400), int(now - 2 * 86400)),
    )
    conn.execute(
        "INSERT INTO ResourceScoreCache VALUES (?, ?, ?, ?)",
        ("file:///home/user/doc.txt", "/usr/bin/gimp", int(now - 80 * 86400), int(now - 60 * 86400)),
    )
    conn.commit()
    conn.close()

    kate = _app("org.kde.kate", "Kate", binary_path="/bin/sh")
    gimp = _app("gimp", "GIMP", binary_path="/bin/gimp")
    obs, earliest = unused_apps.scan_kactivitymanagerd([kate, gimp], db_path=db)
    assert earliest == int(now - 90 * 86400)
    assert obs["org.kde.kate"][0] == int(now - 2 * 86400)
    assert obs["gimp"][0] == int(now - 60 * 86400)

    jlines = [
        f"{now - 10 * 86400:.6f} host systemd[100]: Started app-org.kde.kate@abc123.service - Kate.",
        f"{now - 45 * 86400:.6f} host systemd[100]: Started app-my\\x2dtool-999.scope - My Tool.",
    ]
    my_tool = _app("my-tool", "My Tool")
    sd_obs = unused_apps.scan_systemd_user_journal([kate, my_tool], lines=jlines)
    assert int(sd_obs["org.kde.kate"][0]) == int(now - 10 * 86400)
    assert int(sd_obs["my-tool"][0]) == int(now - 45 * 86400)


def test_package_probe_skips_bwrap_user_wrapper(tmp_path: Path, monkeypatch) -> None:
    user_dir = tmp_path / "user_apps"
    sys_dir = tmp_path / "sys_apps"
    user_dir.mkdir()
    sys_dir.mkdir()
    (user_dir / "firefox.desktop").write_text("[Desktop Entry]\nExec=blocker-bwrap-exec\n", encoding="utf-8")
    sys_desktop = sys_dir / "firefox.desktop"
    sys_desktop.write_text("[Desktop Entry]\nExec=/usr/bin/firefox\n", encoding="utf-8")

    monkeypatch.setattr(bwrap, "USER_APPS_DIR", user_dir)
    monkeypatch.setattr(desktop_apps, "SYSTEM_APPS_DIRS", [sys_dir])

    app = _app("firefox", "Firefox", desktop_path=str(user_dir / "firefox.desktop"))
    assert unused_apps._package_probe_path(app) == sys_desktop


def test_analyze_groups_siblings_protection_sorting_and_ignore(tmp_path: Path) -> None:
    now = 1_750_000_000.0
    seen_path = tmp_path / "app_seen.json"
    kam_db = tmp_path / "missing_kam.db"
    settings_path = tmp_path / "settings.json"

    # Two apps in one libreoffice package: Writer active (running now), Impress idle -> whole pkg is active
    writer = _app("libreoffice-writer", "Writer", running_pids=[1234])
    impress = _app("libreoffice-impress", "Impress")
    kmenuedit = _app("org.kde.kmenuedit", "KDE Menu Editor")
    gimp = _app("gimp", "GIMP")
    small_risky = _app("wireshark", "Wireshark")
    local_old = _app("custom-note", "Custom Note", desktop_path=str(tmp_path / "custom-note.desktop"))

    pkg_lo = unused_apps.PackageMeta("libreoffice-fresh", "pacman", installed_size_bytes=500 * 1024**2)
    pkg_menu = unused_apps.PackageMeta(
        "kmenuedit",
        "pacman",
        installed_size_bytes=5 * 1024**2,
        required_by=("plasma-desktop",),
        groups=("plasma",),
    )
    pkg_gimp = unused_apps.PackageMeta("gimp", "pacman", installed_size_bytes=120 * 1024**2)
    pkg_ws = unused_apps.PackageMeta("wireshark-qt", "pacman", installed_size_bytes=40 * 1024**2)

    risks = {
        "libreoffice-writer": Risk("low", 1, []),
        "libreoffice-impress": Risk("low", 1, []),
        "org.kde.kmenuedit": Risk("low", 1, []),
        "gimp": Risk("low", 2, []),
        "wireshark": Risk("high", 7, [Reason(4, "extra privilege")]),
        "custom-note": Risk("medium", 4, []),
    }

    report = unused_apps.analyze_unused_apps(
        [writer, impress, kmenuedit, gimp, small_risky, local_old],
        risks,
        now=now,
        seen_path=seen_path,
        kam_db_path=kam_db,
        journal_lines=[],
        pkg_map={
            "libreoffice-writer": pkg_lo,
            "libreoffice-impress": pkg_lo,
            "org.kde.kmenuedit": pkg_menu,
            "gimp": pkg_gimp,
            "wireshark": pkg_ws,
        },
        settings_path=settings_path,
    )

    active_keys = [g.key for g in report.active(30, now=now)]
    assert active_keys == ["pacman:libreoffice-fresh"]

    unused_keys = [g.key for g in report.unused(30, now=now)]
    # Removable targets sorted by risk desc then size desc; non-removable sorted after (distro default last)
    assert unused_keys == [
        "pacman:wireshark-qt",
        "pacman:gimp",
        "local:custom-note",
        "pacman:kmenuedit",
    ]
    assert report.unused(30, now=now)[3].removable is False

    # Ignore gimp persistently
    unused_apps.set_group_ignored("pacman:gimp", True, settings_path=settings_path)
    report2 = unused_apps.analyze_unused_apps(
        [gimp, kmenuedit],
        risks,
        now=now,
        seen_path=seen_path,
        kam_db_path=kam_db,
        journal_lines=[],
        pkg_map={"gimp": pkg_gimp, "org.kde.kmenuedit": pkg_menu},
        settings_path=settings_path,
    )
    assert [g.key for g in report2.unused(30, now=now)] == ["pacman:kmenuedit"]
    assert [g.key for g in report2.ignored_groups()] == ["pacman:gimp"]

    # Unignore restores it
    unused_apps.set_group_ignored("pacman:gimp", False, settings_path=settings_path)
    assert unused_apps.load_ignored_keys(settings_path) == set()


def test_cli_unused_json(monkeypatch, capsys) -> None:
    gimp = _app("gimp", "GIMP")
    kmenuedit = _app("kmenuedit", "KDE Menu Editor")
    pkg_gimp = unused_apps.PackageMeta("gimp", "pacman", version="3.0", installed_size_bytes=80 * 1024**2)
    pkg_menu = unused_apps.PackageMeta(
        "kmenuedit",
        "pacman",
        version="6.3",
        installed_size_bytes=4 * 1024**2,
        required_by=("plasma-desktop",),
        groups=("plasma",),
    )

    monkeypatch.setattr("blocker.cli._discover", lambda: ([gimp, kmenuedit], {}))
    from blocker.backends.inbound import FirewallView
    from blocker.backends.mac import MacSupport

    monkeypatch.setattr("blocker.backends.inbound.load_firewall_view", lambda: FirewallView())
    monkeypatch.setattr("blocker.backends.mac.detect_mac_support", lambda: MacSupport(apparmor=False))
    monkeypatch.setattr(
        "blocker.backends.unused_apps.lookup_packages_for_apps",
        lambda apps: {"gimp": pkg_gimp, "kmenuedit": pkg_menu},
    )
    monkeypatch.setattr("blocker.backends.unused_apps.scan_systemd_user_journal", lambda apps, **kw: {})
    monkeypatch.setattr("blocker.backends.unused_apps.scan_running_proc_names", set)
    monkeypatch.setattr("blocker.backends.unused_apps.scan_active_user_units", set)

    assert cli_main(["unused", "30", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["threshold_days"] == 30
    assert payload["ignored_count"] == 0
    assert [entry["key"] for entry in payload["unused"]] == ["pacman:gimp", "pacman:kmenuedit"]

    # Default text output hides distro/dependency defaults until --all is passed
    assert cli_main(["unused", "30"]) == 0
    txt = capsys.readouterr().out
    assert "GIMP" in txt and "KDE Menu Editor" not in txt and "--all" in txt

    assert cli_main(["unused", "30", "--all"]) == 0
    assert "KDE Menu Editor" in capsys.readouterr().out

    # Default window (30 days) when omitted and shorthand `blocker unused never`
    assert cli_main(["unused", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["threshold_days"] == 30
    assert cli_main(["unused", "never", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["threshold_days"] is None


def test_unused_page_ui_offscreen(tmp_path: Path) -> None:
    import time

    now = time.time()
    gimp = _app("gimp", "GIMP")
    kmenuedit = _app("kmenuedit", "KDE Menu Editor")
    pkg_gimp = unused_apps.PackageMeta("gimp", "pacman", version="3.0", installed_size_bytes=80 * 1024**2)
    pkg_menu = unused_apps.PackageMeta(
        "kmenuedit",
        "pacman",
        version="6.3",
        installed_size_bytes=4 * 1024**2,
        required_by=("plasma-desktop",),
        groups=("plasma",),
    )

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from blocker.ui.unused_page import UnusedAppsPage

    app = QApplication.instance() or QApplication([])
    settings_path = tmp_path / "ui_settings.json"
    report = unused_apps.analyze_unused_apps(
        [gimp, kmenuedit],
        {
            "gimp": Risk("medium", 4, [Reason(2, "nothing confines it")]),
            "kmenuedit": Risk("low", 1, []),
        },
        now=now,
        journal_lines=[],
        pkg_map={"gimp": pkg_gimp, "kmenuedit": pkg_menu},
        settings_path=settings_path,
    )
    page = UnusedAppsPage(settings_path=settings_path)
    page.resize(1100, 720)
    page.show()
    page.set_report(report)
    app.processEvents()

    # Default "Removable" tab excludes meta/dependency-locked kmenuedit
    assert page.table.rowCount() == 1
    assert page._displayed[0].key == "pacman:gimp"
    assert page.cmd_edit.text() == "sudo pacman -Rns gimp"
    page.copy_cmd_btn.click()
    assert QApplication.clipboard().text() == "sudo pacman -Rns gimp"

    # Switch to Meta & Dependencies tab -> kmenuedit is shown with empty removal cmd
    page.filter_tabs.setCurrentIndex(1)
    app.processEvents()
    assert page.table.rowCount() == 1
    assert page._displayed[0].key == "pacman:kmenuedit"
    assert page.copy_cmd_btn.isEnabled() is False

    # Back to Removable, click Ignore -> moves gimp to Ignored and hides it from Removable
    page.filter_tabs.setCurrentIndex(0)
    app.processEvents()
    page.ignore_btn.click()
    app.processEvents()
    assert page.table.rowCount() == 0
    assert unused_apps.load_ignored_keys(settings_path) == {"pacman:gimp"}

    # Switch to Ignored tab -> shows gimp and button says Stop Ignoring
    page.filter_tabs.setCurrentIndex(5)
    app.processEvents()
    assert page.table.rowCount() == 1
    assert page.ignore_btn.text() == "Stop Ignoring"
    page.ignore_btn.click()
    app.processEvents()
    assert page.table.rowCount() == 0
    assert unused_apps.load_ignored_keys(settings_path) == set()

    inspected: list[str] = []
    page.inspectAppRequested.connect(inspected.append)
    page.filter_tabs.setCurrentIndex(0)
    app.processEvents()
    page.inspect_btn.click()
    assert inspected == ["gimp"]

    # Threshold combo filters out apps idle fewer than selected days (40d idle shows under 30+, hides under 60+)
    recent_gimp = unused_apps.analyze_unused_apps(
        [gimp],
        {"gimp": Risk("medium", 4, [])},
        now=now,
        journal_lines=[f"{now - 40 * 86400:.6f} h systemd[1]: Started app-gimp@1.service"],
        pkg_map={"gimp": pkg_gimp},
        settings_path=settings_path,
    )
    page.set_report(recent_gimp)
    app.processEvents()
    assert page.table.rowCount() == 1
    page.window_combo.setCurrentIndex(1)  # Idle 60+ days
    app.processEvents()
    assert page.table.rowCount() == 0
    page.restyle()


def test_flatpaks_and_appimages_discovery_and_activity(tmp_path: Path, monkeypatch) -> None:
    now = 1_750_000_000.0
    user_apps = tmp_path / "home" / ".local" / "share" / "applications"
    user_apps.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(bwrap, "USER_APPS_DIR", user_apps)

    apps_dir = tmp_path / "home" / "Applications"
    apps_dir.mkdir(parents=True, exist_ok=True)
    # Hidden updater dir must be skipped; standalone & integrated AppImages should be discovered cleanly
    hidden_stage = apps_dir / ".updater-tmp"
    hidden_stage.mkdir()
    (hidden_stage / "Staged.AppImage").write_bytes(b"x" * 1024)

    active_img = apps_dir / "EpicGamesLauncher.appimage"
    active_img.write_bytes(b"E" * 4096)
    epic_desktop = user_apps / "epic-games-launcher.desktop"
    epic_desktop.write_text(
        f"[Desktop Entry]\nName=Epic\nExec={active_img}\nX-AppImage-Version=1.2.3\n",
        encoding="utf-8",
    )

    idle_img = apps_dir / "OldTool.AppImage"
    idle_img.write_bytes(b"O" * 8192)
    idle_desktop = user_apps / "old-tool.desktop"
    idle_desktop.write_text(
        f"[Desktop Entry]\nName=Old Tool\nExec={idle_img}\nX-AppImage-Version=0.9\n",
        encoding="utf-8",
    )

    standalone_img = apps_dir / "Unintegrated.AppImage"
    standalone_img.write_bytes(b"S" * 16384)

    epic_app = _app("epic-games-launcher", "Epic", desktop_path=str(epic_desktop), binary_path=str(active_img))
    old_app = _app("old-tool", "Old Tool", desktop_path=str(idle_desktop), binary_path=str(idle_img))

    fp_raw = (
        "org.ardour.Ardour\tArdour\t9.10.0\tstable\tsystem\t169.8\xa0MB\n"
        "io.github.beacn_on_linux.beacn-utility\tBeacn Utility\t0.3.0\tmaster\tuser\t32.4\xa0MB\n"
        "com.prusa3d.PrusaSlicer\tPrusaSlicer\t2.9.7\tstable\tsystem\t286.0\xa0MB\n"
        "com.prusa3d.PrusaSlicer\tPrusaSlicer\t3.0.0\tbeta\tsystem\t345.6\xa0MB\n"
    )
    parsed_fps = unused_apps.parse_flatpak_list(fp_raw)
    assert len(parsed_fps) == 4
    assert parsed_fps[0].size_bytes == int(169.8 * 1000**2)
    fps = [
        unused_apps.FlatpakEntry(
            fp.app_id,
            fp.name,
            fp.version,
            fp.branch,
            fp.installation,
            fp.size_bytes,
            command=fp.app_id.rsplit(".", 1)[-1].lower(),
            shared=("network",) if fp.app_id == "com.prusa3d.PrusaSlicer" else (),
            filesystems=("host",) if fp.app_id == "com.prusa3d.PrusaSlicer" else (),
        )
        for fp in parsed_fps
    ]

    report = unused_apps.analyze_unused_apps(
        [epic_app, old_app],
        now=now,
        seen_path=tmp_path / "seen.json",
        kam_db_path=tmp_path / "no_kam.db",
        journal_lines=[],
        pkg_map={},
        settings_path=tmp_path / "settings.json",
        flatpak_apps=fps,
        flatpak_ps_ids={"io.github.beacn_on_linux.beacn-utility"},
        appimage_dirs=(apps_dir,),
        mounts_text=("EpicGamesLauncher.appimage /tmp/.mount_Epic123 fuse.EpicGamesLauncher.appimage ro 0 0\n"),
    )

    active_titles = {g.title for g in report.active(30, now=now)}
    assert active_titles == {"Epic", "Beacn Utility"}

    unused_by_title = {g.title: g for g in report.unused(30, now=now)}
    assert "Staged" not in unused_by_title
    assert set(unused_by_title) == {
        "Old Tool",
        "Unintegrated",
        "Ardour",
        "PrusaSlicer (stable)",
        "PrusaSlicer (beta)",
    }
    assert unused_by_title["Old Tool"].size_bytes == 8192
    assert unused_by_title["Old Tool"].package.version == "0.9"
    assert str(idle_img) in unused_by_title["Old Tool"].uninstall_cmd
    assert str(idle_desktop) in unused_by_title["Old Tool"].uninstall_cmd
    assert unused_by_title["Unintegrated"].uninstall_cmd == f"rm -f {standalone_img}"
    assert unused_by_title["Ardour"].uninstall_cmd == "flatpak uninstall org.ardour.Ardour"
    assert unused_by_title["PrusaSlicer (beta)"].uninstall_cmd == "flatpak uninstall com.prusa3d.PrusaSlicer//beta"
    assert unused_by_title["PrusaSlicer (beta)"].risk.level == "medium"
