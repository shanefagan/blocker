"""Flatpak runtimes past their end of life, apps installed twice and old Snap revisions."""

from __future__ import annotations

import pytest

from blocker.backends import leftovers as lo
from blocker.backends import unused_apps as ua
from blocker.backends.risk import Risk
from blocker.models import DesktopApp

LIST = (
    "org.kde.Platform/x86_64/6.9\tKDE Application Platform\tsystem\tsystem,runtime,eol=Move, please\t1.1\xa0GB\n"
    "org.kde.Platform/x86_64/6.8\tKDE Application Platform\tuser\tuser,runtime,eol=Old\t1.0\xa0GB\n"
    "org.kde.Platform/x86_64/6.11\tKDE Application Platform\tsystem\tsystem,runtime\t1.1\xa0GB\n"
    "org.freedesktop.Sdk/x86_64/25.08\tFreedesktop SDK\tsystem\tsystem,runtime\t1.7\xa0GB\n"
    "org.freedesktop.Sdk/x86_64/25.08\tFreedesktop SDK\tuser\tuser,runtime\t1.7\xa0GB\n"
    "org.old.App/x86_64/stable\tOld App\tuser\tuser,current,eol-rebase=org.new.App\t10\xa0MB\torg.kde.Platform/x86_64/6.8\n"
)


def _inv(**kw) -> lo.Inventory:
    return lo.Inventory(flatpaks=lo.parse_refs(LIST), **kw)


def _group(app_id, name, manager, *, pkg="", binary="", last_seen=0.0, required_by=()):
    app = DesktopApp(
        app_id=app_id, desktop_filename=f"{app_id}.desktop", desktop_path="", name=name, binary_name=binary or app_id
    )
    pkg = pkg or app_id
    override = f"flatpak uninstall {pkg}" if manager == "flatpak" else ""
    meta = ua.PackageMeta(name=pkg, manager=manager, required_by=required_by, uninstall_override=override)
    return ua.UnusedGroup(f"{manager}:{pkg}", name, [app], meta, Risk("low", 0, []), last_seen=last_seen)


def test_end_of_life_runtimes_say_whether_anything_uses_them():
    rows = {g.package.name: g for g in lo.end_of_life(_inv(pinned={"system": {"org.kde.Platform/x86_64/6.9"}}))}
    assert set(rows) == {"org.kde.Platform/x86_64/6.9", "org.kde.Platform/x86_64/6.8", "org.old.App/x86_64/stable"}
    pinned = rows["org.kde.Platform/x86_64/6.9"]
    assert "pins it" in pinned.note and pinned.risk.level == "low"
    assert pinned.uninstall_cmd == "flatpak uninstall --system org.kde.Platform/x86_64/6.9"
    used = rows["org.kde.Platform/x86_64/6.8"]  # removing it would break the app
    assert "Used by Old App" in used.note and used.uninstall_cmd == "flatpak update" and used.risk.level == "medium"
    assert "continues as org.new.App" in rows["org.old.App/x86_64/stable"].note


def test_extensions_go_with_their_runtime():
    ext = lo.FlatpakRef("org.x.GL/x86_64/1", "GL", "system", "system,runtime,eol=x", 5, extension=True)
    (row,) = lo.end_of_life(lo.Inventory(flatpaks=[ext]))
    assert row.uninstall_cmd == "flatpak uninstall --unused"


def test_a_runtime_installed_for_the_system_and_the_user():
    (row,) = lo.copies(_inv())
    assert row.package.name == "org.freedesktop.Sdk/x86_64/25.08"
    assert row.uninstall_cmd == "flatpak uninstall --user org.freedesktop.Sdk/x86_64/25.08"


def test_only_a_copy_that_flatpak_would_let_go_is_offered():
    """It refuses to remove a runtime an app of the same installation needs, whatever the other one has."""
    ref = "org.x.Platform/x86_64/1"
    both = [lo.FlatpakRef(ref, "X", where, f"{where},runtime", size) for where, size in (("system", 7), ("user", 9))]
    mine = lo.FlatpakRef("org.a.Mine/x86_64/stable", "Mine", "user", "user,current", 1, ref)
    theirs = lo.FlatpakRef("org.a.Theirs/x86_64/stable", "Theirs", "system", "system,current", 1, ref)

    def offered(*apps):
        return [(g.uninstall_cmd, g.size_bytes) for g in lo.copies(lo.Inventory(flatpaks=[*both, *apps]))]

    assert offered() == offered(theirs) == [(f"flatpak uninstall --user {ref}", 9)]
    assert offered(mine) == [(f"flatpak uninstall --system {ref}", 7)]
    assert offered(mine, theirs) == []


@pytest.mark.parametrize(
    ("ids", "title", "other", "other_title", "same"),
    [
        ({"org.kde.kate", "kate"}, "Kate", "org.kde.kate", "Kate", True),
        ({"gimp", "gimp-3.2"}, "GIMP", "org.gimp.GIMP", "GNU Image Manipulation Program", True),
        ({"steam"}, "Steam", "com.valvesoftware.Steam", "Steam", True),
        ({"signal", "signal-desktop"}, "Signal", "org.signal.Signal", "Signal", True),
        ({"brave-browser", "brave"}, "Brave Web Browser", "com.brave.Browser", "Brave", True),
        ({"spotify"}, "Spotify", "spotify", "Spotify", True),  # a Snap
        ({"org.gnome.Nautilus", "nautilus"}, "Files", "org.mate.Caja", "Files", False),
        ({"org.kde.kcalc", "kcalc"}, "KCalc", "org.gnome.Calculator", "Calculator", False),
        ({"code"}, "Code", "com.example.Other", "Code", False),
    ],
)
def test_same_app(ids, title, other, other_title, same):
    assert lo.same_app(ids, title, other, other_title) is same


def test_installed_twice_suggests_the_one_you_use_less():
    package = _group("org.kde.kate", "Kate", "pacman", pkg="kate", last_seen=200.0)
    flatpak = _group("org.kde.kate", "Kate", "flatpak", last_seen=100.0)
    (row,) = lo.installed_twice([package, flatpak], lo.Inventory())
    assert row.package.manager == "flatpak" and "package kate" in row.note and "more recently" in row.note
    package.last_seen, flatpak.last_seen = 100.0, 200.0
    (row,) = lo.installed_twice([package, flatpak], lo.Inventory())
    assert row.package.name == "kate"
    locked = _group("org.kde.kate", "Kate", "pacman", pkg="kate", required_by=("plasma",), last_seen=100.0)
    (row,) = lo.installed_twice([locked, flatpak], lo.Inventory())
    assert row.package.manager == "flatpak"  # the package can't go


def test_snaps():
    out = (
        "Name     Version  Rev    Tracking       Publisher   Notes\n"
        "core22   2024     1621   latest/stable  canonical✓  base\n"
        "firefox  133.0    5437   latest/stable  mozilla✓    disabled\n"
        "firefox  134.0    5561   latest/stable  mozilla✓    -\n"
    )
    snaps = lo.parse_snaps(out)
    assert [(s.name, s.revision, s.disabled) for s in snaps] == [
        ("core22", "1621", False),
        ("firefox", "5437", True),
        ("firefox", "5561", False),
    ]
    inv = lo.Inventory(snaps=[*snaps[:2], lo.SnapRevision("firefox", "5561", title="Firefox")])
    rows = lo.find([_group("firefox", "Firefox", "dpkg")], inv)
    assert [(g.kind, g.uninstall_cmd) for g in rows] == [
        ("duplicate", "sudo snap remove firefox"),
        ("old-revision", "sudo snap remove firefox --revision=5437"),
    ]


def test_page_lists_and_ignores_them(tmp_path):
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from blocker.ui.unused_page import UnusedAppsPage

    _app = QApplication.instance() or QApplication([])
    page = UnusedAppsPage(settings_path=tmp_path / "s.json")
    report = ua.UnusedReport(leftovers=lo.end_of_life(_inv()))
    page.set_report(report)
    tabs = page.filter_tabs
    tabs.setCurrentIndex(next(i for i in range(tabs.count()) if tabs.tabData(i) == "cleanup"))
    assert page.table.rowCount() == 3 and page.table.item(0, 2).text() == "End of life"
    page.table.selectRow(0)
    assert page.sel_apps_lbl.text() == report.leftovers[0].note
    page._toggle_selected_ignored()
    assert page.table.rowCount() == 2 and len(ua.load_ignored_keys(tmp_path / "s.json")) == 1
