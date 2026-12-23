"""What GNOME and other desktops need that KDE doesn't: settings in a file, apps that D-Bus starts,
image loaders with a sandbox of their own, screen readers, folders nobody can read."""

from __future__ import annotations

import dataclasses
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from blocker.backends import bwrap, dbus_services, desktop_apps, gsettings, launcher_exec, sandbox_launch
from blocker.models import BwrapProfile, DesktopApp

EDITOR = "org.gnome.TextEditor"
RUNNER = "/usr/bin/blocker-bwrap-exec"


# --- settings ---------------------------------------------------------------


@pytest.fixture
def schemas(monkeypatch):
    folder = gsettings.SCHEMAS
    folder.mkdir(parents=True)
    (folder / f"{EDITOR}.gschema.xml").write_text(
        '<schemalist><schema id="org.gnome.TextEditor" path="/org/gnome/TextEditor/"></schema>'
        '<schema path="/org/gnome/TextEditor/keys/" id="org.gnome.TextEditor.keys"/>'
        "<schema id='org.gnome.TextEditor.relocatable'/></schemalist>"
    )
    (folder / "org.gnome.desktop.interface.gschema.xml").write_text(
        '<schemalist><schema id="org.gnome.desktop.interface" path="/org/gnome/desktop/interface/"/></schemalist>'
    )
    dump = {
        "org/gnome/TextEditor": {"show-line-numbers": "true"},
        "org/gnome/TextEditor/keys": {"save": "['<ctrl>s']"},
        "org/gnome/desktop/interface": {"monospace-font-name": "'Mono 12'"},
        "org/gnome/shell": {"enabled-extensions": "['a']"},
    }
    monkeypatch.setattr(gsettings.shutil, "which", lambda name: "/usr/bin/dconf" if name == "dconf" else None)
    monkeypatch.setattr(gsettings, "_output", lambda *argv: gsettings.render(dump))
    return dump


def test_an_app_gets_its_own_settings_and_the_desktops_look(schemas, tmp_path):
    prof = BwrapProfile(app_id=EDITOR, home_mode="real_rw")
    file = gsettings.prepare(prof, tmp_path / "home")
    assert file.is_relative_to(gsettings.STORE)
    got = gsettings.parse(file.read_text())
    assert got["org/gnome/TextEditor"] == {"show-line-numbers": "true"}
    assert got["org/gnome/TextEditor/keys"] == {"save": "['<ctrl>s']"}
    assert got["org/gnome/desktop/interface"] == {"monospace-font-name": "'Mono 12'"}
    assert "org/gnome/shell" not in got  # everyone else's stay out


def test_what_the_app_saved_stays_and_the_look_follows_the_desktop(schemas, tmp_path):
    prof = BwrapProfile(app_id=EDITOR, home_mode="real_rw")
    file = gsettings.prepare(prof, tmp_path)
    file.write_text(file.read_text().replace("show-line-numbers=true", "show-line-numbers=false"))
    schemas["org/gnome/desktop/interface"]["monospace-font-name"] = "'Mono 14'"
    got = gsettings.parse(gsettings.prepare(prof, tmp_path).read_text())
    assert got["org/gnome/TextEditor"]["show-line-numbers"] == "false"
    assert got["org/gnome/desktop/interface"]["monospace-font-name"] == "'Mono 14'"


def test_who_gets_no_settings_file(schemas, tmp_path):
    own = BwrapProfile(app_id=EDITOR, home_mode="sandbox")
    assert gsettings.prepare(own, tmp_path / "home") == tmp_path / "home" / gsettings.FILE
    for prof in (
        BwrapProfile(app_id="org.kde.kate", home_mode="real_rw"),  # keeps none in GSettings
        BwrapProfile(app_id=EDITOR, home_mode="tmpfs"),
        BwrapProfile(app_id=EDITOR, home_mode="real_rw", dbus_talk=["ca.desrt.dconf"]),  # its policy says dconf
    ):
        assert gsettings.prepare(prof, tmp_path) is None


def test_without_dconf_gsettings_is_asked(schemas, monkeypatch):
    monkeypatch.setattr(gsettings.shutil, "which", lambda name: "/usr/bin/gsettings" if name == "gsettings" else None)
    monkeypatch.setattr(gsettings, "_output", lambda *argv: f"{argv[-1]} wrap-text true\n{argv[-1]} theme 'a b'\nx\n")
    got = gsettings.current({EDITOR: "org/gnome/TextEditor"})
    assert got == {"org/gnome/TextEditor": {"wrap-text": "true", "theme": "'a b'"}}


def test_the_sandbox_has_the_file_and_not_dconf(schemas, tmp_path, monkeypatch):
    home = tmp_path / "me"
    (home / ".config/dconf").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", lambda: home)
    prof = BwrapProfile(app_id=EDITOR, home_mode="real_rw", hide_private=True)
    argv = " ".join(bwrap.build_bwrap_argv(prof, settings_file="/store/keyfile"))
    assert f"--bind /store {home}/.config/glib-2.0/settings" in argv
    assert "--setenv GSETTINGS_BACKEND keyfile" in argv and f"--tmpfs {home}/.config/dconf" in argv
    assert "GSETTINGS_BACKEND" not in " ".join(bwrap.build_bwrap_argv(prof))


# --- apps D-Bus starts ------------------------------------------------------


@pytest.fixture
def services(tmp_path, monkeypatch):
    folder = tmp_path / "share/dbus-1/services"
    folder.mkdir(parents=True)
    monkeypatch.setattr(dbus_services, "system_dirs", lambda: [folder])

    def add(name, command):
        (folder / f"{name}.service").write_text(f"[D-BUS Service]\nName={name}\nExec={command}\nSystemdService=x\n")

    add(EDITOR, "/usr/bin/gnome-text-editor --gapplication-service")
    add(f"{EDITOR}.Helper", "/usr/libexec/something-else")
    add("org.gnome.Loupe", "/usr/bin/loupe --gapplication-service")
    return folder


def _wrap_menu(app_id=EDITOR, command="gnome-text-editor %U"):
    bwrap.USER_APPS_DIR.mkdir(parents=True, exist_ok=True)
    text = launcher_exec.wrap_entry(f"[Desktop Entry]\nName=x\nExec={command}\n", RUNNER, app_id, command, copy=True)
    path = bwrap.USER_APPS_DIR / f"{app_id}.desktop"
    path.write_text(text)
    return path


def test_a_sandboxed_app_that_dbus_starts_is_sandboxed_too(services):
    entry = _wrap_menu()
    assert dbus_services.sync() and not dbus_services.sync()  # and then there is nothing left to do
    (mine,) = dbus_services.ours()
    text = mine.read_text()
    assert mine.name == f"{EDITOR}.service" and "SystemdService" not in text
    command = next(line for line in text.splitlines() if line.startswith("Exec="))
    assert f"exec {RUNNER} --app-id {EDITOR} -- --gapplication-service; " in command
    assert command.endswith("exec /usr/bin/gnome-text-editor --gapplication-service'")  # once Blocker is gone
    entry.unlink()
    assert dbus_services.sync() and dbus_services.ours() == []


def test_your_own_service_files_are_left_alone(services):
    dbus_services.USER_DIR.mkdir(parents=True)
    mine = dbus_services.USER_DIR / "my-editor.service"
    mine.write_text(f"[D-BUS Service]\nName={EDITOR}\nExec=/home/me/editor\n")
    _wrap_menu()
    assert not dbus_services.sync() and os.listdir(dbus_services.USER_DIR) == ["my-editor.service"]


def test_wrapping_and_unwrapping_an_app_takes_its_service_along(services, tmp_path, monkeypatch):
    system = tmp_path / "share/applications"
    system.mkdir()
    monkeypatch.setattr(desktop_apps, "SYSTEM_APPS_DIRS", (system,))
    entry = system / f"{EDITOR}.desktop"
    entry.write_text(
        "[Desktop Entry]\nType=Application\nName=Editor\nExec=gnome-text-editor %U\nDBusActivatable=true\n"
    )
    app = DesktopApp(app_id=EDITOR, desktop_filename=entry.name, desktop_path=str(entry), name="Editor",
                     exec_line="gnome-text-editor %U")  # fmt: skip
    bwrap.install_desktop_override(app, BwrapProfile(app_id=EDITOR), record_history=False)
    assert len(dbus_services.ours()) == 1
    bwrap.remove_desktop_override(entry.name, app_id=EDITOR, record_history=False)
    assert dbus_services.ours() == []


# --- image loaders ----------------------------------------------------------


def test_the_stand_in_starts_what_bwrap_was_asked_to_start(tmp_path):
    script = tmp_path / "bwrap"
    script.write_text(sandbox_launch._STAND_IN)
    script.chmod(0o755)
    glycin = ["--unshare-all", "--die-with-parent", "--chdir", "/", "--ro-bind", "/usr", "/usr", "--dev", "/dev",
              "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache", "--tmpfs", "/tmp-home", "--setenv", "HOME",
              "/tmp-home", "--symlink", "/usr/lib", "/lib", "--seccomp", "7"]  # fmt: skip
    for args in ([*glycin, "echo", "a b", "--dbus-fd"], [*glycin, "--", "echo", "a b", "--dbus-fd"]):
        assert subprocess.check_output([script, *args], text=True) == "a b --dbus-fd\n"


@pytest.mark.parametrize(("versions", "needed"), [(["1+"], True), (["1+", "2+"], False), (["2+"], False), ([], False)])
def test_only_the_old_image_loaders_need_it(tmp_path, monkeypatch, versions, needed):
    for v in versions:
        (tmp_path / v).mkdir()
    monkeypatch.setattr(sandbox_launch, "_IMAGE_LOADERS", (tmp_path,))
    monkeypatch.setattr(sandbox_launch.shutil, "which", lambda name: f"/usr/bin/{name}")
    assert sandbox_launch._bwrap_stand_in() == ("/usr/bin/bwrap" if needed else None)


# --- screen readers ---------------------------------------------------------


def test_a_screen_reader_can_reach_a_sandboxed_app_and_not_the_other_way_round(session_bus, monkeypatch):
    if not shutil.which("xdg-dbus-proxy"):
        pytest.skip("xdg-dbus-proxy not installed")
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(Path(session_bus.split("path=")[1].split(",")[0]).parent))
    monkeypatch.setattr(sandbox_launch, "accessibility_bus", lambda: session_bus)
    prof = BwrapProfile(app_id="org.example.App")
    proxy = sandbox_launch.start_dbus_proxy(prof)
    try:
        assert proxy.a11y_path and Path(proxy.a11y_path).exists()
        argv = " ".join(bwrap.build_bwrap_argv(prof, a11y_socket=proxy.a11y_path))
        assert f"--bind {proxy.a11y_path} " in argv and "--setenv AT_SPI_BUS_ADDRESS unix:path=" in argv
    finally:
        proxy.close()
    assert not Path(proxy.a11y_path).exists()
    rules = " ".join(sandbox_launch.A11Y_PROXY_ARGS)
    assert "--filter" in rules and "--talk" not in rules and "GetChildren" not in rules
    quiet = dataclasses.replace(prof, dbus_talk=[n for n in prof.dbus_talk if n != "org.a11y.Bus"])
    proxy = sandbox_launch.start_dbus_proxy(quiet)
    proxy.close()
    assert proxy.a11y_path is None


# --- odd systems ------------------------------------------------------------


def test_a_data_folder_nobody_can_read_is_skipped(monkeypatch):
    real = Path.stat

    def stat(self, **kw):
        if str(self).startswith("/root/share"):
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, **kw)

    monkeypatch.setattr(Path, "stat", stat)
    monkeypatch.setenv("XDG_DATA_DIRS", "/root/share:/nowhere:/usr/share")
    dirs = desktop_apps._xdg_data_dirs()
    assert Path("/root/share/applications") not in dirs and Path("/nowhere/applications") in dirs


# --- the window -------------------------------------------------------------


@pytest.fixture
def qt(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    return widgets.QApplication.instance() or widgets.QApplication([])


def test_half_a_screen_is_enough(qt):
    from blocker.ui import main_window

    win = main_window.MainWindow()
    win._init_timer.stop()
    win.resize(1340, 850)
    win.show()
    qt.processEvents()
    win.switch_to_page(0)
    wide, review = win._rail.width(), win.nav_group.button(7)
    assert review.text().strip() == "Review" and win._telem_frame.isVisible()
    win._on_review_count(3)
    win.resize(720, 850)
    for _ in range(3):
        qt.processEvents()
    assert win.width() == 720 and win._rail.width() < wide / 2
    assert review.text() == "" and review.toolTip().startswith("Review (3)") and review.accessibleName() == "Review (3)"
    assert win.app_page._list_side.width() < 260
    win.resize(1340, 850)
    qt.processEvents()
    assert review.text().strip() == "Review (3)" and win._rail.width() == wide
    win.close()


def test_what_goes_wrong_while_looking_is_said(qt, monkeypatch):
    from blocker.ui import main_window

    win = main_window.MainWindow()
    win._init_timer.stop()
    monkeypatch.setattr(main_window.launcher_exec, "upgrade_entries", lambda: 1 / 0)
    win.reload_system_state()
    win._refresh_worker.wait(5000)
    qt.processEvents()
    assert "division by zero" in win.review_page.intro_text.text() + win.statusBar().currentMessage()
    assert win.refresh_btn.isEnabled()
    win.close()


def test_a_tray_that_starts_late_gets_the_icon(qt, monkeypatch):
    from blocker.ui import presence

    there = []
    monkeypatch.setattr(presence, "tray_available", lambda: bool(there))
    p = presence.Presence(qt, stay=True)
    try:
        assert p.tray is None
        p.update_tray()  # nothing to say it with, and no error
        there.append(1)
        p._add_tray()
        assert p.tray is not None
        p.set_stay(False)
        assert p.tray is None
    finally:
        p.bell.close()


def test_blocker_goes_dark_with_the_desktop_where_qt_does_not(qt):
    from PySide6.QtCore import Qt

    from blocker.ui import theme

    def goes(wanted):
        scheme._wanted = wanted
        for _ in range(3):  # as when the desktop says it, and after it settled
            scheme._follow()
            qt.processEvents()

    scheme = theme.DesktopScheme()
    before, dark = qt.styleHints().colorScheme(), theme.is_dark()
    if before == Qt.ColorScheme.Unknown:
        pytest.skip("this platform plugin has no colour schemes")
    goes(2 if dark else 1)
    assert theme.is_dark() is not dark
    goes(0)  # no preference: Qt decides again
    assert theme.is_dark() is dark and qt.styleHints().colorScheme() == before


def test_colours_that_do_not_fit_the_style_are_replaced(qt):
    """What Qt's GTK plugin does when GNOME goes dark: it says it is dark, with GTK's light colours."""
    from PySide6.QtGui import QPalette
    from PySide6.QtWidgets import QApplication

    from blocker.ui import theme

    class Hints:
        def colorScheme(self):
            return theme.DesktopScheme._WANTED[1]

    scheme = theme.DesktopScheme()
    light = QApplication.palette()
    if theme.is_dark():
        pytest.skip("dark already")
    night = QPalette(light)
    night.setColor(QPalette.ColorRole.Window, "#202020")
    with pytest.MonkeyPatch.context() as m:
        m.setattr(theme.QGuiApplication, "styleHints", lambda: Hints())
        m.setattr(type(QApplication.style()), "standardPalette", lambda self: night, raising=False)
        scheme._wanted = 1
        scheme._follow()
        assert theme.is_dark() and scheme._own_colours
        scheme._wanted = 0
        scheme._follow()
    assert not theme.is_dark() and QApplication.palette() == light
