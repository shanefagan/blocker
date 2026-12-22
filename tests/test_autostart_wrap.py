"""Apps set to sandbox every launch also start sandboxed at login (their XDG autostart entries)."""

from __future__ import annotations

import pytest

from blocker import plan
from blocker.backends import autostart_intel, autostart_wrap, bwrap
from blocker.backends.autostart_wrap import own_program_args
from blocker.backends.history_db import HistoryDB
from blocker.models import BackgroundHelperEntry, DesktopApp

RUNNER = "/usr/bin/blocker-bwrap-exec"
SIGNALRGB = "[Desktop Entry]\nType=Application\nName=SignalRGB\nExec=/opt/signalrgb/SignalRgb --silent\n"


@pytest.fixture
def autostart(tmp_path, monkeypatch):
    user = tmp_path / "autostart"
    user.mkdir()
    monkeypatch.setattr(autostart_intel, "USER_AUTOSTART_DIR", user)
    monkeypatch.setattr(bwrap, "_resolve_bwrap_exec_command", lambda: RUNNER)
    return user


def _app(helpers=(), exec_line="/opt/signalrgb/SignalRgb", desktop_path="", **kw) -> DesktopApp:
    app = DesktopApp(
        app_id="signalrgb",
        desktop_filename="signalrgb.desktop",
        desktop_path=desktop_path,
        name="SignalRGB",
        binary_name="SignalRgb",
        exec_line=exec_line,
        **kw,
    )
    app.background_helpers = list(helpers)
    return app


def _helper(path, exec_line="/opt/signalrgb/SignalRgb --silent", **kw) -> BackgroundHelperEntry:
    return BackgroundHelperEntry("autostart", path.name, str(path), exec_line, **kw)


def test_only_the_apps_own_program_is_wrapped():
    assert own_program_args("/opt/signalrgb/SignalRgb", "/opt/signalrgb/SignalRgb --silent") == ["--silent"]
    assert own_program_args("foo %U", "/usr/bin/foo --minimized") == ["--minimized"]
    assert own_program_args("foo --profile x", "foo --profile x --tray") == ["--tray"]
    assert own_program_args("foo", "foo-daemon") is None  # another program
    assert own_program_args("foo", "env GDK_BACKEND=x11 foo") is None  # an environment the runner can't carry
    assert own_program_args("foo", "") is None


def test_a_user_entry_is_wrapped_in_place_and_put_back(autostart):
    path = autostart / "signalrgb.desktop"
    path.write_text(SIGNALRGB)
    app = _app([_helper(path)])
    (change,) = autostart_wrap.wrap_autostart(app, record_history=False)
    text = path.read_text()
    assert f"exec {RUNNER} --app-id signalrgb -- --silent; exec /opt/signalrgb/SignalRgb --silent" in text
    assert "X-Blocker-Orig-Exec=/opt/signalrgb/SignalRgb --silent" in text
    assert "X-Blocker-Autostart-Copy" not in text
    assert change.existed and change.before == SIGNALRGB

    # discovery now sees it wrapped, so nothing is left to do
    (unit,) = [u for u in autostart_intel.scan_background_units(autostart, autostart / "none") if u.kind == "autostart"]
    assert unit.bwrap_wrapped
    assert autostart_wrap.wrappable(_app([_helper(path, unit.exec_line, bwrap_wrapped=True)])) == []

    autostart_wrap.unwrap_autostart("signalrgb", record_history=False)
    assert path.read_text() == SIGNALRGB


def test_a_system_entry_gets_a_user_copy_that_unwrapping_deletes(autostart, tmp_path):
    system = tmp_path / "xdg-autostart"
    system.mkdir()
    (system / "signalrgb.desktop").write_text(SIGNALRGB)
    app = _app([_helper(system / "signalrgb.desktop")])
    db = HistoryDB(tmp_path / "h.db")
    autostart_wrap.wrap_autostart(app, db=db)
    copy = autostart / "signalrgb.desktop"
    assert "X-Blocker-Autostart-Copy=true" in copy.read_text()
    assert (system / "signalrgb.desktop").read_text() == SIGNALRGB  # the system file is untouched
    assert "login autostart" in db.list_changes(limit=5)[0].title
    autostart_wrap.unwrap_autostart("signalrgb", db=db)
    assert not copy.exists()


def test_disabled_and_foreign_entries_are_left_alone(autostart):
    path = autostart / "signalrgb.desktop"
    path.write_text(SIGNALRGB)
    assert autostart_wrap.wrap_autostart(_app([_helper(path, enabled=False)]), record_history=False) == []
    helper = autostart / "rgb-helper.desktop"
    helper.write_text("[Desktop Entry]\nExec=/opt/signalrgb/helper\n")
    assert autostart_wrap.wrap_autostart(_app([_helper(helper, "/opt/signalrgb/helper")]), record_history=False) == []
    assert path.read_text() == SIGNALRGB


def test_wrapping_the_launcher_wraps_the_login_copy_too(autostart, tmp_path, monkeypatch):
    monkeypatch.setattr(bwrap, "USER_APPS_DIR", tmp_path / "applications")
    monkeypatch.setattr(bwrap, "_refresh_desktop_db", lambda: None)
    path = autostart / "signalrgb.desktop"
    path.write_text(SIGNALRGB)
    menu = tmp_path / "signalrgb.desktop"
    menu.write_text("[Desktop Entry]\nType=Application\nName=SignalRGB\nExec=/opt/signalrgb/SignalRgb\n")
    app = _app([_helper(path)], desktop_path=str(menu))
    bwrap.install_desktop_override(app, bwrap.load_bwrap_profile(app), record_history=False)
    assert f"{RUNNER} --app-id signalrgb -- --silent" in path.read_text()
    bwrap.remove_desktop_override("signalrgb.desktop", app_id="signalrgb", record_history=False)
    assert path.read_text() == SIGNALRGB


def test_the_plan_sandboxes_a_login_autostart_left_outside(autostart, monkeypatch, _isolated_policy_layers):
    from blocker import policy

    path = autostart / "signalrgb.desktop"
    path.write_text(SIGNALRGB)
    policy.write_user_policy("signalrgb", {}, sandbox="every-launch")
    app = _app([_helper(path)], is_bwrap_overridden=True)
    (item,) = plan.build_plan([app], {}).items
    assert item.op == "autostart" and "starts at login" in item.change
    assert "~/.config/autostart" in item.detail
    plan._apply_launcher(item, {"signalrgb": app})
    assert "--app-id signalrgb" in path.read_text()

    # and back when the policy no longer wants a sandbox at every launch
    policy.write_user_policy("signalrgb", {}, sandbox="on-demand")
    wrapped = _app([_helper(path, path.read_text().split("Exec=")[1].split("\n")[0], bwrap_wrapped=True)])
    (item,) = plan.build_plan([wrapped], {}).items
    assert item.op == "autostart-remove"
    plan._apply_launcher(item, {"signalrgb": wrapped})
    assert path.read_text() == SIGNALRGB
