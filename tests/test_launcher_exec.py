"""Wrapped menu and autostart entries: they start the sandbox, and the plain app once Blocker is gone."""

import shutil
import subprocess
from pathlib import Path

import pytest

from blocker.backends import autostart_intel, bwrap, desktop_apps
from blocker.backends import launcher_exec as le
from blocker.models import BwrapProfile, DesktopApp

ENTRY = """# Kate's own
[Desktop Entry]
Type=Application
Name=Kate
Exec=kate -b %U
DBusActivatable=true
Actions=new-window;about;
MimeType=text/plain;

[Desktop Action new-window]
Name=New Window
Exec=kate -b --new %U

[Desktop Action about]
Name=About
Exec=xdg-open https://kate-editor.org
"""


def _launch(exec_line: str, files: list[str]) -> list[str]:
    """What a menu runs: the arguments, with the files put where the field code was."""
    argv = []
    for arg in le.argv_of(exec_line):
        argv += files if arg in le.FILE_CODES else [arg.replace("%%", "%")]
    return argv


@pytest.fixture
def tools(tmp_path):
    """A runner and an app that print their arguments, one per line."""
    show = '#!/bin/sh\nprintf "%s\\n" "${0##*/}" "$@"\n'
    for name in (le.RUNNER_NAME, "my app"):
        (tmp_path / name).write_text(show)
        (tmp_path / name).chmod(0o755)
    return tmp_path


def _run(argv: list[str]) -> list[str]:
    return subprocess.run(argv, capture_output=True, text=True, check=True).stdout.splitlines()


@pytest.mark.parametrize("app_id", ["org.kde.kate", "Baldur's Gate 3", 'a"b$c`d\\e', "50%"])
def test_the_sandbox_with_blocker_and_the_plain_app_without(tools, app_id):
    original = f'"{tools}/my app" --style "a \\\\$b" 100%% %U'
    line = le.wrapped(str(tools / le.RUNNER_NAME), app_id, original)
    files = ["/home/me/one two.txt", "https://example.org/?a=%20b&c=$d"]

    assert _run(_launch(line, files)) == [le.RUNNER_NAME, "--app-id", app_id, "--", *files]
    (tools / le.RUNNER_NAME).unlink()
    assert _run(_launch(line, files)) == ["my app", "--style", "a $b", "100%", *files]
    assert _run(_launch(line, [])) == ["my app", "--style", "a $b", "100%"]
    assert le.app_of(line) == app_id


def test_a_login_entry_without_blocker_starts_as_it_was(tools):
    original = f'"{tools}/my app" --base --silent'
    line = le.wrapped(str(tools / le.RUNNER_NAME), "x", original, ["--silent"], files=False)
    assert _run(_launch(line, [])) == [le.RUNNER_NAME, "--app-id", "x", "--", "--silent"]
    assert "$" not in line  # systemd, which starts login entries, keeps the backslash before one
    (tools / le.RUNNER_NAME).unlink()
    assert _run(_launch(line, [])) == ["my app", "--base", "--silent"]


def test_a_menu_that_reads_the_line_wrong_still_gives_the_sandbox(tools):
    line = le.wrapped(str(tools / le.RUNNER_NAME), "x", f'"{tools}/my app" %U')
    wrong = [a.replace("$", "\\$") for a in _launch(line, ["/f"])]
    assert _run(wrong)[:3] == [le.RUNNER_NAME, "--app-id", "x"]


def test_an_entry_comes_back_byte_for_byte():
    text = le.wrap_entry(ENTRY, "/usr/bin/blocker-bwrap-exec", "org.kde.kate", "kate -b %U", copy=False)
    keys = le.main_keys(text)
    assert le.is_wrapped(text) and le.app_of(keys["Exec"]) == "org.kde.kate"
    assert keys["DBusActivatable"] == "false"
    assert keys["Actions"] == "new-window;about;BlockerUnsandboxed;"
    assert le.unwrapped(text) == ENTRY
    plain = "[Desktop Entry]\nExec=foo\n"  # no actions of its own
    text = le.wrap_entry(plain, "/usr/bin/blocker-bwrap-exec", "foo", "foo", copy=True)
    assert le.main_keys(text)["Actions"] == "BlockerUnsandboxed;"
    assert le.unwrapped(text) == plain


def _hides(text: str) -> tuple[str | None, bool]:
    keys = le.main_keys(text)
    return keys.get("TryExec"), le.TRY_KEY in keys


@pytest.mark.parametrize(
    ("command", "program"),
    [
        ("kate -b %U", "kate"),
        ("/usr/bin/kate %U", "/usr/bin/kate"),
        ("/opt/example/app --x", "/opt/example/app"),
        ("env A=1 LANG=C /usr/bin/kate", "/usr/bin/kate"),
        ("/opt/example-1.2/app", None),  # with the next version it is somewhere else
        ("example-3.0", None),
        ("/home/me/Apps/x.AppImage", None),
        ('"/opt/my app/x"', None),
    ],
)
def test_an_entry_names_its_program_so_that_menus_leave_it_out_when_it_is_gone(command, program):
    plain = f"[Desktop Entry]\nExec={command}\nName=x\n"
    text = le.wrap_entry(plain, "/usr/bin/blocker-bwrap-exec", "x", command, copy=True)
    assert _hides(text) == (program, program is not None)
    assert le.unwrapped(text) == plain


def test_an_entrys_own_tryexec_stays():
    plain = "[Desktop Entry]\nTryExec=kate-start\nExec=kate\n"
    text = le.wrap_entry(plain, "/usr/bin/blocker-bwrap-exec", "kate", "kate", copy=False)
    assert _hides(text) == ("kate-start", False) and le.unwrapped(text) == plain
    assert le.upgraded(text, autostart=False) == text


def test_an_app_that_only_moved_stays_in_the_menu(tools):
    """The system still has its entry, with another command. Blocker asks before it takes that one."""
    program = Path("/usr/bin/blocker-test-moved")
    text = le.wrap_entry("[Desktop Entry]\nExec=x\n", "/usr/bin/blocker-bwrap-exec", "x", str(program), copy=True)
    gone = le.upgraded(text, autostart=False, system_entry=False)
    assert _hides(gone) == (str(program), True)
    moved = le.upgraded(text, autostart=False, system_entry=True)
    assert _hides(moved) == (None, False)
    assert le.upgraded(moved, autostart=False, system_entry=True) == moved
    assert _hides(le.upgraded(moved, autostart=False, system_entry=False)) == (str(program), True)


def test_an_apps_extra_actions_start_in_the_sandbox_too():
    text = le.wrap_entry(ENTRY, "/usr/bin/blocker-bwrap-exec", "org.kde.kate", "kate -b %U", copy=False)
    new_window, about = (
        next(line for line in text.split(f"[Desktop Action {name}]")[1].splitlines() if line.startswith("Exec="))
        for name in ("new-window", "about")
    )
    assert "exec /usr/bin/blocker-bwrap-exec --app-id org.kde.kate -- --new " in new_window and new_window.endswith(
        "%U"
    )
    assert about == "Exec=xdg-open https://kate-editor.org"  # another program


@pytest.mark.skipif(not shutil.which("desktop-file-validate"), reason="needs desktop-file-utils")
def test_the_entry_is_valid(tmp_path):
    path = tmp_path / "org.kde.kate.desktop"
    path.write_text(le.wrap_entry(ENTRY, "/usr/bin/blocker-bwrap-exec", "a$b", "kate -b %U", copy=True))
    done = subprocess.run(["desktop-file-validate", str(path)], capture_output=True, text=True)
    assert done.returncode == 0, done.stdout


OLD = """[Desktop Entry]
Name=Kate
Exec=/usr/bin/blocker-bwrap-exec --app-id org.kde.kate -- %U
X-Blocker-Bwrap=true
X-Blocker-Orig-Exec=kate -b %U
Actions=BlockerUnsandboxed;

[Desktop Action BlockerUnsandboxed]
Name=Launch Without Blocker Sandbox
Exec=kate -b %U
"""


@pytest.fixture
def folders(tmp_path, monkeypatch):
    menu, system, login = (tmp_path / n for n in ("menu", "system", "login"))
    for d in (menu, system, login):
        d.mkdir()
    monkeypatch.setattr(bwrap, "USER_APPS_DIR", menu)
    monkeypatch.setattr(bwrap, "_refresh_desktop_db", lambda: None)
    monkeypatch.setattr(desktop_apps, "SYSTEM_APPS_DIRS", (system,))
    monkeypatch.setattr(autostart_intel, "USER_AUTOSTART_DIR", login)
    return menu, system, login


def test_entries_from_before_get_their_way_back_once(folders):
    menu, system, login = folders
    (menu / "org.kde.kate.desktop").write_text(OLD)
    (system / "org.kde.kate.desktop").write_text("[Desktop Entry]\nExec=kate -b %U\n")
    (menu / "own.desktop").write_text(OLD)  # nothing underneath: the app's only entry
    (menu / "other.desktop").write_text("[Desktop Entry]\nExec=other\n")
    (login / "tray.desktop").write_text(
        "[Desktop Entry]\nExec=/usr/bin/blocker-bwrap-exec --app-id tray -- --silent\n"
        "X-Blocker-Bwrap=true\nX-Blocker-Orig-Exec=/opt/tray --silent\n"
    )
    assert [p.name for p in le.upgrade_entries()] == ["org.kde.kate.desktop", "own.desktop", "tray.desktop"]
    assert le.upgrade_entries() == []

    kate = (menu / "org.kde.kate.desktop").read_text()
    assert le.app_of(le.main_keys(kate)["Exec"]) == "org.kde.kate" and "exec kate -b" in kate
    assert kate.count("[Desktop Action BlockerUnsandboxed]") == 1
    assert le.made_by_blocker(kate, system_entry=True)
    assert not le.made_by_blocker((menu / "own.desktop").read_text(), system_entry=False)
    tray = le.main_keys((login / "tray.desktop").read_text())["Exec"]
    assert "exec /usr/bin/blocker-bwrap-exec --app-id tray -- --silent; exec /opt/tray --silent" in tray


def test_unwrapping_gives_back_the_users_own_entry(folders):
    menu, system, _ = folders
    app = DesktopApp(
        "mine", "mine.desktop", str(menu / "mine.desktop"), "Mine", exec_line="mine %f", binary_name="mine"
    )
    text = "[Desktop Entry]\nName=Mine\nExec=mine %f\n"
    (menu / "mine.desktop").write_text(text)
    for _ in range(2):  # wrapping again must not forget whose it was
        bwrap.install_desktop_override(app, BwrapProfile("mine", exec_cmd="mine %f"), record_history=False)
        assert le.is_wrapped((menu / "mine.desktop").read_text())
    bwrap.remove_desktop_override("mine.desktop", app_id="mine", record_history=False)
    assert (menu / "mine.desktop").read_text() == text

    (menu / "mine.desktop").replace(system / "mine.desktop")
    app.desktop_path = str(system / "mine.desktop")
    for _ in range(2):
        bwrap.install_desktop_override(app, BwrapProfile("mine", exec_cmd="mine %f"), record_history=False)
    bwrap.remove_desktop_override("mine.desktop", app_id="mine", record_history=False)
    assert not (menu / "mine.desktop").exists()  # Blocker's copy


def test_the_runner_is_never_mistaken():
    assert le.app_of("kate -b %U") == ""
    assert le.app_of("/bin/sh -c 'exec foo' blocker-bwrap-exec") == ""
    assert le.program_argv("foo --icon %i VPN=%f a%%b 'unclosed") == ["foo", "--icon", "VPN=", "a%b", "'unclosed"]
    assert Path(le.argv_of(le.wrapped("/x/blocker-bwrap-exec", "a", ""))[0]).name == le.RUNNER_NAME
