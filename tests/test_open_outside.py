"""Opening things from inside a sandbox, and bringing an app's settings into its own home."""

from __future__ import annotations

from pathlib import Path

import pytest

from blocker import bwrap_runner
from blocker.backends import bwrap, open_outside, portal_files, seed_home
from blocker.models import BwrapProfile, DesktopApp


@pytest.fixture
def calls(monkeypatch):
    seen = []
    monkeypatch.setattr(open_outside, "_call", lambda method, **kw: seen.append((method, *kw.values())))
    return seen


def test_a_wrapped_app_started_inside_a_sandbox_opens_outside(calls, monkeypatch, tmp_path):
    f = tmp_path / "a b.txt"
    f.write_text("x")
    monkeypatch.setattr(open_outside, "_share", lambda p: p)
    monkeypatch.setattr(bwrap_runner, "run_sandboxed", lambda *a: pytest.fail("sandboxes don't nest"))
    monkeypatch.setenv(open_outside.MARKER, "1")
    assert bwrap_runner.main(["--app-id", "org.kde.kate", "--", f.as_uri()]) == 0
    assert calls == [("OpenFile", f)]
    assert bwrap_runner.main(["--app-id", "org.kde.kate", "--"]) == 1  # nothing to open


def test_links_and_what_is_neither(calls, capsys):
    assert bwrap_runner.main(["--open", "https://example.org", "mailto:a@b.c"]) == 0
    assert calls == [("OpenURI", "https://example.org"), ("OpenURI", "mailto:a@b.c")]
    assert open_outside.open_outside(["/nowhere/x"]) == 1
    assert "Could not open /nowhere/x" in capsys.readouterr().err


def test_files_in_the_sandboxes_own_tmp_are_copied(monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    source = Path("/tmp") / f"blocker-test-{tmp_path.name}.txt"
    source.write_text("unpacked")
    try:
        copy = open_outside._share(source)
    finally:
        source.unlink()
    assert copy.is_relative_to(tmp_path / ".cache") and copy.name == source.name
    assert copy.read_text() == "unpacked" and copy.stat().st_mode & 0o222 == 0
    assert open_outside._share(tmp_path / "x") == tmp_path / "x"


def test_browsers_in_the_sandbox_hand_over(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    apps = tmp_path / ".local" / "share" / "applications"
    apps.mkdir(parents=True)
    body = "[Desktop Entry]\nName=B\nExec=/opt/b %U\nDBusActivatable=true\nMimeType=text/html;x-scheme-handler/https;\n"
    (apps / "b.desktop").write_text(body)
    (apps / "own.desktop").write_text(body)
    (apps / "editor.desktop").write_text("[Desktop Entry]\nExec=e %F\nMimeType=text/plain;\n")
    links = [x for x in open_outside.link_launchers("/usr/bin/r", "own.desktop", True) if str(apps) in x[1]]
    assert [Path(t).name for _c, t in links] == ["b.desktop"]
    text = Path(links[0][0]).read_text()
    assert "Exec=/usr/bin/r --open %U\n" in text and "DBusActivatable=false" in text and "/opt/b" not in text
    argv = bwrap.build_bwrap_argv(BwrapProfile(app_id="a.b.C"), ensure_dirs=False, links=links)
    i = argv.index(links[0][0])
    assert argv[i - 1] == "--ro-bind" and argv[i + 1] == links[0][1]
    assert "KDESYCOCA" in argv and open_outside.MARKER in argv


def test_the_proxy_reaches_a_bus_outside_the_runtime_folder(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    ident = portal_files.PortalIdentity(BwrapProfile(app_id="a.b.C"))
    try:
        assert "/tmp/dbus-x" in ident.proxy_prefix("/tmp/dbus-x")
        assert f"{tmp_path}/bus" not in ident.proxy_prefix(f"{tmp_path}/bus")
    finally:
        ident.close()


def test_settings_are_copied_once(monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(bwrap, "SANDBOX_HOMES_DIR", tmp_path / "homes")
    app = DesktopApp(
        app_id="org.kde.kcalc",
        desktop_filename="org.kde.kcalc.desktop",
        desktop_path="",
        name="KCalc",
        binary_name="kcalc",
    )
    assert seed_home.offer(app, "sandbox") == []
    (tmp_path / ".config").mkdir()
    (tmp_path / ".config" / "kcalcrc").write_text("mode=science")
    (tmp_path / ".config" / "otherrc").write_text("no")
    data = tmp_path / ".local" / "share" / "kcalc"
    data.mkdir(parents=True)
    (data / "history").write_text("1+1")
    assert seed_home.offer(app, "real_rw") == []
    assert {p.name for p in seed_home.offer(app, "sandbox")} == {"kcalcrc", "kcalc"}
    seed_home.copy_settings(app)
    home = tmp_path / "homes" / "org.kde.kcalc"
    assert (home / ".config" / "kcalcrc").read_text() == "mode=science"
    assert (home / ".local/share/kcalc/history").exists() and not (home / ".config" / "otherrc").exists()
    assert seed_home.offer(app, "sandbox") == []  # not asked again
    (home / ".config" / "kcalcrc").write_text("mode=simple")
    assert seed_home.copy_settings(app) == []
    assert (home / ".config" / "kcalcrc").read_text() == "mode=simple"
