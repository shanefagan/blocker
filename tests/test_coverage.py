"""Sandbox coverage: wrapped apps running outside their sandbox, and how they were started."""

from __future__ import annotations

import shutil
import subprocess
import time

import pytest

from blocker import cli
from blocker.backends import coverage
from blocker.models import DesktopApp, SandboxGap


def _app(app_id: str, name: str, **kw) -> DesktopApp:
    path = f"/usr/share/applications/{app_id}.desktop"
    return DesktopApp(app_id=app_id, name=name, desktop_filename=f"{app_id}.desktop", desktop_path=path, **kw)


APP = _app("org.kde.ktorrent", "KTorrent", is_bwrap_overridden=True)
NAMES = {"org.kde.ktorrent": "KTorrent", "org.kde.konsole": "Konsole", "org.kde.dolphin": "Dolphin"}
TERMS = {"org.kde.konsole"}


@pytest.mark.parametrize(
    ("unit", "parent", "expected"),
    [
        ("app-org.kde.ktorrent@autostart.service", "", "autostart"),
        ("dbus-:1.4-org.kde.ktorrent@0.service", "", "D-Bus activation"),
        ("session-3.scope", "bash", "a login session (TTY or SSH)"),
        ("app-org.kde.konsole-4242.scope", "fish", "a terminal (Konsole)"),
        ("app-org.kde.ktorrent-1a2b.scope", "", "its system launcher, bypassing Blocker's wrapped one"),
        ("app-org.kde.dolphin-77.scope", "", "another app (Dolphin)"),
        ("", "zsh", "a shell (zsh)"),
        ("plasma-plasmashell.service", "", "the plasma-plasmashell.service service"),
    ],
)
def test_launch_paths_in_plain_words(unit, parent, expected) -> None:
    assert coverage.describe_launch(unit, parent, APP, NAMES, TERMS) == expected


def test_only_host_namespace_instances_of_wrapped_apps_count(monkeypatch) -> None:
    ns = {"self": "mnt:[1]", 10: "mnt:[1]", 11: "mnt:[9]", 20: "mnt:[1]"}
    monkeypatch.setattr(coverage, "_mnt_ns", lambda pid: ns.get(pid))
    monkeypatch.setattr(coverage, "_unit", lambda pid: "app-org.kde.konsole-1.scope")
    monkeypatch.setattr(coverage, "_parent_comm", lambda pid: "fish")
    wrapped = _app("org.kde.ktorrent", "KTorrent", is_bwrap_overridden=True, running_pids=[(10, ""), (11, "")])
    unwrapped = _app("org.kde.kate", "Kate", running_pids=[(20, "")])
    term = _app("org.kde.konsole", "Konsole", categories=["System", "TerminalEmulator"])
    coverage.apply_coverage([wrapped, unwrapped, term])
    assert wrapped.outside_sandbox == [SandboxGap(10, "a terminal (Konsole)", "app-org.kde.konsole-1.scope")]
    assert unwrapped.outside_sandbox == []
    text, code = cli.coverage_report([wrapped, unwrapped, term])
    assert code == 3 and "PID 10, started from a terminal (Konsole)" in text
    _json, code = cli.coverage_report([unwrapped], as_json=True)
    assert code == 0


def _children(pid: int) -> list[int]:
    out = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True, check=False).stdout
    return [int(x) for x in out.split()]


@pytest.mark.skipif(not shutil.which("bwrap") or not shutil.which("pgrep"), reason="needs bwrap and pgrep")
def test_live_bubblewrap_instance_is_inside() -> None:
    outside = subprocess.Popen(["sleep", "30"])
    inside = subprocess.Popen(
        ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--unshare-pid", "sleep", "30"],
        stderr=subprocess.PIPE,
    )
    try:
        time.sleep(0.5)
        if inside.poll() is not None:
            pytest.skip("unprivileged user namespaces unavailable")
        if coverage._mnt_ns(outside.pid) is None:
            # e.g. apparmor.d's makepkg profile has `deny ptrace read`, which applies even in complain mode
            pytest.skip("this test runner may not inspect other processes (ptrace read denied)")
        sandboxed = [k for c in _children(inside.pid) for k in (c, *_children(c))]
        assert sandboxed, "bwrap started no child"
        app = _app("org.example.Sleep", "Sleep", is_bwrap_overridden=True)
        app.running_pids = [(outside.pid, ""), *[(p, "") for p in sandboxed]]
        gaps = coverage.sandbox_coverage([app])["org.example.Sleep"]
        assert [g.pid for g in gaps] == [outside.pid]
    finally:
        for proc in (outside, inside):
            proc.kill()
            proc.wait()


def test_stale_launcher_rules() -> None:
    from blocker.backends.desktop_apps import stale_launcher

    new, old = "/usr/bin/ktorrent %U", "/opt/ktorrent/bin/ktorrent %U"
    # wrapped launcher still points at the old command
    assert stale_launcher(wrapped=True, orig_exec=old, exec_line=old, system_exec=new, saved_exec=old) == new
    # saved sandbox (no wrapped launcher) launches an old command
    assert stale_launcher(wrapped=False, orig_exec="", exec_line=new, system_exec="", saved_exec=old) == new
    # whitespace differences are not drift
    assert stale_launcher(wrapped=True, orig_exec=new, exec_line=new, system_exec=new + "  ", saved_exec=new) == ""


def test_discovery_flags_a_stale_wrapped_launcher(tmp_path, monkeypatch) -> None:
    import json
    import sys

    from blocker.backends import desktop_apps

    sys_dir, user_dir, cfg = tmp_path / "share", tmp_path / "user", tmp_path / "bwrap"
    for d in (sys_dir, user_dir, cfg):
        d.mkdir()
    new_exec, old_exec = f"{sys.executable} -V", f"{sys.executable} -c pass"
    (sys_dir / "org.example.Tool.desktop").write_text(
        f"[Desktop Entry]\nType=Application\nName=Tool\nExec={new_exec}\n"
    )
    (user_dir / "org.example.Tool.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=Tool\nExec=blocker-bwrap-exec --app-id org.example.Tool --\n"
        f"X-Blocker-Bwrap=true\nX-Blocker-Orig-Exec={old_exec}\n"
    )
    (cfg / "org.example.Tool.json").write_text(json.dumps({"app_id": "org.example.Tool", "exec_cmd": old_exec}))
    monkeypatch.setattr(desktop_apps, "SYSTEM_APPS_DIRS", (sys_dir,))
    monkeypatch.setattr(desktop_apps, "USER_APPS_DIR", user_dir)
    monkeypatch.setattr(desktop_apps, "BWRAP_CONFIG_DIR", cfg)
    monkeypatch.setattr(desktop_apps, "KMENUEDIT_MENU_FILE", tmp_path / "none.menu")
    apps = desktop_apps.discover_desktop_apps([], [])
    tool = next(a for a in apps if a.app_id == "org.example.Tool")
    assert tool.is_bwrap_overridden and tool.launcher_stale == new_exec
    text, code = cli.coverage_report(apps)
    assert code == 3 and "out of date" in text
