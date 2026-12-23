"""Recommended sandboxes (presets for one app) and files handed over through the document portal."""

from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from blocker import bwrap_runner, cli, policy, policy_render, recommend
from blocker.backends import bwrap, landlock, portal_files, sandbox_launch, sandbox_probe
from blocker.models import BwrapProfile, DesktopApp

ROOT = Path(__file__).resolve().parent.parent
ESCAPES = {"org.freedesktop.Flatpak", "org.freedesktop.systemd1", "org.gtk.vfs.*", "ca.desrt.dconf", "*"}


def _app(app_id="org.kde.kate", binary="kate") -> DesktopApp:
    return DesktopApp(
        app_id=app_id, desktop_filename=f"{app_id}.desktop", desktop_path="", name="App", exec_line=binary,
        binary_name=binary,
    )  # fmt: skip


@pytest.fixture
def tool():
    path = ROOT / "tools" / "flathub_recommend.py"
    if not path.exists():
        pytest.skip("not in this source package")
    spec = importlib.util.spec_from_file_location("flathub_recommend", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- the shipped recommendations -------------------------------------------------------------------
def _shipped() -> dict[str, policy.PolicyFile]:
    return {n: p for n, p in policy.load_store().presets.items() if p.is_recommendation}


def test_shipped_recommendations_keep_the_sandbox_closed():
    shipped = _shipped()
    assert len(shipped) > 50 and policy.load_store().errors == []
    for name in shipped:
        res = policy_render.preset_settings(name)
        assert not ESCAPES & set(res.value("session-bus.talk", [])), name
        assert res.value("session-bus.mode") == "filtered", name
        assert res.value("system-bus") == "block", name
        assert res.value("files.keys") == "hidden" and res.value("files.private") == "own", name
        assert res.value("files.startup") == "read-only", name
        assert res.value("isolation.syscalls") == "block" and res.value("isolation.processes") == "hidden", name


def test_an_app_has_one_recommendation():
    seen: dict[str, str] = {}
    for name, pf in _shipped().items():
        for target in pf.doc["for"]:
            assert seen.setdefault(target.lower(), name) == name


def test_generic_presets_are_listed_without_recommendations():
    names = {n for n, _, _ in bwrap.bwrap_presets()}
    assert "offline-app" in names and not names & set(_shipped())


def test_nothing_applies_until_it_is_used():
    """Shipping a recommendation must not change, or seem to change, anyone's app."""
    assert recommend.for_app(_app()).in_use is False
    assert not policy_render.has_explicit_policy("org.kde.kate", "kate")
    assert policy_render.resolve("org.kde.kate", "kate").settings == {}


@pytest.mark.parametrize(
    ("app_id", "binary", "preset"),
    [
        ("gimp", "gimp-3.2", "org.gimp.GIMP"),
        ("mpv", "mpv", "io.mpv.Mpv"),
        ("com.example.Fork", "kate", "org.kde.kate"),
        ("firefox", "firefox", None),
        ("org.example.Other", "other", None),
    ],
)
def test_matching(app_id, binary, preset):
    rec = recommend.for_app(_app(app_id, binary))
    assert (rec.preset if rec else None) == preset


def test_using_one_extends_it_and_later_changes_win():
    app = _app()
    recommend.use(app, recommend.for_app(app))
    assert recommend.for_app(app).in_use
    doc = policy.parse_file(policy_render.user_policy_path(app.app_id)).doc
    assert doc["extends"] == ["org.kde.kate"]
    assert "network" not in doc.get("permissions", {})  # comes from the preset, so updates reach it
    prof = bwrap.load_bwrap_profile(app)
    assert prof.home_mode == "real_rw" and prof.hide_others and prof.xdg_folders["Documents"] == "rw"
    assert prof.drives == "rw"
    prof.share_net = False
    bwrap.save_bwrap_profile(prof)
    doc = policy.parse_file(policy_render.user_policy_path(app.app_id)).doc
    assert doc["extends"] == ["org.kde.kate"] and doc["permissions"] == {"network": "block"}
    assert bwrap.load_bwrap_profile(app).share_net is False


def test_strict_keeps_the_usual_folders_and_can_be_relaxed_again():
    app = _app()
    rec = recommend.for_app(app)
    assert rec.has_strict and not recommend.for_app(_app("org.kde.kcalc", "kcalc")).has_strict
    recommend.use(app, rec, strict=True)
    prof = bwrap.load_bwrap_profile(app)
    assert (prof.home_mode, prof.drives, prof.xdg_folders["Documents"]) == ("sandbox", "none", "rw")
    doc = policy.parse_file(policy_render.user_policy_path(app.app_id)).doc
    assert doc["extends"] == ["org.kde.kate", "strict-files"] and not doc.get("permissions")
    assert recommend.for_app(app).strict

    recommend.use(app, recommend.for_app(app))
    prof = bwrap.load_bwrap_profile(app)
    assert (prof.home_mode, prof.drives) == ("real_rw", "rw") and not recommend.for_app(app).strict
    assert policy.parse_file(policy_render.user_policy_path(app.app_id)).doc["extends"] == ["org.kde.kate"]


def test_recommend_cli(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_discover", lambda *a, **k: ([_app(), _app("x.y.Z", "z")], {}))
    assert cli.main(["recommend"]) == 0
    out = capsys.readouterr().out
    assert "org.kde.kate: Network, your files" in out and "x.y.Z" not in out
    assert cli.main(["recommend", "x.y.Z"]) == 1
    assert cli.main(["recommend", "--use"]) == 64
    assert cli.main(["recommend", "org.kde.kate", "--use"]) == 0
    capsys.readouterr()
    cli.main(["recommend", "org.kde.kate"])
    assert "(in use)" in capsys.readouterr().out


# --- the generator ---------------------------------------------------------------------------------
def test_generator_maps_and_drops(tool):
    doc = tool.recommend(
        "org.example.App",
        "[Application]\ncommand=example\n[Context]\nshared=network;ipc;\nsockets=wayland;x11;pulseaudio;ssh-auth;\n"
        "devices=all;\nfilesystems=home;/media:ro;xdg-run/gvfs;~/.ssh;\n"
        "[Session Bus Policy]\norg.freedesktop.Flatpak=talk\norg.freedesktop.secrets=talk\norg.example.Extra=own\n",
    )
    perms = doc["permissions"]
    assert perms["network"] == "allow" and perms["audio"] == "allow" and perms["files"]["home"] == "allow"
    assert not {"display", "usb", "camera", "system-bus"} & set(perms)
    assert "keys" not in perms["files"] and perms["files"]["drives"] == "rw"
    assert "org.freedesktop.secrets" in perms["session-bus"]["talk"]
    assert "org.freedesktop.Flatpak" not in perms["session-bus"]["talk"]
    assert "org.example.Extra" in perms["session-bus"]["own"] and "example" in doc["for"]


# --- files through the document portal ---------------------------------------------------------------
@pytest.mark.parametrize(
    ("app_id", "expected"),
    [
        ("org.kde.kate", "org.kde.kate"),
        ("gimp", "org.blocker.native.gimp"),
        ("brave-x.y", "org.blocker.native.brave_x_y"),
        ("7zip", "org.blocker.native._7zip"),
        ("a/../b", "org.blocker.native.a____b"),
    ],
)
def test_portal_app_id(app_id, expected):
    assert portal_files.portal_app_id(app_id) == expected


def test_only_files_the_sandbox_cannot_see_are_handed_over(tmp_path, monkeypatch):
    hidden, shown = tmp_path / "a b.txt", tmp_path / "shared"
    hidden.write_text("x")
    shown.mkdir()
    (shown / "c.txt").write_text("x")
    asked = []

    def export(path, app_id):
        asked.append(path)
        return Path("/run/user/1/doc/abc") / path.name

    monkeypatch.setattr(portal_files, "export_file", export)
    prof = BwrapProfile(app_id="a.b.C", home_mode="tmpfs", xdg_folders={})
    prof.extra_binds = [bwrap.BwrapExtraBind(host_path=str(shown), sandbox_path="", mode="ro")]
    args = ["--new", "https://x.example/a", hidden.as_uri(), str(shown / "c.txt"), str(tmp_path / "none"), "/usr/bin"]
    out, warnings = portal_files.forward_files(args, prof)
    assert asked == [hidden] and warnings == []
    assert out == [*args[:2], "/run/user/1/doc/abc/a b.txt", *args[3:]]


def test_an_argument_that_is_no_file_name_is_passed_on(monkeypatch):
    monkeypatch.setattr(portal_files, "export_file", lambda *a: (_ for _ in ()).throw(AssertionError))
    prof = BwrapProfile(app_id="a.b.C", home_mode="allow")
    args = ["-c", "import os\n" + "x = 1\n" * 2000, "a\0b", "/proc/self/attr/apparmor/current"]
    assert portal_files.forward_files(args, prof) == (args, [])


def test_a_refused_file_is_a_warning(tmp_path, monkeypatch):
    f = tmp_path / "x.txt"
    f.write_text("x")
    monkeypatch.setattr(portal_files, "export_file", lambda *a: (_ for _ in ()).throw(RuntimeError("no portal")))
    out, warnings = portal_files.forward_files([str(f)], BwrapProfile(app_id="a.b.C", home_mode="tmpfs"))
    assert out == [str(f)] and "x.txt" in warnings[0]


def test_identity_is_the_proxys_and_is_cleaned_up(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    prof = BwrapProfile(app_id="gimp", share_net=False)
    ident = portal_files.PortalIdentity(prof)
    ident.started(42)
    assert json.loads((ident.dir / "bwrapinfo.json").read_text()) == {"child-pid": 42}
    assert "/.flatpak-info" in ident.proxy_prefix()
    info = portal_files.flatpak_info(prof, ident.instance)
    assert "name=org.blocker.native.gimp\n" in info and "shared=network" not in info
    ident.close()
    assert not ident.dir.exists()
    argv = bwrap.build_bwrap_argv(prof, ensure_dirs=False, documents_dir="/run/user/1/doc/by-app/x")
    i = argv.index("/run/user/1/doc/by-app/x")
    assert argv[i - 1] == "--bind" and argv[i + 1] == f"{tmp_path}/doc"
    assert "GTK_USE_PORTAL" in argv and "/.flatpak-info" not in argv


def test_two_sandboxes_of_one_app_get_different_process_ids(tmp_path, monkeypatch):
    """KDE apps register <ID>-<PID> on the bus and quit when the name is taken."""
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(sandbox_launch, "session_bus_reachable", lambda: True)
    monkeypatch.setattr(sandbox_launch, "dbus_proxy_available", lambda: True)
    proxy = SimpleNamespace(identity=None, socket_path="/x", a11y_path=None, close=lambda: None)
    monkeypatch.setattr(sandbox_launch, "_start_identified_proxy", lambda *a: proxy)
    prof = BwrapProfile(app_id="a.b.C", exec_cmd="/usr/bin/true", landlock_scope=False)
    with sandbox_launch.prepare_launch(prof) as one, sandbox_launch.prepare_launch(prof, ["x y"]) as two:
        assert one.argv[one.argv.index("--") + 1 :] == ["/usr/bin/true"]
        shell = two.argv[two.argv.index("--") + 1 :]
        assert shell[:2] == ["/bin/sh", "-c"] and shell[3:] == ["1", "/usr/bin/true", "x y"]
        out = subprocess.run([*shell[:3], "2", "sh", "-c", "echo $$ $PPID; exit 7"], capture_output=True, text=True)
        pid, parent = map(int, out.stdout.split())
        assert out.returncode == 7 and pid != parent
    with sandbox_launch.prepare_launch(prof) as again:
        assert "/bin/sh" not in again.argv
    args = sandbox_launch.dbus_proxy_args(prof)
    assert "--own=a.b.C-2" in args and f"--own=a.b.C-{sandbox_launch.MAX_INSTANCES + 3}" in args


def test_the_app_probes_through_the_runner(monkeypatch, capsys):
    """Confined by its own profile, the app can't start bwrap once Landlock is on; the runner can."""
    seen = {}

    def fake_run(cmd, **kw):
        monkeypatch.setattr(sys, "stdin", io.StringIO(kw["input"]))
        rc = bwrap_runner.main(cmd[1:])
        return subprocess.CompletedProcess(cmd, rc, capsys.readouterr().out, "")

    def observe(prof, *_):
        seen["prof"] = prof
        return dict(sandbox_probe.SAFE_VALUES)

    monkeypatch.setattr(sandbox_probe, "_confined", lambda: True)
    monkeypatch.setattr(sandbox_probe, "observe", observe)
    monkeypatch.setattr(bwrap, "_resolve_bwrap_exec_command", lambda: "runner")
    monkeypatch.setattr(sandbox_probe.subprocess, "run", fake_run)
    prof = BwrapProfile(app_id="a.b.C", home_mode="tmpfs", share_net=False, dbus_talk=["x.y.Z"])
    assert all(r.status in ("ok", "info") for r in sandbox_probe.run_probe(prof))
    assert seen["prof"] == prof
    profile = ROOT / "packaging" / "apparmor" / "blocker"
    if profile.exists():
        assert "/usr/bin/blocker-bwrap-exec ux," in profile.read_text()


def test_x11_apps_keep_abstract_sockets(monkeypatch):
    monkeypatch.setattr(landlock, "scope_supported", lambda: True)
    assert landlock.scope_preexec() is landlock.restrict_self
    assert landlock.scope_preexec(x11=True).args == (landlock.LANDLOCK_SCOPE_SIGNAL,)


def test_without_a_document_portal_the_proxy_is_a_plain_one(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    calls = []
    monkeypatch.setattr(sandbox_launch, "start_dbus_proxy", lambda p, identity=None: calls.append(identity))
    sandbox_launch._start_identified_proxy(BwrapProfile(app_id="a.b.C"), [])
    assert calls == [None]


def test_no_recommendation_that_clashes_with_an_apparmor_profile(tmp_path):
    prof = tmp_path / "gimp"
    prof.write_text("profile gimp /usr/bin/gimp {\n  include <abstractions/desktop>\n}\n")
    app = _app("gimp", "gimp-3.2")
    assert recommend.for_app(app) is not None
    app.matched_apparmor = [str(prof)]
    binary = tmp_path / "gimp-3.2"
    binary.write_bytes(b"\x7fELF libmpv.so")
    app.binary_path = str(binary)
    assert recommend.for_app(app) is not None  # not a GTK app
    binary.write_bytes(b"\x7fELF libgtk-3.so.0")
    assert recommend.for_app(app) is None
