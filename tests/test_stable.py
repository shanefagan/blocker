"""What 1.x promises to keep (docs/stable.md): files from older versions still work, and nothing that
other programs, scripts or policy files go by is renamed or removed."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from pathlib import Path

import pytest
import stable_surface

from blocker import app_needs, app_updates, cli, exits, plan, policy, policy_render, recommend
from blocker.backends import (
    autostart_intel,
    autostart_wrap,
    bwrap,
    desktop_apps,
    gone,
    history_db,
    inbound,
    launcher_exec,
    unused_apps,
)
from blocker.backends import networks as nw
from blocker.backends.risk import Reason, Risk
from blocker.models import AppArmorProfile, AppNetworkReport, DesktopApp, PrivilegedAction, SandboxGap

OLD = Path(__file__).parent / "data" / "old"
VERSIONS = sorted((p.name for p in OLD.iterdir()), key=lambda v: [int(n) for n in v.split(".")])
APP = "org.example.viewer"
EXEC = "cat --number %F"


# --- files from older versions ----------------------------------------------


@pytest.fixture(params=VERSIONS)
def old(request, tmp_path, monkeypatch, _isolated_policy_layers):
    """A home folder as that version left it: Viewer offline, with a home of its own, sandboxed on every
    start. /home/old, where it was, becomes the test's home folder."""
    home, source = tmp_path / "home", OLD / request.param

    def put(name: str, target: Path) -> None:
        if (source / name).exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text((source / name).read_text().replace("/home/old", str(home)))

    put("policy.yaml", policy.user_policy_dir() / f"{APP}.yaml")
    put("sandbox.json", bwrap.CONFIG_DIR / f"{APP}.json")
    put("menu.desktop", bwrap.USER_APPS_DIR / f"{APP}.desktop")
    put("login.desktop", autostart_intel.USER_AUTOSTART_DIR / f"{APP}.desktop")
    put("bundle.json", home / "bundle.json")
    system = tmp_path / "system"
    system.mkdir()
    (system / f"{APP}.desktop").write_text(f"[Desktop Entry]\nType=Application\nName=Viewer\nExec={EXEC}\n")
    monkeypatch.setattr(desktop_apps, "SYSTEM_APPS_DIRS", (system,))
    monkeypatch.setattr(desktop_apps, "USER_APPS_DIR", bwrap.USER_APPS_DIR)
    db = home / ".local/share/blocker/history.db"
    db.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db) as con:
        sql = (source / "history.sql").read_text().replace("/home/old", str(home))
        con.executescript(sql.replace("BEGIN TRANSACTION;", "BEGIN;"))
    policy_render._cache.update(sig=None, store=None)
    return request.param, home


def _app() -> DesktopApp:
    return DesktopApp(app_id=APP, desktop_filename=f"{APP}.desktop", desktop_path="", name="Viewer", exec_line=EXEC)


def test_permissions_you_set_then_still_hold(old):
    prof = bwrap.load_bwrap_profile(_app())
    assert prof.share_net is False and prof.home_mode == "sandbox"
    assert prof.audio_pipewire is False and prof.camera is False
    assert (prof.xdg_folders["Documents"], prof.xdg_folders["Downloads"]) == ("ro", "rw")
    assert prof.xdg_folders["Pictures"] == "none"
    assert "--unshare-net" in bwrap.build_bwrap_argv(prof)
    store = policy.load_store()
    assert store.errors == [] and store.resolve(APP, "cat").value("network") == "block"  # moved into a policy


def test_menu_and_login_entries_still_go_through_the_sandbox_and_can_be_put_back(old):
    version, _home = old
    menu, login = bwrap.USER_APPS_DIR / f"{APP}.desktop", autostart_intel.USER_AUTOSTART_DIR / f"{APP}.desktop"
    launcher_exec.upgrade_entries()
    keys = launcher_exec.main_keys(menu.read_text())
    assert launcher_exec.is_wrapped(menu.read_text()) and launcher_exec.app_of(keys["Exec"]) == APP
    assert keys["Exec"].startswith("/bin/sh -c ")  # and starts the app when Blocker is gone, however old it is
    if version != "0.3.0" and version != "0.14.0":  # those didn't do login entries yet
        assert autostart_wrap.wrapped_files(APP) == [login]
    autostart_wrap.unwrap_autostart(APP, record_history=False)
    assert bwrap.remove_desktop_override(menu.name, app_id=APP, record_history=False) and not menu.exists()
    assert launcher_exec.main_keys(login.read_text())["Exec"] == "cat --number --tray"


def test_the_history_opens_and_its_changes_can_be_undone(old):
    _version, home = old
    db = history_db.HistoryDB(home / ".local/share/blocker/history.db")
    changes = db.list_changes(limit=20)
    titles = [c.title for c in changes]
    assert any(t.startswith("Start ") and t.endswith(" in its sandbox") for t in titles) and len(changes) >= 3
    wrap = next(c for c in changes if c.title.startswith("Start "))
    ok, message = db.revert_change(wrap.id, force=True)
    assert ok, message
    assert not (bwrap.USER_APPS_DIR / f"{APP}.desktop").exists()
    assert db.list_changes(limit=1)[0].id > max(c.id for c in changes)  # and it goes on


def test_an_exported_bundle_can_be_brought_in(old, capsys):
    _version, home = old
    (bwrap.CONFIG_DIR / f"{APP}.json").unlink()
    (policy.user_policy_dir() / f"{APP}.yaml").unlink(missing_ok=True)
    policy_render._cache.update(sig=None, store=None)
    assert cli.main(["import-rules", str(home / "bundle.json")]) == 0
    assert APP in capsys.readouterr().out
    assert cli.main(["import-rules", str(home / "bundle.json"), "--yes"]) == 0  # (it asks for no system change)
    policy_render._cache.update(sig=None, store=None)
    assert bwrap.load_bwrap_profile(_app()).share_net is False


def test_every_word_a_policy_may_use_is_still_understood(tmp_path):
    words = json.loads(stable_surface.RECORD.read_text())["policy files"]["permissions"]
    for key, values in words.items():
        group, _, name = key.partition(".")
        for value in values:
            body = f"{{{name}: {value}}}" if name else value
            text = f"blocker: 1\napp: x\npermissions:\n  {group}: {body}\n"
            pf = policy.parse_text(text, tmp_path / "x.yaml")
            assert policy.flatten_permissions(pf.doc["permissions"], pf)[key][0] == value


# --- what others go by ------------------------------------------------------


@pytest.fixture
def machine(monkeypatch):
    """One app with something to say in every field, and one with nothing."""
    from blocker.backends import apparmor_lost, mac, netmon_client

    busy = DesktopApp(
        app_id=APP, desktop_filename=f"{APP}.desktop", desktop_path="", name="Viewer", exec_line=EXEC,
        is_bwrap_overridden=True, launcher_stale="cat --new %F", outside_sandbox=[SandboxGap(42, "a terminal", "x.scope")],
    )  # fmt: skip
    busy.net_report = AppNetworkReport(uses_network=True, listeners=[("tcp", "0.0.0.0", 22), ("tcp", "127.0.0.1", 9)])
    quiet = DesktopApp(app_id="b", desktop_filename="b.desktop", desktop_path="", name="B", exec_line="b")
    monkeypatch.setattr(cli, "_discover", lambda: ([busy, quiet], {}))
    monkeypatch.setattr(mac, "detect_mac_support", lambda: mac.MacSupport())
    monkeypatch.setattr(bwrap, "is_bwrap_available", lambda: True)
    apparmor_lost._save(apparmor_lost.Note(1.0, "7.1", ["apparmor=1"], 1, {APP: "Viewer"}))
    monkeypatch.setattr(apparmor_lost, "state", lambda running=None: apparmor_lost.OFF)
    today = time.strftime("%Y-%m-%d")
    monkeypatch.setattr(netmon_client, "daily_totals", lambda: {today: {"/usr/bin/cat": (10, 20)}})
    home = nw.TrustedNetwork("192.168.1.0/24", "aa:bb:cc:dd:ee:ff", "Home")
    view = nw.NetworkView(
        interfaces=[nw.Interface("eth0", ("192.168.1.2/24",), "192.168.1.1", "aa:bb:cc:dd:ee:ff"), nw.Interface("lo0")],
        trusted=[home],
    )
    monkeypatch.setattr(nw, "load_network_view", lambda: view)
    firewall = inbound.FirewallView(backend="none", networks=view)
    monkeypatch.setattr(inbound, "load_firewall_view", lambda: firewall)
    package = unused_apps.PackageMeta("viewer", "pacman", "1", 5, required_by=("viewer-data",))
    seen = unused_apps.UnusedGroup(
        "viewer", "Viewer", [busy], package, Risk("low", 1, [Reason(1, "x")]), 1.0, 1.0, ("Blocker",)
    )
    alone = unused_apps.UnusedGroup("b", "B", [quiet], None, Risk())
    report = unused_apps.UnusedReport([seen, alone], watched_since=1.0, sources_used=["Blocker"], leftovers=[seen])
    monkeypatch.setattr(unused_apps, "analyze_unused_apps", lambda *a, **k: report)
    item = plan.PlanItem("kernel", APP, "Add a rule", "policy", actions=[PrivilegedAction("write_file", "x", "/y")])
    monkeypatch.setattr(plan, "build_plan", lambda *a, **k: plan.Plan([item], ["a note"]))
    history_db.HistoryDB().record_bwrap_change(
        app_id=APP, title="x", profile_file=Path("/x"), existed_before=False, before_profile_json="",
        after_profile_json="{}",
    )  # fmt: skip
    policy.write_user_policy(APP, {})
    monkeypatch.setattr(app_updates, "note", lambda apps: None)
    monkeypatch.setattr(app_updates, "_load", lambda: {APP: [["1", 1.0], ["2", time.time() + 9]]})
    app_updates.note_worked(APP)
    profile = AppArmorProfile("old", "/etc/apparmor.d/old", "old", "/usr/bin/old")
    port = gone.Port("6881/tcp", PrivilegedAction("ufw_cmd", "x"))
    left = gone.Gone("old", "Old", [Path("/old.desktop")], True, [port], profile, Path("/homes/old"), 5)
    monkeypatch.setattr(gone, "find", lambda *a: [left, gone.Gone("older", "Older", permissions=True)])
    found = app_needs.Needs({"network": "libcurl"}, package="viewer", version="1")
    monkeypatch.setattr(recommend, "needs", lambda app: found if app is busy else app_needs.Needs(against="x"))


BY_NAME = ("days", "days{}", "coverage.outside_sandbox", "coverage.stale_launchers", "outside_sandbox", "stale_launchers",
           "plan.by_layer", "policy.files", "[].found", "[].permissions", "[].wants")  # fmt: skip
JSON_COMMANDS = {
    "status": [["status"]],
    "plan": [["plan"]],
    "coverage": [["coverage"]],
    "permissions": [["permissions", APP], ["permissions", "b"]],
    "risk": [["risk"]],
    "unused": [["unused", "1"], ["unused", "never"]],
    "traffic": [["traffic"]],
    "networks": [["networks"]],
    "recommend": [["recommend", APP], ["recommend", "b"]],
    "gone": [["gone"]],
}


@pytest.mark.skipif(not stable_surface.POLKIT.is_file(), reason="not in this source tree")
def test_nothing_others_go_by_is_gone(machine, capsys):
    shapes = {}
    for name, calls in JSON_COMMANDS.items():
        seen = []
        for call in calls:
            assert cli.main([*call, "--json"]) in (exits.OK, exits.CHANGES, exits.PROBLEMS, 1)
            seen.append(stable_surface.shape(json.loads(capsys.readouterr().out), "", BY_NAME))
        shapes[name] = stable_surface.merged(*seen)
    shapes["plan"] = {k: v for k, v in shapes["plan"].items() if not k.startswith("items[].actions[]")}  # its own
    now = json.loads(json.dumps(stable_surface.without_json() | {"JSON": shapes}))
    record = stable_surface.RECORD
    recorded = json.loads(record.read_text()) if record.exists() else {}
    gone = stable_surface.missing(recorded, now)
    assert not gone, "1.x promises to keep these (docs/stable.md):\n" + "\n".join(gone)
    if os.environ.get("BLOCKER_RECORD_STABLE"):
        record.write_text(json.dumps(now, indent=1, ensure_ascii=False) + "\n")
        return
    new = stable_surface.missing(now, recorded)
    assert not new, "New here. Is it meant to stay? Then `just record-stable`:\n" + "\n".join(new)


def test_every_command_with_json_is_recorded():
    recorded = json.loads(stable_surface.RECORD.read_text())
    with_json = {n for n, c in recorded["commands"].items() if "--json" in c["options"]}
    assert with_json == set(recorded["JSON"])


def test_wrong_use_is_not_mistaken_for_waiting_changes():
    for argv in (["plan", "--bogus"], ["nonsense"], ["risk", "a", "b"]):
        with pytest.raises(SystemExit) as stop:
            cli.main(argv)
        assert stop.value.code == exits.USAGE


def test_the_page_about_it_names_everything(machine):
    page = Path(__file__).parent.parent / "docs" / "stable.md"
    if not page.exists():
        pytest.skip("docs/ isn't in this source tree")
    text = page.read_text()
    for code in stable_surface.exit_codes().values():
        assert re.search(rf"^\| {code} \|", text, re.M), code
    for name in ("com.performativenonsense.Blocker1", "--json", "blocker: 1", "history.db"):
        assert name in text
