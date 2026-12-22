"""`blockerctl undo-all`: everything Blocker has in effect, found and put back."""

import json

import pytest

from blocker import cli, undo_all
from blocker.backends import apparmor, audit_log, autostart_intel, bwrap, desktop_apps, history_db, netmon_client
from blocker.backends import launcher_exec as le
from blocker.backends.privileged_client import HelperResult
from blocker.helper import selinux_module

RUNNER = "/usr/bin/blocker-bwrap-exec"
KATE = "[Desktop Entry]\nName=Kate\nExec=kate %U\n"
LOCAL = """  # mine
  /srv/data/ r,

# BEGIN BLOCKER MANAGED
# @blocker:deny_network=true
deny network,
# END BLOCKER MANAGED
"""


@pytest.fixture
def system(tmp_path, monkeypatch):
    """A system with one of each: launchers, a login entry, AppArmor and SELinux changes, both services."""
    dirs = {n: tmp_path / n for n in ("menu", "sys", "login", "apparmor.d", "selinux")}
    for d in dirs.values():
        d.mkdir()
    (dirs["apparmor.d"] / "local").mkdir()
    monkeypatch.setattr(bwrap, "USER_APPS_DIR", dirs["menu"])
    monkeypatch.setattr(bwrap, "_refresh_desktop_db", lambda: None)
    monkeypatch.setattr(desktop_apps, "SYSTEM_APPS_DIRS", (dirs["sys"],))
    monkeypatch.setattr(autostart_intel, "USER_AUTOSTART_DIR", dirs["login"])
    monkeypatch.setattr(selinux_module, "STORE", dirs["selinux"])
    monkeypatch.setattr(netmon_client, "running", lambda: True)
    monkeypatch.setattr(audit_log, "AUDIT_TMPFILES", tmp_path / "audit.conf")
    (tmp_path / "audit.conf").touch()

    (dirs["sys"] / "org.kde.kate.desktop").write_text(KATE)
    (dirs["menu"] / "org.kde.kate.desktop").write_text(
        le.wrap_entry(KATE, RUNNER, "org.kde.kate", "kate %U", copy=True)
    )
    (dirs["menu"] / "mine.desktop").write_text(le.wrap_entry(KATE, RUNNER, "mine", "kate %U", copy=False))
    (dirs["menu"] / "other.desktop").write_text(KATE)
    line = le.wrapped(RUNNER, "tray", "/opt/tray --silent", ["--silent"], files=False)
    (dirs["login"] / "tray.desktop").write_text(
        f"[Desktop Entry]\nExec={line}\nX-Blocker-Bwrap=true\nX-Blocker-Orig-Exec=/opt/tray --silent\n"
    )
    root = dirs["apparmor.d"]
    (root / "foo").write_text("profile foo /usr/bin/foo {\n  include if exists <local/foo>\n}\n")
    (root / "local" / "foo").write_text(LOCAL)
    (root / "bar").write_text(apparmor.build_confined_desktop_profile("bar", "/usr/bin/bar"))
    (root / "untouched").write_text("profile untouched /usr/bin/u {\n}\n")
    monkeypatch.setattr(apparmor, "LOCAL_DIR", root / "local")
    monkeypatch.setattr(apparmor, "APPARMOR_DIR", root)
    load = apparmor.load_all_profiles
    monkeypatch.setattr(apparmor, "load_all_profiles", lambda: load(root))
    program = {"path": "/usr/bin/fetch", "label": "bin_t"}
    state = {"mode": "enforce", "limits": ["network"], "programs": [program]}
    name = selinux_module.module_name("/usr/bin/fetch")
    (dirs["selinux"] / f"{name}.json").write_text(json.dumps(state))
    return dirs


@pytest.fixture
def helper(monkeypatch):
    """The root helper, answering `answers` in turn and keeping what it was asked."""
    from blocker.backends import polkit

    asked, answers = [], []

    def run(payload, *, timeout=180):
        asked.append(payload["actions"])
        return answers.pop(0) if answers else HelperResult(True, "ok", txid="t1")

    monkeypatch.setattr(polkit, "run_helper", run)
    return asked, answers


def test_it_finds_one_of_everything_and_nothing_else(system):
    undo = undo_all.find()
    assert sorted(undo.launchers.values()) == ["mine", "org.kde.kate"]
    assert undo.autostart == {system["login"] / "tray.desktop": "tray"}
    assert (undo.profiles, undo.rules, undo.selinux) == (["bar"], ["foo"], ["fetch"])
    kinds = [a.kind for a in undo.actions]
    assert kinds == [
        "write_file",
        "unload_apparmor",
        "delete_file",
        "reload_apparmor",
        "selinux_confine",
        "network_monitor",
        "audit_log_group",
    ]
    local = undo.actions[0]
    assert "/srv/data/ r," in local.new_content and "BLOCKER" not in local.new_content  # the user's own rules stay
    text = "\n".join(undo.lines())
    for word in ("mine, org.kde.kate", "tray", "bar", "foo", "fetch", "monitor", "auditd"):
        assert word in text
    assert "untouched" not in text and "other" not in text


def test_put_back_and_put_back_again(system, helper, capsys):
    asked, _ = helper
    assert cli.main(["undo-all", "--yes"]) == 0
    assert not (system["menu"] / "org.kde.kate.desktop").exists()  # Blocker's copy
    assert (system["menu"] / "mine.desktop").read_text() == KATE  # the user's own
    assert le.main_keys((system["login"] / "tray.desktop").read_text())["Exec"] == "/opt/tray --silent"
    assert len(asked) == 1  # one question for the administrator

    # every step is in the history, and undoing the system's part turns all of it on again
    db = history_db.HistoryDB()
    change = next(c for c in db.list_changes(limit=10) if c.txid)
    back = {a.kind: a for a in db.build_rollback_privileged_actions(change)}
    assert back["network_monitor"].enabled
    assert back["selinux_confine"].argv[:2] == ["enforce", "network"]
    assert "Done" in capsys.readouterr().out


def test_policies_stay_for_apply(system, helper, _isolated_policy_layers):
    from blocker import policy

    policy.write_user_policy("mine", {}, sandbox="every-launch")
    cli.main(["undo-all", "--yes"])
    assert "every-launch" in (policy.user_policy_dir() / "mine.yaml").read_text()


def test_it_asks_first_and_says_when_the_system_part_fails(system, helper, capsys, monkeypatch):
    asked, answers = helper
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    assert cli.main(["undo-all"]) == 2
    assert not asked and le.is_wrapped((system["menu"] / "mine.desktop").read_text())

    answers.append(HelperResult(False, "Authentication was dismissed.", cancelled=True))
    assert cli.main(["undo-all", "--yes"]) == 1
    err = capsys.readouterr().err
    assert "Authentication was dismissed." in err and "entries are back" in err


def test_nothing_to_do(system, helper, capsys, monkeypatch):
    monkeypatch.setattr(undo_all, "find", undo_all.UndoAll)
    assert cli.main(["undo-all"]) == 0
    assert "Nothing of Blocker's" in capsys.readouterr().out


def test_removing_the_package_takes_the_selinux_limits_away(system, monkeypatch):
    ran = []
    monkeypatch.setattr(selinux_module, "_tool", lambda name: name)
    monkeypatch.setattr(selinux_module, "_run", lambda argv, timeout=60: (ran.append(argv), (True, ""))[1])
    monkeypatch.setattr(selinux_module, "relabel", lambda programs: (ran.append(["relabel", *programs]), (True, ""))[1])
    assert selinux_module.remove_all() == []
    assert ran[0][:4] == ["semodule", "-X", "400", "-r"] and ran[1] == ["relabel", "/usr/bin/fetch"]
    assert not list(system["selinux"].iterdir())
    assert selinux_module.remove_all() == []  # again: nothing left
