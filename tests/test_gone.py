"""An app is removed: what is left of it, what that still does, and taking it away."""

from __future__ import annotations

import json

import pytest

from blocker import bwrap_runner, cli, policy_render, review
from blocker.backends import apparmor, autostart_intel, bwrap, desktop_apps, gone
from blocker.backends.history_db import HistoryDB
from blocker.backends.inbound import FirewallView
from blocker.backends.polkit import ChangeQueue
from blocker.backends.ufw import parse_tuple_line
from blocker.models import BwrapProfile, DesktopApp, ProfileOrigin, UfwState

APP = "org.example.Weird"


@pytest.fixture
def weird(tmp_path, monkeypatch):
    """An app with a menu entry of the system's, in its sandbox. Returns what removes it."""
    system, bin_dir = tmp_path / "system", tmp_path / "bin"
    system.mkdir()
    bin_dir.mkdir()
    monkeypatch.setattr(desktop_apps, "SYSTEM_APPS_DIRS", (system,))
    monkeypatch.setattr(desktop_apps, "USER_APPS_DIR", bwrap.USER_APPS_DIR)
    monkeypatch.setattr(bwrap, "_refresh_desktop_db", lambda: None)
    program, entry = bin_dir / "weird", system / f"{APP}.desktop"
    program.write_text("#!/bin/sh\n")
    program.chmod(0o755)
    entry.write_text(f"[Desktop Entry]\nType=Application\nName=Weird\nExec={program} %U\n")
    app = DesktopApp(APP, entry.name, str(entry), "Weird", exec_line=f"{program} %U", binary_path=str(program))
    bwrap.install_desktop_override(app, BwrapProfile(APP, "Weird", f"{program} %U", entry.name), record_history=False)

    def remove() -> None:
        program.unlink()
        entry.unlink()

    return remove


def _view(*comments: str, port: str = "6881") -> FirewallView:
    rules = []
    for i, comment in enumerate(comments):
        line = f"### tuple ### allow tcp {port} 0.0.0.0/0 any 0.0.0.0/0 in comment={comment.encode().hex()}"
        rules.append(parse_tuple_line(line, i + 1, ipv6=False))
    return FirewallView("ufw", UfwState(rules=rules))


def _profile(path, attachment: str, origin=ProfileOrigin.BLOCKER):
    path.write_text(f"abi <abi/4.0>,\ninclude <tunables/global>\nprofile {path.name} {attachment} {{\n}}\n")
    prof = apparmor.parse_profile_file(path)
    prof.origin = origin
    return prof


def test_an_app_that_is_there_has_nothing_left(weird):
    assert gone.find([], _view(f"blocker {APP}")) == []


def test_a_removed_app_leaves_rules_that_do_nothing(weird):
    weird()
    (left,) = gone.find()
    assert (left.app_id, left.name, left.permissions, left.matters) == (APP, "Weird", True, False)
    assert [p.name for p in left.entries] == [f"{APP}.desktop"]
    assert left.parts == ["its permissions", "its menu entry"]
    assert left.actions == []  # nothing for an administrator


def test_a_port_that_was_opened_for_it_stays_open(weird):
    weird()
    (left,) = gone.find([], _view(f"blocker {APP}", "blocker org.example.other", "mine"))[:1]
    assert left.matters and left.parts[0] == "port 6881/tcp is open for it"
    (action,) = left.actions
    assert action.kind == "ufw_cmd" and action.argv[:4] == ["ufw", "--force", "delete", "allow"]
    assert "6881" in action.argv
    # nobody else's rule counts, and none that another app needs as well
    assert "mine" not in {g.app_id for g in gone.find([], _view("mine"))}
    policy_render.user_policy_path("sh").write_text("blocker: 1\napp: sh\npermissions:\n  inbound: [6881-6889, 6881]\n")
    (left,) = gone.find([], _view(f"blocker {APP}"))
    assert not left.ports


def test_a_profile_that_blocker_wrote_waits_for_the_next_program_there(weird, tmp_path):
    weird()
    aa = tmp_path / "apparmor.d"
    aa.mkdir()
    dead = _profile(aa / "weird", str(tmp_path / "bin" / "weird"))
    others = [
        _profile(aa / "sh", "/bin/sh"),  # its program is there
        _profile(aa / "nothing", "/usr/bin/blocker-test-nothing", ProfileOrigin.APPARMOR_D),  # not Blocker's
        _profile(aa / "glob", "/{,usr/}bin/blocker-test-nothing"),  # may be anywhere
    ]
    (left,) = gone.find([dead, *others])
    assert left.profile is dead and left.matters
    assert [a.kind for a in left.actions] == ["unload_apparmor", "delete_file"]
    # one that has no other rules
    alone = _profile(aa / "alone", "/usr/bin/blocker-test-alone")
    assert [g.app_id for g in gone.find([alone])] == ["blocker-test-alone", APP]


def test_files_in_its_separate_home_stay(weird, capsys, monkeypatch):
    home = bwrap.SANDBOX_HOMES_DIR / APP
    home.mkdir(parents=True)
    (home / "notes.txt").write_text("mine" * 5000)
    weird()
    (left,) = gone.find()
    assert left.home == home and "its separate home has" in " ".join(left.parts)
    monkeypatch.setattr(apparmor, "load_all_profiles", list)
    assert cli.main(["gone", "--yes", APP]) == 0
    out = capsys.readouterr().out
    assert str(home) in out and (home / "notes.txt").exists()


def test_what_is_on_a_drive_that_isnt_here_isnt_gone(tmp_path, monkeypatch):
    monkeypatch.setattr(gone, "DRIVES", (str(tmp_path / "media"),))
    (tmp_path / "media").mkdir()
    program = str(tmp_path / "media" / "disk" / "apps" / "x")
    assert gone._runs(program)
    (tmp_path / "media" / "disk").mkdir()
    assert not gone._runs(program)  # the drive is here, and it isn't on it

    def closed(self, **_kw):
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(gone.Path, "stat", closed)
    assert gone._runs("/srv/private/x")  # Blocker's own profile may not let it look


def test_taking_it_away_and_back(weird, tmp_path):
    entry = bwrap.USER_APPS_DIR / f"{APP}.desktop"
    login = autostart_intel.USER_AUTOSTART_DIR / "weird-login.desktop"
    login.parent.mkdir(parents=True)
    login.write_text(entry.read_text().replace("X-Blocker-Copy", "X-Blocker-Autostart-Copy"))
    before, db = entry.read_text(), HistoryDB(tmp_path / "h.db")
    weird()
    (left,) = gone.find()
    assert len(left.entries) == 2
    ok, message = gone.apply([left], db)
    assert ok and message.startswith("Done")
    assert not entry.exists() and not login.exists() and not policy_render.user_policy_path(APP).exists()
    assert gone.find() == []
    for change in db.list_changes(limit=5):
        assert db.revert_change(change.id)[0]
    assert entry.read_text() == before and login.exists() and policy_render.user_policy_path(APP).exists()


def test_review_asks_only_about_what_still_counts(weird, monkeypatch, tmp_path):
    weird()
    facts = review.Facts([], {}, {}, {}, None)  # type: ignore[arg-type]
    facts.gone = gone.find()
    assert review._gone_card(facts) is None
    facts.gone = gone.find([], _view(f"blocker {APP}"))
    card = review._gone_card(facts)
    assert card is not None and card.chosen and card.needs_password
    assert "stays open" in card.why[0] and card.summary == "Take away what is left of Weird"
    assert [a.kind for a in review.root_actions([card])] == ["ufw_cmd"]

    queue = ChangeQueue(HistoryDB(tmp_path / "h.db"))
    monkeypatch.setattr(queue, "execute_pkexec_actions", lambda actions: (True, "", [], []))
    monkeypatch.setattr(review.planning, "verify_loaded", lambda result: [])
    assert review.apply([card], facts, queue).ok
    assert not (bwrap.USER_APPS_DIR / f"{APP}.desktop").exists()


def test_the_command(weird, capsys, monkeypatch):
    monkeypatch.setattr(apparmor, "load_all_profiles", list)
    assert cli.main(["gone"]) == 0
    assert capsys.readouterr().out == "Nothing is left of apps that you removed.\n"
    assert cli.main(["gone", APP]) == 1  # it is installed
    assert "still installed" in capsys.readouterr().err
    weird()
    assert cli.main(["gone"]) == 0
    out = capsys.readouterr().out
    assert f"Weird ({APP}): its permissions · its menu entry" in out and "None of it does anything" in out
    assert cli.main(["gone", "--json"]) == 0
    (row,) = json.loads(capsys.readouterr().out)
    assert (row["app_id"], row["permissions"], row["ports"], row["matters"]) == (APP, True, [], False)
    assert (bwrap.USER_APPS_DIR / f"{APP}.desktop").exists()  # only looked at


def test_starting_it_says_that_it_is_gone(weird, monkeypatch):
    """Its sandbox isn't to blame, and so isn't your last change to it."""
    said: list[str] = []
    monkeypatch.setenv("DISPLAY", ":99")
    monkeypatch.setattr(bwrap_runner, "notify", lambda title, text="", *_: said.append(f"{title}. {text}"))
    monkeypatch.setattr(bwrap_runner, "_runs_well", lambda app_id: None)
    blamed = []
    monkeypatch.setattr(bwrap_runner.HistoryDB, "record_incident", lambda self, **kw: blamed.append(kw["subject"]))
    profile = bwrap.load_bwrap_profile_by_id(APP)
    bwrap_runner._note_end(profile, 1, 0.1)
    assert (said, blamed) == ([], [APP])  # it is there, and closes with an error
    weird()
    bwrap_runner._note_end(profile, 1, 0.1)
    assert blamed == [APP]
    assert said == [f"Weird isn't installed any more. To take its menu entry away too: blockerctl gone --yes {APP}"]
