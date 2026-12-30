"""What went wrong after a change: said in words, over once it is over, and the limit that is the reason."""

from __future__ import annotations

import dataclasses
import json
import os
import re
import subprocess
import sys
import time

import pytest

from blocker import bwrap_runner, problems, review
from blocker.backends import sandbox_try
from blocker.backends.history_db import HistoryDB
from blocker.backends.sandbox_launch import run_sandboxed
from blocker.backends.sandbox_try import Start
from blocker.models import BwrapProfile, DesktopApp, SandboxGap

APP = "org.kde.ktorrent"
OLD = "Sandboxed launch exited in 0.17s with status 134; see journalctl --user -u app-blocker-org.kde.ktorrent-d6.scope"


def _app(**changes) -> DesktopApp:
    return DesktopApp(
        APP, f"{APP}.desktop", "", "KTorrent", binary_name="ktorrent", is_bwrap_overridden=True, **changes
    )


@pytest.fixture
def db(tmp_path):
    db = HistoryDB()
    db.record_bwrap_change(
        app_id=APP, title="Enabled sandboxed .desktop launcher for KTorrent", profile_file=tmp_path / "x",
        existed_before=False, before_profile_json="", after_profile_json="{}",
    )  # fmt: skip
    return db


def _problem(db, apps=()):
    return next(iter(problems.open_problems(db.list_changes(), list(apps))), None)


# --- in words -----------------------------------------------------------------
@pytest.mark.parametrize(
    ("status", "words"),
    [(134, "it crashed"), (-11, "it crashed"), (1, "it gave up with an error"), (255, "it gave up with an error"),
     (127, "it couldn't be started"), (143, "it was ended")],
)  # fmt: skip
def test_how_it_ended(status, words):
    assert problems.how_it_ended(status) == words


def test_a_crash_is_said_so_that_it_helps(db):
    db.record_incident(problems.CLOSED, APP, OLD)
    p = _problem(db, [_app()])
    assert p.title == "KTorrent closed right after it started"
    assert re.fullmatch(r"In its sandbox, today at \d\d:\d\d: it crashed\.", p.detail)
    assert _problem(db).title.startswith(APP)  # no longer installed
    assert db.list_changes()[0].title == "Start KTorrent in its sandbox"
    db.record_incident(problems.CLOSED, APP, OLD)  # the same again is another time
    assert _problem(db, [_app()]).detail.endswith("That happened 2 times.")


def test_other_problems_have_words_too(db):
    (rec,) = db.list_changes()
    msg = "AppArmor DENIED open on /mnt/films for profile 'ktorrent'"
    for source, detail, title, text in (
        (problems.DENIED, msg, "AppArmor denied KTorrent something after this change", "It tried to open /mnt/films."),
        (
            problems.BROKEN,
            "Profile x fails apparmor_parser validation: syntax error",
            "can't be loaded",
            "syntax error",
        ),
        (problems.MARKED, "no sound", "You marked this change as a problem", "no sound"),
    ):
        db.record_incident(source, APP, detail, change_id=rec.id)
        p = _problem(db, [_app()])
        assert title in p.title and text in p.detail
        db.settle(change_id=rec.id)
        assert _problem(db) is None
    db.record_incident(problems.DENIED, APP, msg, change_id=rec.id)  # the same line of the log, read again
    assert _problem(db) is None


def test_days():
    now = time.mktime((2026, 12, 24, 0, 30, 0, 0, 0, -1))
    assert problems.ago(now - 60, now) == "today at 00:29"
    assert problems.ago(now - 3600, now) == "yesterday"
    assert problems.ago(now - 86400 - 3600, now) == "2 days ago"


# --- over ---------------------------------------------------------------------
def test_an_app_that_runs_now_has_no_problem(db):
    db.record_incident(problems.CLOSED, APP, OLD)
    now = time.time()
    app = _app(running_pids=[(5, "ktorrent")])
    for started in (now - 60, now + 1, 0.0):  # before it failed, a moment ago, unknown
        problems.settle_running(db, [app], lambda _pid, t=started: t)
        assert _problem(db) is not None
    with db._connect() as conn:
        conn.execute("UPDATE incidents SET detected_at = ?", (now - 3600,))
    app.outside_sandbox = [SandboxGap(5, "a terminal", "")]
    problems.settle_running(db, [app], lambda _pid: now - 60)
    assert _problem(db) is not None  # outside its sandbox says nothing
    app.outside_sandbox = []
    problems.settle_running(db, [app], lambda _pid: now - 60)
    (rec,) = db.list_changes()
    assert _problem(db) is None and rec.status == "applied" and rec.problem_reason == "" and rec.incidents[0].resolved


def test_when_a_process_started():
    assert abs(problems._started(os.getpid()) - time.time()) < 3600 and problems._started(2**22 + 5) == 0


def test_only_what_is_over_is_taken_back(db):
    (rec,) = db.list_changes()
    db.mark_change_problematic(rec.id, "no sound")
    db.record_incident(problems.CLOSED, APP, OLD)
    assert db.settle(problems.CLOSED, subject=APP)
    assert _problem(db).source == problems.MARKED and db.list_changes()[0].problem_reason == "no sound"
    assert db.settle(subject=APP) and not db.settle(subject=APP)


@pytest.fixture
def run(db, monkeypatch):
    """Start the app through the launcher; what it does is given."""
    profile = BwrapProfile(app_id=APP, app_name="KTorrent", exec_cmd="ktorrent")
    monkeypatch.setattr(bwrap_runner, "load_bwrap_profile_by_id", lambda _id: profile)
    monkeypatch.setattr(bwrap_runner.launcher_exec, "upgrade_entries", lambda: None)
    monkeypatch.setattr(bwrap_runner, "notify", lambda *a: None)
    monkeypatch.setattr(bwrap_runner.gone, "is_there", lambda *a: True)
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-7")

    def go(does) -> int:
        """`does` gets what is called once the app has run for a while."""
        monkeypatch.setattr(bwrap_runner, "run_sandboxed", lambda *a, lasts, **k: does(lasts[1]))
        return bwrap_runner.main(["--app-id", APP, "--"])

    return go


def test_the_launcher_marks_and_takes_back(db, run):
    assert run(lambda _up: 134) == 134
    assert _problem(db, [_app()]).source == problems.CLOSED
    assert run(lambda _up: 0) == 0 and _problem(db) is None
    run(lambda _up: 1)
    over = []
    run(lambda up: up() or over.append(_problem(db)) or 0)  # while it still runs
    assert over == [None]


def test_an_app_that_lasts(sandbox):
    prof = BwrapProfile(app_id="x", exec_cmd="/bin/sh -c 'sleep 0.6; exit 3'", dbus_session=False, wayland=False)
    up = []
    assert run_sandboxed(prof, lasts=(0.2, lambda: up.append(1))) == 3 and up == [1]
    assert run_sandboxed(prof, lasts=(9.0, lambda: up.append(2))) == 3 and up == [1]


@pytest.mark.parametrize("status", [143, 137, -15])
def test_ending_an_app_is_no_problem(db, run, status):
    run(lambda _up: status)
    assert _problem(db) is None


def test_without_a_screen_the_sandbox_is_not_to_blame(db, run, monkeypatch):
    monkeypatch.delenv("WAYLAND_DISPLAY")
    run(lambda _up: 134)
    assert _problem(db) is None


# --- why ----------------------------------------------------------------------
def _needs(*needs):
    """An app that starts when its profile has all of this."""
    starts = []

    def start(profile):
        starts.append(profile)
        ok = all(getattr(profile, k) == v for k, v in needs)
        return Start(ok, None if ok else 134, "" if ok else "no such thing")

    return start, starts


TIGHT = BwrapProfile(app_id=APP, exec_cmd="ktorrent", gpu_dri=False, network_isolation="pasta")


def test_the_one_limit_that_is_the_reason():
    start, starts = _needs(("gpu_dri", True))
    told = []
    found = problems.find_reason(TIGHT, start, lambda *a: told.append(a))
    assert found.kind == "found" and [s.text for s in found.steps] == ["use the graphics card"]
    assert found.said == "no such thing" and found.profile(TIGHT) == dataclasses.replace(TIGHT, gpu_dri=True)
    assert starts[0] == TIGHT and [t[0] for t in told] == [1, 2, 3] and all(a <= b for a, b in told)


def test_two_limits_together_and_no_more():
    start, _starts = _needs(("gpu_dri", True), ("x11", True))
    found = problems.find_reason(TIGHT, start)
    assert found.profile(TIGHT) == dataclasses.replace(TIGHT, gpu_dri=True, x11=True)


def test_when_the_sandbox_is_not_the_reason():
    assert problems.find_reason(TIGHT, _needs()[0]).kind == "fine"
    found = problems.find_reason(TIGHT, lambda p: Start(False, 1, "licence expired"))
    assert found.kind == "elsewhere" and found.said == "licence expired" and not found.steps
    assert problems.find_reason(TIGHT, _needs(("x11", True))[0], stop=lambda: True).kind == "stopped"


def test_what_is_never_offered():
    everything = problems.Finding("found", problems.steps(TIGHT)).profile(TIGHT)
    assert everything.hide_ssh_gpg and everything.hide_private and not everything.dbus_unfiltered
    assert everything.scrub_secrets and everything.protect_startup and not everything.wayland_control
    assert everything.unshare_pid and everything.die_with_parent
    assert problems.steps(everything) == []  # nothing is left to lift


def test_in_real_sandboxes(sandbox, tmp_path, monkeypatch):
    def prof(script, **changes):
        words = f"/bin/sh -c '{script}'"
        return BwrapProfile(app_id="x", exec_cmd=words, dbus_session=False, wayland=False, **changes)

    begin = time.monotonic()
    assert sandbox_try.start_here(prof('trap "" TERM; echo up; while :; do sleep 0.2; done'), 0.5) == Start(
        True, None, "up"
    )
    assert time.monotonic() - begin < 12  # it didn't want to end
    assert sandbox_try.start_here(prof("echo no screen >&2; kill -ABRT $$"), 5) == Start(False, 134, "no screen")
    assert sandbox_try.start_here(prof("exit 0"), 5).up
    fussy = prof('test "$NEEDED" = 1 || exit 1; sleep 9', clear_env=True)
    monkeypatch.setenv("NEEDED", "1")
    found = problems.find_reason(fussy, lambda p: sandbox_try.start_here(p, 0.5))
    assert [s.text for s in found.steps] == ["see environment variables"]


def test_the_window_has_the_launcher_do_it(sandbox, monkeypatch):
    from blocker.backends import bwrap, sandbox_probe

    monkeypatch.setattr(sandbox_probe, "_confined", lambda: True)
    monkeypatch.setattr(bwrap, "_resolve_bwrap_exec_command", lambda: "blocker-bwrap-exec")
    asked = []

    def through(cmd, **kwargs):
        asked.append(cmd)
        return _run([sys.executable, "-m", "blocker.bwrap_runner", *cmd[1:]], **kwargs)

    _run = subprocess.run
    monkeypatch.setattr(sandbox_try.subprocess, "run", through)
    profile = BwrapProfile(app_id="x", exec_cmd="/bin/sh -c 'echo no; exit 3'", dbus_session=False, wayland=False)
    assert sandbox_try.start(profile, 5) == Start(False, 3, "no") and asked == [["blocker-bwrap-exec", "--try"]]
    with pytest.raises(RuntimeError):
        monkeypatch.setattr(sandbox_try.json, "dumps", lambda _x: "{}")
        sandbox_try.start(profile, 5)
    assert json


# --- Review and the window ----------------------------------------------------
def test_there_is_a_card_for_it(db):
    db.record_incident(problems.CLOSED, APP, OLD)
    app = _app()
    facts = review.Facts([app], {}, {APP: "Sandboxed"}, {}, None, problems=[_problem(db, [app])])  # type: ignore[arg-type]
    (card,) = review._problem_cards(facts)
    assert card.kind == "problem" and card.title == "KTorrent closed right after it started" and not card.needs_password
    review.never(card)
    assert _problem(db) is None


@pytest.fixture
def dialog(db, qt, monkeypatch):
    from blocker.ui import problem_dialog

    db.record_incident(problems.CLOSED, APP, OLD)
    app = _app()
    saved = []
    monkeypatch.setattr(problem_dialog, "load_bwrap_profile", lambda _app: TIGHT)
    monkeypatch.setattr(problem_dialog, "save_bwrap_profile", lambda p, **k: saved.append((p, k["title"])))
    monkeypatch.setattr(problems, "last_words", lambda p: "")
    window = problem_dialog.ProblemDialog(_problem(db, [app]), db)
    window.saved, window.starts = saved, lambda start: monkeypatch.setattr(problem_dialog, "start", start)
    return window


def test_find_the_reason_and_allow_only_that(db, dialog):
    assert list(dialog.buttons) == ["try", "why", "undo", "fine", "report"]
    dialog.starts(_needs(("gpu_dri", True))[0])
    dialog.buttons["try"].click()
    assert "still closes" in dialog.title.text() and dialog.said.toPlainText() == "no such thing" and not dialog.changed
    dialog.buttons["why"].click()
    assert "use the graphics card" in dialog.text.text() and next(iter(dialog.buttons)) == "allow"
    dialog.buttons["allow"].click()
    ((profile, title),) = dialog.saved
    assert profile == dataclasses.replace(TIGHT, gpu_dri=True) and title == "Let KTorrent use the graphics card"
    assert _problem(db) is None and dialog.changed and not dialog.buttons


def test_an_app_that_starts_again_is_done(db, dialog):
    dialog.starts(_needs()[0])
    dialog.buttons["try"].click()
    assert dialog.title.text() == "KTorrent starts" and _problem(db) is None and not dialog.saved


def test_it_is_fine_changes_nothing(db, dialog):
    dialog.buttons["fine"].click()
    assert dialog.changed and _problem(db) is None and db.list_changes()[0].status == "applied"


def test_a_running_app_is_left_alone(db, qt):
    from blocker.ui.problem_dialog import ProblemDialog

    db.record_incident(problems.CLOSED, APP, OLD)
    window = ProblemDialog(_problem(db, [_app(running_pids=[(1, "ktorrent")])]), db)
    assert not window.buttons["try"].isEnabled() and not window.buttons["why"].isEnabled()
    assert window.buttons["undo"].isEnabled()
