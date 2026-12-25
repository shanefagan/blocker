"""An app that was updated since you set its permissions, or since it last worked in its sandbox."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from blocker import app_updates, policy, problems
from blocker.backends import unused_apps
from blocker.backends.history_db import HistoryDB
from blocker.backends.unused_apps import PackageMeta
from blocker.models import DesktopApp

NOW = time.time()
DAY = 86400.0


def app(app_id: str = "firefox", binary: str = "/usr/bin/firefox") -> DesktopApp:
    return DesktopApp(app_id, f"{app_id}.desktop", "", "Firefox", binary_path=binary, binary_name=app_id)


@pytest.fixture
def packages(monkeypatch):
    """The package database: app ID -> (version, since)."""
    known: dict[str, tuple[str, float]] = {}
    monkeypatch.setattr(
        unused_apps,
        "lookup_packages_for_apps",
        lambda apps: {
            a.app_id: PackageMeta(a.app_id, "pacman", version=known[a.app_id][0], install_date=known[a.app_id][1])
            for a in apps
            if a.app_id in known
        },
    )
    return known


def set_permissions(app_id: str, when: float) -> None:
    path = policy.write_user_policy(app_id, {"network": "allow"})
    os.utime(path, (when, when))


def ran_well(app_id: str, when: float) -> None:
    app_updates.note_worked(app_id)
    os.utime(app_updates._worked_file(app_id), (when, when))


def test_an_update_after_you_set_its_permissions(packages):
    packages["firefox"] = ("143.0-1", NOW - 9 * DAY)
    app_updates.note([app()])
    assert app_updates.in_words("firefox", sandboxed=True) == ""  # nothing was set
    set_permissions("firefox", NOW - 5 * DAY)
    assert app_updates.in_words("firefox", sandboxed=True) == "" and app_updates.as_dict("firefox") is None

    packages["firefox"] = ("144.0-1", NOW - 2 * DAY)
    app_updates.note([app()])
    said = app_updates.in_words("firefox", sandboxed=True)
    assert said == "Updated since you set this (143.0-1 → 144.0-1, 2 days ago)."  # whether it ran isn't known
    ran_well("firefox", NOW - 3 * DAY)
    assert app_updates.in_words("firefox", sandboxed=True).endswith(". It hasn't run in its sandbox since.")
    assert app_updates.in_words("firefox", sandboxed=False) == said
    ran_well("firefox", NOW - DAY)
    assert app_updates.in_words("firefox", sandboxed=True).endswith(". It ran well in its sandbox since.")
    told = app_updates.as_dict("firefox")
    assert (told["before"], told["version"], told["ran_since"]) == ("143.0-1", "144.0-1", True)

    set_permissions("firefox", NOW)  # you looked at it again
    assert app_updates.in_words("firefox", sandboxed=True) == ""


def test_the_version_from_before_is_only_named_when_it_is_known(packages):
    set_permissions("firefox", NOW - 5 * DAY)
    packages["firefox"] = ("143.0-1", NOW - 3 * DAY)
    app_updates.note([app()])
    assert "(143.0-1, 3 days ago)" in app_updates.in_words("firefox", sandboxed=True)
    packages["firefox"] = ("144.0-1", NOW - 2 * DAY)
    app_updates.note([app()])
    assert "(144.0-1, 2 days ago)" in app_updates.in_words("firefox", sandboxed=True)


def test_what_is_kept_stays_small_and_survives_rubbish(packages):
    packages["firefox"] = ("1", NOW - 99 * DAY)
    app_updates.note([app()])
    app_updates.note([app()])
    packages["firefox"] = ("1", NOW - 98 * DAY)  # installed again: the same version
    app_updates.note([app()])
    kept = json.loads(app_updates.VERSIONS_PATH.read_text())
    assert [v for v, _ in kept["firefox"]] == ["1"]
    for n in range(2, 12):
        packages["firefox"] = (str(n), NOW - (60 - n) * DAY)
        app_updates.note([app()])
    kept = json.loads(app_updates.VERSIONS_PATH.read_text())
    assert [v for v, _ in kept["firefox"]] == ["7", "8", "9", "10", "11"]
    assert app_updates.VERSIONS_PATH.stat().st_mode & 0o077 == 0

    app_updates.VERSIONS_PATH.write_text('{"firefox": [["1"], 5, ["2", "x"]], "vlc": 3}')
    assert app_updates.since("firefox", 0) is None and app_updates.since("vlc", 0) is None
    app_updates.note([app()])
    assert app_updates.since("firefox", 0).version == "11"
    app_updates.VERSIONS_PATH.write_text("[")
    assert app_updates.since("firefox", 0) is None


def test_an_app_no_package_manager_knows(packages, monkeypatch, tmp_path):
    program = tmp_path / "opt/tool"
    program.parent.mkdir()
    program.write_text("#!/bin/sh\n")
    monkeypatch.setattr(app_updates, "OWN_PLACES", (f"{tmp_path}/opt/",))
    mine = app("tool", str(program))
    app_updates.note([mine, app("sh", "/bin/sh")])
    assert app_updates.since("sh", 0) is None  # it isn't the app's own program
    set_permissions("tool", NOW - DAY)
    assert app_updates.in_words("tool", sandboxed=True).startswith("Updated since you set this (today at ")


def test_a_problem_names_the_update_when_that_is_likelier(packages, tmp_path):
    db = HistoryDB(tmp_path / "h.db")
    change = db.record_bwrap_change("firefox", "Sandbox", tmp_path / "p.json", False, "", "{}")

    def said(changed: float, failed: float) -> str:
        with db._connect() as conn:
            conn.execute("DELETE FROM incidents")
            conn.execute("UPDATE changes SET created_at = ?", (changed,))
        db.record_incident(problems.CLOSED, "firefox", "Sandboxed launch exited in 0.10s with status 1")
        with db._connect() as conn:
            conn.execute("UPDATE incidents SET detected_at = ?", (failed,))
        return problems.explain(db.get_change(change), [app()]).detail

    packages["firefox"] = ("143.0-1", NOW - 90 * DAY)
    app_updates.note([app()])
    assert "updated" not in said(NOW - 9 * DAY, NOW)
    packages["firefox"] = ("144.0-1", NOW - 2 * DAY)
    app_updates.note([app()])
    assert said(NOW - 9 * DAY, NOW).endswith(
        "It was also updated since then (143.0-1 → 144.0-1, 2 days ago), so the new version may be the reason."
    )
    ran_well("firefox", NOW - 3 * DAY)
    assert said(NOW - 9 * DAY, NOW).endswith(
        "It worked until it was updated (143.0-1 → 144.0-1, 2 days ago), so the new version may need more."
    )
    ran_well("firefox", NOW - DAY)  # it worked with the new version too
    assert "updated" not in said(NOW - 9 * DAY, NOW)
    assert "updated" not in said(NOW - DAY / 2, NOW)  # the change came after the update
    ran_well("firefox", NOW - 3 * DAY)
    assert "updated" not in said(NOW - 9 * DAY, NOW - 2.5 * DAY)  # it failed before the update


def test_the_launcher_notes_that_it_ran(monkeypatch):
    from blocker import bwrap_runner

    assert app_updates.worked("firefox") == 0
    bwrap_runner._runs_well("firefox")
    assert app_updates.worked("firefox") == pytest.approx(time.time(), abs=5)
    bwrap_runner._runs_well("..")  # nothing to say about an ID that can't be


def test_debian_says_when_a_package_came(monkeypatch):
    info = Path("/var/lib/dpkg/info")
    if not info.is_dir() or not (info / "bash.list").is_file():
        pytest.skip("not a Debian")
    metas = unused_apps._dpkg_lookup([Path("/bin/bash"), Path("/usr/bin/bash")])
    meta = next(iter(metas.values()))
    assert meta.version and meta.install_date == (info / "bash.list").stat().st_mtime
