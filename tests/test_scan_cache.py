"""Kept answers: used while nothing they depend on changed, never after an update."""

import os

import pytest

from blocker import policy_render, scan_cache
from blocker.backends import apparmor
from blocker.backends import unused_apps as ua
from blocker.models import DesktopApp


def test_an_answer_is_kept_until_its_stamp_or_blocker_changes(monkeypatch):
    calls = []

    def work_out():
        calls.append(1)
        return ["answer"]

    assert scan_cache.remember("t", "k", "s1", work_out) == ["answer"]
    assert scan_cache.remember("t", "k", "s1", work_out) == ["answer"]
    assert len(calls) == 1
    scan_cache.remember("t", "k", "s2", work_out)
    assert len(calls) == 2
    monkeypatch.setattr(scan_cache, "__version__", "99.0")
    scan_cache.remember("t", "k", "s2", work_out)
    assert len(calls) == 3


def test_failures_and_unknown_state_are_not_kept():
    calls = []
    for stamp, value in (("s", None), ("s", {}), ("", ["x"])):
        for _ in range(2):
            scan_cache.remember("t", "k", stamp, lambda v=value: calls.append(1) or v)
    assert len(calls) == 6


@pytest.mark.parametrize("text", ["", "{nope", "[]", '{"blocker": 1}', '{"blocker": "V", "answers": {"k": 3}}'])
def test_a_damaged_file_is_ignored_and_replaced(text):
    scan_cache.CACHE_DIR.mkdir(parents=True)
    (scan_cache.CACHE_DIR / "t.json").write_text(text.replace("V", scan_cache.__version__))
    assert scan_cache.get("t", "k", "s") is None
    scan_cache.put("t", "k", "s", 1)
    assert scan_cache.get("t", "k", "s") == 1


def test_old_answers_make_room(monkeypatch):
    monkeypatch.setattr(scan_cache, "MAX_ENTRIES", 2)
    for key in "abc":
        scan_cache.put("t", key, "s", key)
    assert [scan_cache.get("t", k, "s") for k in "abc"] == [None, "b", "c"]


@pytest.fixture
def checks(tmp_path, monkeypatch):
    """An /etc/apparmor.d with nested includes; returns (folder, profiles compiled so far)."""
    root = tmp_path / "apparmor.d"
    for rel, text in {
        "abstractions/base": "include <abstractions/deep>\n",
        "abstractions/deep": "/x r,\n",
        "abstractions/other": "/y r,\n",
        "local/app": "",
    }.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    compiled = []
    monkeypatch.setattr(apparmor, "APPARMOR_DIR", root)
    monkeypatch.setattr(apparmor.shutil, "which", lambda name: "/bin/sh")
    monkeypatch.setattr(
        apparmor,
        "validate_profile_text",
        lambda text: compiled.append(text) or (("bad" not in text), "why" if "bad" in text else ""),
    )
    return root, compiled


PROFILE = (
    "profile app {\n  include <abstractions/base>\n  include if exists <local/app>\n  include if exists <new.d>\n}"
)


def test_a_profile_is_compiled_again_only_when_something_it_uses_changed(checks):
    root, compiled = checks
    for _ in range(2):
        assert apparmor.check_installed_profiles({"app": PROFILE}) == {"app": (True, "")}
    (root / "abstractions/other").write_text("/something else r,\n")  # not included by this one
    apparmor.check_installed_profiles({"app": PROFILE})
    assert len(compiled) == 1

    (root / "abstractions/deep").write_text("/changed r,\n")
    apparmor.check_installed_profiles({"app": PROFILE})
    assert len(compiled) == 2
    (root / "new.d").mkdir()
    (root / "new.d/x").write_text("/z r,\n")
    os.utime(root / "new.d", (1, 1))  # a test is quicker than the file system's clock
    apparmor.check_installed_profiles({"app": PROFILE})
    assert len(compiled) == 3
    apparmor.check_installed_profiles({"app": PROFILE + "\n"})
    assert len(compiled) == 4


def test_a_broken_profile_is_checked_every_time(checks):
    _root, compiled = checks
    for _ in range(2):
        assert apparmor.check_installed_profiles({"app": "bad", "ok": PROFILE})["app"] == (False, "why")
    assert compiled.count("bad") == 2
    assert compiled.count(PROFILE) == 1


def test_package_answers_follow_the_package_database(tmp_path, monkeypatch):
    db = tmp_path / "db"
    db.mkdir()
    program = tmp_path / "prog"
    program.write_text("")
    version = ["1.0"]
    monkeypatch.setattr(scan_cache, "PACKAGE_DBS", (db,))
    monkeypatch.setattr(ua.shutil, "which", lambda name: name if name == "pacman" else None)
    monkeypatch.setattr(ua, "_package_probe_path", lambda app: program)
    monkeypatch.setattr(
        ua,
        "_pacman_lookup",
        lambda paths: {str(program): ua.PackageMeta("prog", "pacman", version[0], required_by=("a", "b"))},
    )
    app = DesktopApp.__new__(DesktopApp)
    app.app_id = "prog"
    first = ua.lookup_packages_for_apps([app])
    version[0] = "2.0"
    assert ua.lookup_packages_for_apps([app]) == first
    assert first["prog"].required_by == ("a", "b")
    (db / "prog-2.0").mkdir()  # what an update does
    os.utime(db, (1, 1))  # a test is quicker than the file system's clock
    assert ua.lookup_packages_for_apps([app])["prog"].version == "2.0"


def test_a_scan_looks_for_changed_policy_files_once(monkeypatch):
    looks = []
    real = policy_render._signature
    monkeypatch.setattr(policy_render, "_signature", lambda: looks.append(1) or real())
    with policy_render.steady_store():
        for _ in range(5):
            policy_render.get_store()
    assert len(looks) == 1
    policy_render.get_store()
    assert len(looks) == 2


def test_sockets_of_each_process(tmp_path):
    from blocker.backends.proc_sockets import process_sockets

    for pid, exe, targets in (
        ("12", "/usr/bin/a (deleted)", ["socket:[77]", "/dev/null", "pipe:[5]", "socket:[78]"]),
        ("13", "/usr/bin/quiet", ["/dev/null"]),
    ):
        (tmp_path / pid / "fd").mkdir(parents=True)
        os.symlink(exe, tmp_path / pid / "exe")
        for n, target in enumerate(targets):
            os.symlink(target, tmp_path / pid / "fd" / str(n))
    (tmp_path / "14").mkdir()  # ended meanwhile, or someone else's
    (tmp_path / "self").mkdir()
    assert [(p, e, sorted(i)) for p, e, i in process_sockets(str(tmp_path))] == [(12, "/usr/bin/a", [77, 78])]
    assert list(process_sockets(str(tmp_path / "none"))) == []
