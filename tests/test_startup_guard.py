"""An app in a sandbox with your real home folder can't leave anything there that runs outside it."""

from __future__ import annotations

import itertools
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from blocker.backends import bwrap, sandbox_launch, startup_guard
from blocker.backends.apparmor import label_profile
from blocker.models import BwrapProfile

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "packaging/apparmor/blocker-sandbox"
in_the_source_tree = pytest.mark.skipif(not PROFILE.exists(), reason="run without the packaging folder")


def _denied() -> set[str]:
    """The paths under the home folder that the AppArmor profile denies, its {a,b} spelled out."""
    out = set()
    for rule in re.findall(r"^  deny @\{HOME\}/(\S+) wl,$", PROFILE.read_text(encoding="utf-8"), re.M):
        rule = rule.replace("/{,**}", "/")
        parts = [p.split(",") if i % 2 else [p] for i, p in enumerate(re.split(r"[{}]", rule))]
        out |= {"".join(p) for p in itertools.product(*parts)}
    return out


@in_the_source_tree
def test_both_ways_hold_the_same():
    """AppArmor's list and the one Bubblewrap mounts read-only are written down twice."""
    dirs = {f"{d}/" for d in (*startup_guard.STARTUP_DIRS, *startup_guard.SETTINGS_DIRS, *bwrap.BLOCKER_HOME_DIRS)}
    files = {*startup_guard.STARTUP_FILES, *startup_guard.SETTINGS_FILES}
    parents = {"", ".config/", ".local/", ".local/share/", ".cache/"}
    assert _denied() == dirs | files | parents
    assert all(any(e.startswith(d) for d in startup_guard.STARTUP_DIRS) for e in startup_guard.ENSURE_DIRS)


@in_the_source_tree
def test_the_profile_takes_away_and_gives_nothing():
    """Stacked on an app's own profile, anything it doesn't allow would be lost."""
    for rule in ("capability", "file rwlkm /{**,}", "ix /**", "network", "unix", "dbus", "ptrace", "signal", "mqueue",
                 "io_uring", "userns", "mount", "umount", "pivot_root"):  # fmt: skip
        assert f"  allow {rule},\n" in PROFILE.read_text(encoding="utf-8")
    parser = shutil.which("apparmor_parser")
    if parser:
        res = subprocess.run(
            [parser, "-Q", "-K", str(PROFILE)],
            capture_output=True, text=True, check=False,
        )  # fmt: skip
        assert res.returncode == 0 or "abi" in res.stderr.lower(), res.stderr


def test_labels_name_the_apps_own_profile():
    assert label_profile("brave (complain)") == "brave"
    assert label_profile("blocker-sandbox//&brave//null-/usr/bin/x (mixed)") == "brave"
    assert label_profile("blocker-sandbox//&unconfined (enforce)") == ""
    assert label_profile("blocker-sandbox//&bwrap//&unpriv_bwrap (enforce)") == ""
    assert label_profile("unconfined") == label_profile("") == ""


def test_it_is_only_added_where_an_app_may_write_your_home(monkeypatch):
    then = object()
    real = BwrapProfile(app_id="x", home_mode="real_rw")
    monkeypatch.setattr(startup_guard, "request", lambda: "stack blocker-sandbox")
    assert startup_guard.preexec(real, then) is not then
    for other in (
        BwrapProfile(app_id="x"),
        BwrapProfile(app_id="x", home_mode="real_ro"),
        BwrapProfile(app_id="x", home_mode="real_rw", protect_startup=False),
    ):
        assert startup_guard.preexec(other, then) is then
    monkeypatch.setattr(startup_guard, "request", lambda: "")
    assert startup_guard.preexec(real, then) is then


@pytest.mark.parametrize(
    ("bwraps", "starts", "wanted"),
    [
        ("unconfined", True, "stack blocker-sandbox"),
        ("bwrap", True, "exec bwrap//&blocker-sandbox"),  # Ubuntu: only this profile may make a sandbox
        ("bwrap", False, ""),
        ("", True, ""),
    ],
)
def test_bubblewrap_keeps_the_profile_it_has(monkeypatch, tmp_path, bwraps, starts, wanted):
    monkeypatch.setattr(startup_guard, "Path", lambda *a: tmp_path)
    monkeypatch.setattr(startup_guard, "_accepted", lambda request: True)
    monkeypatch.setattr(startup_guard.shutil, "which", lambda name: "/usr/bin/bwrap")
    monkeypatch.setattr(startup_guard, "_bwraps_label", lambda bwrap: bwraps)
    monkeypatch.setattr(startup_guard, "_label", lambda pid: "unconfined")
    monkeypatch.setattr(
        startup_guard.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0 if starts else 1)
    )
    assert startup_guard.request() == wanted


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    for d in (".config/pipewire", "dotfiles", ".cache", ".local/share", "Documents"):
        (home / d).mkdir(parents=True)
    (home / "dotfiles/bashrc").write_text("# mine\n")
    (home / ".bashrc").symlink_to("dotfiles/bashrc")
    for f in (".profile", ".config/kdeglobals", ".config/kwriterc", ".cache/ksycoca6_en", ".gitconfig"):
        (home / f).write_text("# mine\n")
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setenv("HOME", str(home))
    return home


def test_what_is_there_and_what_isnt(home):
    held = bwrap.startup_paths(BwrapProfile(app_id="org.kde.kwrite", home_mode="real_rw"))
    assert {".profile", ".config/kdeglobals", ".cache/ksycoca6_en", ".config/pipewire", ".gitconfig"} <= set(held)
    assert ".config/kwriterc" not in held
    missing = startup_guard.missing(home)
    assert {".bash_profile", ".bashrc", "bin/"} <= set(missing) and ".profile" not in missing
    assert bwrap.startup_paths(BwrapProfile(app_id="x", home_mode="real_rw", protect_startup=False)) == [
        *bwrap.BLOCKER_HOME_DIRS
    ]
    # An app keeps its own: a front end for GTK's settings could still be sandboxed
    assert ".config/gtk-3.0" not in bwrap.startup_paths(BwrapProfile(app_id="gtk", exec_cmd="gtk", home_mode="real_rw"))


def test_an_app_that_tries(home):
    if (
        shutil.which("bwrap") is None
        or subprocess.run(
            ["bwrap", "--unshare-all", "--ro-bind", "/", "/", "true"], check=False, capture_output=True
        ).returncode
    ):
        pytest.skip("this system stops sandboxes")
    tries = [".profile", ".config/kdeglobals", ".config/pipewire/x", ".cache/ksycoca6_en", ".config/autostart-scripts/x",
             ".gitconfig", "Documents/letter", ".config/kwriterc"]  # fmt: skip
    code = "; ".join(f"echo evil > ~/{t} && echo {t} >> ~/Documents/open" for t in tries)
    prof = BwrapProfile(
        app_id="org.kde.kwrite",
        exec_cmd="/bin/sh",
        home_mode="real_rw",
        wayland=False,
        dbus_session=False,
        xdg_folders={"Documents": "rw"},
    )
    with sandbox_launch.prepare_launch(prof, ["-c", code + "; :"]) as launch:
        assert launch.start(stderr=subprocess.DEVNULL).wait(20) == 0
    assert (home / "Documents/open").read_text().split() == ["Documents/letter", ".config/kwriterc"]
    assert (home / ".profile").read_text() == "# mine\n" and os.listdir(home / ".config/autostart-scripts") == []
