"""files.private: own (other apps' hidden folders) and files.drives."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from blocker.backends import bwrap, drives, hidden_home, portal_files, userns
from blocker.models import BwrapProfile


def _profile(app_id="mpv", exec_cmd="/usr/bin/mpv %U", **kw) -> BwrapProfile:
    kw.setdefault("home_mode", "real_rw")
    return BwrapProfile(app_id=app_id, exec_cmd=exec_cmd, hide_private=True, hide_others=True, **kw)


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "me"
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    for d in (
        "Videos", "Films", ".ssh", ".steam", ".mozilla/firefox", ".config/mpv", ".config/obs-studio",
        ".config/obsidian", ".config/BraveSoftware", ".config/gtk-3.0", ".config/newapp", ".local/share/Steam",
        ".local/share/Trash", ".local/state/mpv", ".local/state/wireplumber", ".cache/mozilla", ".cache/fontconfig",
        ".var/app/org.x.Y", ".local/bin",
    ):  # fmt: skip
        (home / d).mkdir(parents=True)
        (home / d / "file").write_text("x")
    for f in ("notes.txt", ".bashrc", ".config/kdeglobals", ".config/katerc", ".config/kateschemarc", ".config/arkrc"):
        (home / f).write_text("x")
    return home


@pytest.mark.parametrize(
    ("app_id", "exec_cmd", "entry", "own"),
    [
        ("com.obsproject.Studio", "obs", "obs-studio", True),
        ("com.obsproject.Studio", "obs", "obsidian", False),
        ("org.kde.kate", "kate -b %U", "katerc", True),
        ("org.kde.kate", "kate -b %U", "kateschemarc", True),
        ("org.kde.kwrite", "kwrite %U", "katemoderc", True),
        ("org.kde.krita", "krita %F", "kritadisplayrc", True),
        ("gimp", "gimp-3.2 %U", "GIMP", True),
        ("org.kde.ark", "ark %U", "arkrc", True),
        ("org.kde.ark", "ark %U", "arkade", False),
        ("mpv", "mpv", "mpv", True),
        ("mpv", "mpv", "mpvpaper", False),
        ("org.shotcut.Shotcut", "shotcut", "Meltytech", True),
        ("org.libreoffice.LibreOffice", "libreoffice --writer", "libreoffice", True),
        ("org.gnome.TextEditor", "gnome-text-editor", "org.gnome.TextEditor", True),
        ("org.telegram.desktop", "telegram-desktop", "TelegramDesktop", True),
        ("org.telegram.desktop", "telegram-desktop", "desktopthing", False),
        ("some-tool", "python3 /usr/bin/some-tool", "pythonthing", False),
    ],
)
def test_whose_folder_it_is(app_id, exec_cmd, entry, own):
    assert hidden_home.is_own(entry, hidden_home.own_names(_profile(app_id, exec_cmd))) is own


def test_other_apps_folders_look_empty_and_the_rest_stays(home):
    hidden = {str(p.relative_to(home)) for p in bwrap.hidden_paths(_profile(), home)}
    assert {
        ".steam", ".mozilla", ".config/obs-studio", ".config/BraveSoftware", ".config/newapp", ".local/share/Steam",
        ".local/state/wireplumber", ".cache/mozilla", ".var/app/org.x.Y", ".bashrc", ".config/katerc",
    } <= hidden  # fmt: skip
    kept = {".config", ".config/mpv", ".local/state/mpv", ".config/gtk-3.0", ".config/kdeglobals", ".cache/fontconfig"}
    kept |= {".local/share/Trash", "Films", "notes.txt", ".local/bin", ".ssh"}  # (keys have their own setting)
    assert not kept & hidden
    argv = bwrap._home_args(_profile(), ensure_dirs=False)
    at = len(argv) - 1 - argv[::-1].index(str(home / ".bashrc"))
    assert argv[at - 1] == "/dev/null"
    without = bwrap._home_args(BwrapProfile(app_id="mpv", home_mode="real_rw", hide_private=True), ensure_dirs=False)
    assert str(home / ".config/newapp") not in without


def test_an_app_that_only_reads_your_files_still_saves_its_settings(home):
    argv = bwrap._home_args(_profile(home_mode="real_ro"), ensure_dirs=False)
    writable = {argv[i + 1] for i, a in enumerate(argv) if a == "--bind"}
    assert writable == {str(home / p) for p in (".cache", ".local/state", ".config/mpv", ".local/state/mpv")}


def test_settings_linked_from_a_folder_of_dotfiles_still_work(home):
    dots = home / ".dotfiles"
    for name in ("mpv-conf", "fontconfig", "secrets"):
        (dots / name).mkdir(parents=True)
    shutil.rmtree(home / ".config/mpv")
    (home / ".config/mpv").symlink_to(dots / "mpv-conf")
    (home / ".config/fontconfig").symlink_to("../.dotfiles/fontconfig")
    (home / ".config/other").symlink_to(dots / "secrets")
    argv = bwrap._home_args(_profile(), ensure_dirs=False)
    at = argv.index(str(dots))
    assert argv[at - 1] == "--tmpfs"
    after = argv[at:]
    assert after[after.index(str(dots / "mpv-conf")) - 1] == "--bind"
    assert after[after.index(str(dots / "fontconfig")) - 1] == "--ro-bind"
    assert str(dots / "secrets") not in after


def test_an_editor_keeps_its_tools_but_not_the_tokens_in_them(home):
    for d in (".cargo/bin", ".config/git", ".config/gh"):
        (home / d).mkdir(parents=True)
    (home / ".cargo/credentials.toml").write_text("token")
    hidden = {str(p.relative_to(home)) for p in bwrap.hidden_paths(_profile("org.kde.kate", "kate -b %U"), home)}
    assert {".cargo/credentials.toml", ".config/gh", ".config/BraveSoftware"} <= hidden
    assert not {".cargo", ".config/git", ".bashrc", ".config/katerc"} & hidden


def test_a_folder_an_app_made_under_another_name_is_still_its_own_next_time(home, monkeypatch, tmp_path):
    apps = tmp_path / "applications"
    apps.mkdir()
    (apps / "com.example.Notes.desktop").write_text("[Desktop Entry]\n")
    monkeypatch.setattr("blocker.backends.desktop_apps.SYSTEM_APPS_DIRS", (apps,))
    before = hidden_home.entries()
    for d in (".cache/subtitle-models", ".config/Notes", ".config/chromium", ".aws", ".config/mpv/scripts"):
        (home / d).mkdir(parents=True)
    # Another app's, a browser's and keys are never taken for its own, whoever made them
    assert hidden_home.learn(_profile(), before) == [".cache/subtitle-models"]
    assert home / ".cache/subtitle-models" not in bwrap.hidden_paths(_profile(), home)
    assert home / ".config/Notes" in bwrap.hidden_paths(_profile(), home)
    assert home / ".cache/subtitle-models" in bwrap.hidden_paths(_profile("org.kde.ark", "ark"), home)
    assert hidden_home.learn(_profile(), hidden_home.entries()) == []


def test_files_the_sandbox_hides_are_handed_over(home, tmp_path, monkeypatch):
    media = tmp_path / "media"
    (media / "SteamLibrary").mkdir(parents=True)
    monkeypatch.setattr(drives, "find", lambda: [media])
    prof = _profile(drives="ro")

    def seen(path):
        return portal_files.visible_in_sandbox(path, prof)

    assert seen(home / "Films/file") and seen(home / ".config/mpv/file") and seen(media / "film.mkv")
    assert not seen(home / ".bashrc") and not seen(home / ".ssh/file") and not seen(home / ".steam/file")
    assert not seen(media / "SteamLibrary/x")
    prof = _profile(home_mode="sandbox")
    assert not seen(media / "film.mkv") and not seen(home / "Films/file")


def test_drives_are_the_usual_places_and_whatever_else_holds_one(tmp_path, monkeypatch):
    media, mnt = tmp_path / "media", tmp_path / "mnt"
    for d in (media / "Films", media / "SteamLibrary", media / ".snapshots", media / ".Trash-1000", mnt / "g/.cfg"):
        d.mkdir(parents=True)
    mounts = tmp_path / "mounts"
    mounts.write_text(
        f"/dev/a / ext4 rw 0 0\n/dev/b /home btrfs rw 0 0\n/dev/c /boot/efi vfat rw 0 0\n/dev/d {media} btrfs rw 0 0\n"
        f"/dev/e {mnt}/g btrfs rw 0 0\nnas:/x /data\\040store nfs4 rw 0 0\ntmpfs /scratch tmpfs rw 0 0\n"
    )
    monkeypatch.setattr(drives, "MOUNTS", mounts)
    monkeypatch.setattr(drives, "USUAL", (str(media), str(mnt)))
    assert drives.find() == [media, mnt, Path("/data store")]

    monkeypatch.setattr(drives, "find", lambda: [media, mnt])
    argv = bwrap._home_args(_profile(home_mode="sandbox", drives="ro"), ensure_dirs=False)
    assert argv[argv.index(str(media)) - 1] == "--ro-bind-try"
    covered = {argv[i + 1] for i, a in enumerate(argv) if a == "--tmpfs"}
    assert {str(media / "SteamLibrary"), str(media / ".snapshots"), str(mnt / "g/.cfg")} <= covered
    assert str(media / ".Trash-1000") not in covered
    steam = bwrap._home_args(_profile("steam", "steam %U", drives="rw"), ensure_dirs=False)
    assert str(media / "SteamLibrary") not in steam and steam[steam.index(str(media)) - 1] == "--bind-try"
    assert str(media) not in bwrap._home_args(_profile(), ensure_dirs=False)


@pytest.mark.skipif(shutil.which("bwrap") is None or userns.blocked(), reason="this system stops sandboxes")
def test_in_a_real_sandbox(home):
    """Bubblewrap takes the arguments, and what is hidden is hidden."""
    base = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--unshare-user"]
    look = "cat Films/file .config/mpv/file .config/newapp/file .bashrc; echo y > .config/mpv/new; echo y > Films/new"
    res = subprocess.run(
        [*base, *bwrap._home_args(_profile(home_mode="real_ro"), ensure_dirs=False), "sh", "-c", look],
        cwd=home, capture_output=True, text=True, check=False, env={**os.environ, "HOME": str(home)},
    )  # fmt: skip
    if "Operation not permitted" in res.stderr or "Permission denied" in res.stderr:
        pytest.skip("this system stops sandboxes")
    assert res.stdout == "xx", res.stderr
    assert (home / ".config/mpv/new").exists() and not (home / "Films/new").exists()
