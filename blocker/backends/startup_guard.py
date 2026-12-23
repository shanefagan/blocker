"""What an app in a sandbox must not write in your home folder, because it would run outside.

An app that may write your files could leave something behind that another program runs later: a line
in ~/.bashrc, an entry in the autostart folder, a command in KDE's settings. In a sandbox with your
real home folder these are read-only (`files.startup`), in two ways:

* Bubblewrap mounts them read-only. That works everywhere, but only for what is there: not for a file
  that doesn't exist yet or a symbolic link, and the mount is gone once another program saves a new
  copy of the file.
* Where AppArmor runs, the profile `blocker-sandbox` denies writing to these paths, whatever is there.
  It is stacked: added to the profiles that Bubblewrap and the app have, or to none.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import threading
from collections.abc import Callable
from pathlib import Path

from blocker.models import BwrapProfile

PROFILE = "blocker-sandbox"
_EXEC_ATTRS = ("/proc/thread-self/attr/apparmor/exec", "/proc/thread-self/attr/exec")

# What runs at login, in a terminal, or when you start a program
STARTUP_DIRS = (
    ".config/autostart",
    ".config/autostart-scripts",
    ".config/systemd",
    ".config/environment.d",
    ".config/plasma-workspace",
    ".config/fish",
    ".local/share/applications",
    ".local/share/dbus-1",
    ".local/share/systemd",
    ".local/bin",
    "bin",
)
STARTUP_FILES = (
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".xprofile",
    ".xinitrc",
    ".xsession",
    ".xsessionrc",
    ".pam_environment",
)
# Settings that hold commands (KDE's browser, GNOME's shortcuts, PipeWire's context.exec, git's pager),
# name libraries to load (GTK's modules, Vulkan's layers, plug-ins), or are read as a script
# (user-dirs.dirs). ksycoca is KDE's copy of the menu, commands included.
SETTINGS_FILES = (
    ".config/kdeglobals",
    ".config/kwinrc",
    ".config/kwinrulesrc",
    ".config/kiorc",
    ".config/kioslaverc",
    ".config/khotkeysrc",
    ".config/kglobalshortcutsrc",
    ".config/mimeapps.list",
    ".config/*-mimeapps.list",
    ".config/user-dirs.dirs",
    ".gtkrc",
    ".gtkrc-2.0",
    ".asoundrc",
    ".Xresources",
    ".Xdefaults",
    ".gitconfig",
    ".cache/ksycoca*",
)
SETTINGS_DIRS = (
    ".config/dconf",
    ".config/gtk-2.0",
    ".config/gtk-3.0",
    ".config/gtk-4.0",
    ".config/pipewire",
    ".config/wireplumber",
    ".local/share/vulkan",
    ".local/share/ladspa",
    ".local/share/lv2",
    ".local/share/frei0r-1",
    ".local/share/gstreamer-*",
    ".local/share/kwin",
    ".local/share/kio",
    ".local/share/kservices5",
    ".local/share/kservices6",
    ".local/share/plasma",
    ".local/share/gnome-shell",
    ".local/share/flatpak",
    ".ladspa",
    ".lv2",
    ".vst",
    ".vst3",
    ".clap",
    ".frei0r-1",
    ".cache/gstreamer-*",
)
# Created empty when missing, so the app can't create them itself. Not the files: an empty
# ~/.bash_profile would change how the shell starts, and ~/bin is the user's to make.
ENSURE_DIRS = (
    ".config/autostart",
    ".config/autostart-scripts",
    ".config/systemd/user",
    ".config/environment.d",
    ".config/plasma-workspace",
    ".local/share/applications",
    ".local/share/dbus-1/services",
    ".local/share/systemd/user",
    ".local/bin",
)


def applies(profile: BwrapProfile) -> bool:
    return profile.home_mode == "real_rw" and profile.protect_startup


def paths(home: Path) -> list[str]:
    """What is there of all this, for Bubblewrap to mount read-only."""
    out = [*STARTUP_DIRS, *STARTUP_FILES]
    for pattern in (*SETTINGS_FILES, *SETTINGS_DIRS):
        if "*" in pattern:
            out += sorted(str(p.relative_to(home)) for p in home.glob(pattern))
        else:
            out.append(pattern)
    return out


def missing(home: Path) -> list[str]:
    """What runs at login and isn't there, or is a link: what only AppArmor can hold. Folders end in /."""
    out = [f"{rel}/" for rel in STARTUP_DIRS if not (home / rel).exists()]
    out += [rel for rel in STARTUP_FILES if (home / rel).is_symlink() or not (home / rel).exists()]
    return out


# ---------------------------------------------------------------------------
# AppArmor
# ---------------------------------------------------------------------------
def _set(request: str) -> None:
    """Tell the kernel which profile this thread's next program gets."""
    path = next((p for p in _EXEC_ATTRS if os.path.exists(p)), _EXEC_ATTRS[-1])  # noqa: PTH110 - after a fork
    fd = os.open(path, os.O_WRONLY)
    try:
        os.write(fd, request.encode())
    finally:
        os.close(fd)


def _accepted(request: str) -> bool:
    """Whether the kernel takes this. Tried in a thread that then ends, so nothing changes for this process."""
    worked: list[bool] = []

    def attempt() -> None:
        try:
            _set(request)
        except OSError:
            return
        worked.append(True)

    thread = threading.Thread(target=attempt)
    thread.start()
    thread.join()
    return bool(worked)


def _label(pid: int | str) -> str:
    try:
        text = Path(f"/proc/{pid}/attr/apparmor/current").read_text(encoding="utf-8")
    except (OSError, ValueError):
        return ""
    return re.sub(r" \((enforce|complain|mixed|kill|unconfined|prompt)\)$", "", text.strip("\0\n "))


def _bwrap(bwrap: str, *command: str) -> list[str]:
    return [bwrap, "--unshare-user", "--unshare-pid", "--die-with-parent", "--ro-bind", "/", "/", *command]


def _bwraps_label(bwrap: str) -> str:
    """The profile Bubblewrap gets by itself: a sandbox is started, and the kernel asked."""
    with subprocess.Popen(
        _bwrap(bwrap, "cat"), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    ) as proc:
        if proc.stdin is None or proc.stdout is None:
            return ""
        with contextlib.suppress(OSError):
            proc.stdin.write(b"x")
            proc.stdin.flush()
        label = _label(proc.pid) if proc.stdout.read(1) else ""
        with contextlib.suppress(OSError):
            proc.stdin.close()
    return label


def request() -> str:
    """What to ask the kernel for so that Bubblewrap starts with the profile added, or "" when it can't be.

    Adding a profile skips the one a program has by its path. Ubuntu lets only Bubblewrap's own profile
    make a sandbox, so where it has one, both are asked for by name. That is tried first: an app that
    starts with one gap less covered is better than one that doesn't start."""
    if not Path("/sys/kernel/security/apparmor").exists() or not _accepted(f"stack {PROFILE}"):
        return ""
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        return ""
    try:
        label = _bwraps_label(bwrap)
        if not label:
            return ""
        if label == _label("self"):
            return f"stack {PROFILE}"
        both = f"exec {label}//&{PROFILE}"
        test = subprocess.run(
            _bwrap(bwrap, "true"),
            preexec_fn=lambda: _set(both),
            capture_output=True, timeout=10, check=False,
        )  # fmt: skip
        return both if test.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def usable() -> bool:
    """AppArmor runs, has this profile loaded and lets Bubblewrap start with it."""
    return bool(request())


def preexec(profile: BwrapProfile, then: Callable[[], None] | None) -> Callable[[], None] | None:
    """A `preexec_fn` for Bubblewrap that adds the profile where it can be, and then calls `then`."""
    if not applies(profile) or not (wanted := request()):
        return then

    def run() -> None:
        _set(wanted)
        if then is not None:
            then()

    return run
