"""Files of yours that an app looked for and couldn't have, and the smallest change that lets it.

A sandbox hides folders by leaving them out, so an app that needs one only finds that its file isn't
there. Nothing logs that. When you turn on "Tell me when an app can't find a file", the launcher of
each sandbox asks the monitor service about its own sandbox (`helper/filewatch.py`) and hears which
paths failed. Most are guesses by the program that never existed. What counts is a file you do have,
which this sandbox hides or keeps read-only.

AppArmor does log what it denies, so for an app that a profile confines this comes from there
(`from_apparmor`), when it was a file of yours as well.

What was missed is kept in $XDG_RUNTIME_DIR, so in memory, and is gone when you log out.
"""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import fcntl
import json
import os
import shlex
import socket
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from blocker import settings
from blocker.backends import drives, hidden_home, portal_files, startup_guard
from blocker.backends.bwrap import hidden_paths
from blocker.helper.netmon import WATCH_PATH
from blocker.i18n import tr
from blocker.models import (
    AppArmorManagedOverrides,
    AppArmorMode,
    AppArmorProfile,
    BwrapExtraBind,
    BwrapProfile,
    CustomAppArmorPath,
    DesktopApp,
)
from blocker.xdg_dirs import XDG_KEYS, user_dir

if TYPE_CHECKING:
    from blocker.backends.log_tuner import AppArmorLogSuggestion

SETTING = "notice_missing_files"
ALL_DRIVES = "drives"  # Grant.folder for every other drive at once
MAX_GRANTS = 40  # for one app
EXAMPLES = 3
# Never offered: what is worth stealing, and what could start programs outside the sandbox
_SYSTEM = ("/usr", "/etc", "/opt", "/bin", "/lib", "/lib64", "/sbin", "/proc", "/sys", "/dev", "/run", "/tmp", "/var")  # noqa: S108  # nosec B108
_FIND_SANDBOX_S = 5.0


@dataclass
class Grant:
    """One folder (or file) to let the app have."""

    path: str
    write: bool = False
    folder: str = ""  # Downloads, Documents...: it has a permission of its own
    kernel: bool = False  # AppArmor denied it; otherwise the sandbox doesn't show it
    quiet: bool = False  # another app's hidden folder: shown, but neither suggested nor announced
    names: list[str] = field(default_factory=list)  # a few of the files, to recognise it by
    count: int = 0
    last: float = 0.0


def supported() -> bool:
    return WATCH_PATH.exists()


def enabled() -> bool:
    return bool(settings.get(SETTING, False))


# ---------------------------------------------------------------------------
# What a failed path means
# ---------------------------------------------------------------------------
def _never_offered(rel: str) -> bool:
    from blocker.backends import bwrap

    never = [*bwrap.SENSITIVE_HOME_DIRS, *bwrap.BLOCKER_HOME_DIRS, *(p for p, _ in bwrap.PRIVATE_HOME_PATHS)]
    never += [*startup_guard.STARTUP_DIRS, *startup_guard.STARTUP_FILES]
    return any(rel == n or rel.startswith(f"{n}/") or n.startswith(f"{rel}/") for n in never)


def _first_level(path: Path, base: Path) -> Path:
    return base / path.relative_to(base).parts[0]


def grant_for(path: str, error: int, profile: BwrapProfile, hidden: list[Path] | None = None) -> Grant | None:
    """What would let the app have this path, or None when there is nothing to let it have."""
    p = Path(os.path.normpath(path))
    home = Path.home()
    write = error in (errno.EROFS, errno.EACCES)
    try:
        if write:
            if not os.access(p if p.exists() else p.parent, os.W_OK):
                return None  # you couldn't either
        elif not os.path.lexists(p):
            return None  # it never existed: programs look in many places
        elif portal_files.visible_in_sandbox(p, profile, hidden):
            p = p.resolve()  # a link the app sees, to something it doesn't
            if portal_files.visible_in_sandbox(p, profile, hidden):
                return None
    except OSError:
        return None
    if p in (home, *home.parents):
        return None
    grant = _smallest(p, write, profile, home, hidden)
    return None if grant is None or allow(profile, [grant]) == profile else grant


def _place(p: Path, home: Path) -> Grant | None:
    """The folder to allow for a file: yours by name, or the outermost one that isn't everything."""
    if p.suffix in (".tmp", ".part", ".crdownload"):
        return None  # another program is still writing it
    for name in XDG_KEYS:
        folder = user_dir(name, home)
        if p.is_relative_to(folder):
            return Grant(str(folder), folder=name)
    if p.is_relative_to(home):
        first = _first_level(p, home)
        return Grant(str(first), quiet=first.name.startswith("."))
    drive = drives.holding(p)
    if drive is not None:
        if any(m.is_relative_to(p) for m in drives.mounted_below(drive)):
            return None  # it only looked which drives there are
        first = _first_level(p, drive)
        return Grant(str(first), quiet=first in drives.private_on(drive))
    if str(p).startswith(tuple(f"{s}/" for s in _SYSTEM)) or len(p.parts) < 3:
        return None
    return Grant(str(Path(*p.parts[:3])))


def _smallest(p: Path, write: bool, profile: BwrapProfile, home: Path, hidden: list[Path] | None) -> Grant | None:
    if (grant := _place(p, home)) is None:
        return None
    grant.write = write
    if grant.folder:
        return grant
    if p.is_relative_to(home):
        if not grant.quiet:
            return None if write and profile.home_mode == "real_rw" else grant
        away = hidden_home.others(profile, home) if hidden is None else hidden
        folder = next((h for h in away if p.is_relative_to(h)), None)
        if write or folder is None or _never_offered(str(folder.relative_to(home))):
            return None
        return Grant(str(folder), quiet=True)
    if write and profile.drives == "rw":
        return None  # the drive itself is read-only
    return grant


def allow(profile: BwrapProfile, grants: list[Grant]) -> BwrapProfile:
    """The sandbox with these let in: read-only, unless the app tried to write there."""
    folders, extra, disks = dict(profile.xdg_folders), list(profile.extra_binds), profile.drives
    for g in grants:
        if g.folder == ALL_DRIVES:
            disks = "rw" if g.write else "ro"
            continue
        if g.folder:
            folders[g.folder] = "rw" if g.write or folders.get(g.folder) == "rw" else "ro"
            continue
        old = next((e for e in extra if e.host_path == g.path and not e.sandbox_path), None)
        mode = "rw" if g.write or (old is not None and old.mode == "rw") else "ro"
        extra = [e for e in extra if e is not old] + [BwrapExtraBind(host_path=g.path, mode=mode)]
    return dataclasses.replace(profile, xdg_folders=folders, extra_binds=extra, drives=disks)


# ---------------------------------------------------------------------------
# What AppArmor denied
# ---------------------------------------------------------------------------
def _logged_path(target: str) -> Path | None:
    """The file or folder behind a logged path, which has variables in it, and wildcards where Blocker
    put several files together. A backslash makes the next character an ordinary one."""
    if target.startswith("@{HOME}"):
        target = f"{Path.home()}{target.removeprefix('@{HOME}')}"
    text, at = "", 0
    while at < len(target):
        ch = target[at]
        if ch == "\\" and at + 1 < len(target):
            at += 1
            ch = target[at]
        elif ch in "*?[{@":
            text = text.rpartition("/")[0]
            break
        text += ch
        at += 1
    return Path(text) if text.startswith("/") else None


def from_apparmor(profile: AppArmorProfile, denials: list[AppArmorLogSuggestion]) -> list[tuple[Grant, str]]:
    """What an app's enforced profile kept from it, of the files you have."""
    changed = 0.0
    for file in filter(None, (profile.local_file_path, profile.file_path)):
        with contextlib.suppress(OSError):
            changed = max(changed, Path(file).stat().st_mtime)
    home, ov, out = Path.home(), profile.managed_overrides, []
    for denial in denials:
        if denial.event_type != "DENIED" or denial.sensitive_warning or denial.last_ts < changed:
            continue  # not denied, better so, or the profile was changed since
        path = _logged_path(denial.target_display)
        with contextlib.suppress(OSError):
            if path is None or not os.path.lexists(path) or path in (home, *home.parents):
                continue
            grant = _place(path, home)
            if grant is None or grant.quiet or (ov is not None and ov.xdg_access.get(grant.folder) == "deny"):
                continue
            grant.kernel = True
            grant.write = "w" in denial.suggested_rule.rstrip(",").rpartition(" ")[2]
            out.append((grant, str(path)))
    return out


def allow_in_apparmor(ov: AppArmorManagedOverrides, grants: list[Grant]) -> AppArmorManagedOverrides:
    """The rules Blocker adds to a profile, with these let in."""
    from blocker.backends.log_tuner import escape_apparmor_literal

    folders, paths, raw = dict(ov.xdg_access), list(ov.custom_paths), ov.extra_raw_rules
    for g in grants:
        if g.folder:
            folders[g.folder] = "allow_rw" if g.write or folders.get(g.folder) == "allow_rw" else "allow_ro"
            continue
        home = str(Path.home())
        inside = g.path.removeprefix(home) if g.path.startswith(f"{home}/") else ""
        rule = f"@{{HOME}}{escape_apparmor_literal(inside)}" if inside else escape_apparmor_literal(g.path)
        rules = [f"{rule}/", f"{rule}/**"] if Path(g.path).is_dir() else [rule]  # (to list it, and what is in it)
        access = "rw" if g.write else "r"
        if Path(g.path).stat().st_uid == os.getuid() and "," not in inside + g.path:
            paths = [p for p in paths if p.path not in rules]
            paths += [CustomAppArmorPath(path=r, access=access) for r in rules]
        else:  # somebody else's, as on a drive another system writes: Blocker's own rules are for yours
            lines = [line for r in rules if (line := f'"{r}" {access},') not in raw]
            raw = "\n".join(filter(None, [raw.rstrip(), *lines]))
    return dataclasses.replace(ov, xdg_access=folders, custom_paths=paths, extra_raw_rules=raw)


def concerns_you(denials: dict[str, list[AppArmorLogSuggestion]], since: float) -> bool:
    """Whether AppArmor denied anything since then that may be a file of yours: a quick look, before
    working out whose profile it was."""
    return any(
        d.event_type == "DENIED" and d.last_ts > since and (p := _logged_path(d.target_display)) and os.path.lexists(p)
        for found in denials.values()
        for d in found
        if not d.target_display.startswith(tuple(f"{s}/" for s in _SYSTEM if s != "/run"))
    )


def note_denials(apps: list[DesktopApp], profile_of, denials: dict[str, list[AppArmorLogSuggestion]]) -> list[str]:
    """Remember what AppArmor kept from these apps; returns the IDs of those that miss something new."""
    news = []
    for app in apps:
        prof = profile_of(app)
        if prof is not None and prof.mode == AppArmorMode.ENFORCE and (found := denials.get(prof.profile_name)):
            known = {(g.path, g.write) for g in load(app.app_id) if g.kernel}
            missed = [(g, p) for g, p in from_apparmor(prof, found) if not {(g.path, True), (g.path, g.write)} & known]
            if remember(app.app_id, missed):
                news.append(app.app_id)
    return news


# ---------------------------------------------------------------------------
# What was missed so far
# ---------------------------------------------------------------------------
def folder() -> Path:
    return portal_files.runtime_dir() / "blocker" / "missing"


def _file(app_id: str) -> Path:
    from blocker.backends.bwrap import _sanitize_app_id

    return folder() / f"{_sanitize_app_id(app_id)}.json"


def load(app_id: str) -> list[Grant]:
    """What an app missed, what it tried most recently first."""
    try:
        data = json.loads(_file(app_id).read_text(encoding="utf-8"))
        found = [Grant(**row) for row in data["grants"]]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    return sorted(found, key=lambda g: (g.quiet, -g.last))


def apps() -> list[str]:
    """The apps that missed something."""
    out = []
    with contextlib.suppress(OSError):
        for f in sorted(folder().glob("*.json")):
            with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
                out.append(str(json.loads(f.read_text(encoding="utf-8"))["app"]))
    return out


def forget(app_id: str) -> None:
    with contextlib.suppress(OSError):
        _file(app_id).unlink()


def remember(app_id: str, missed: list[tuple[Grant, str]]) -> list[Grant]:
    """Add (what to allow, the file it was for); returns those that are new."""
    if not missed:
        return []
    folder().mkdir(parents=True, exist_ok=True, mode=0o700)
    new = []
    with (folder() / ".lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)  # the app may be open twice
        known = {(g.path, g.kernel): g for g in load(app_id)}
        for grant, path in missed:
            key = (grant.path, grant.kernel)
            g = known.get(key)
            if g is None or (grant.write and not g.write):
                if g is None and len(known) >= MAX_GRANTS:
                    continue
                g = known[key] = dataclasses.replace(grant, names=g.names if g else [])
                new.append(g)
            name = Path(path).name
            if name not in g.names and path != g.path:
                g.names = [name, *g.names][:EXAMPLES]
            g.count += 1
            g.last = time.time()
        fresh = _file(app_id).with_suffix(f".{os.getpid()}")
        fresh.write_text(json.dumps({"app": app_id, "grants": [dataclasses.asdict(g) for g in known.values()]}))
        fresh.replace(_file(app_id))
    return new


# ---------------------------------------------------------------------------
# Listening, in the launcher of one sandbox
# ---------------------------------------------------------------------------
def _children(pid: int) -> list[int]:
    try:
        return [int(x) for x in Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]
    except (OSError, ValueError):
        return []


def find_sandbox(launcher: int) -> int | None:
    """A process in the sandbox that `launcher` (bwrap, or pasta with bwrap in it) has made."""

    def namespace(pid: int) -> str:
        with contextlib.suppress(OSError):
            return str(Path(f"/proc/{pid}/ns/mnt").readlink())
        return ""

    todo = [launcher]
    while todo:
        pid = todo.pop()
        kids = _children(pid)
        todo += kids
        with contextlib.suppress(OSError):
            if Path(f"/proc/{pid}/comm").read_text().strip() == "bwrap":
                for kid in kids:
                    if (inside := namespace(kid)) and inside != namespace(pid):
                        return kid
    return None


class Listener(threading.Thread):
    """Hears what one sandbox can't open for as long as it runs. Trouble here never stops the app."""

    WAIT_S = 3.0  # an app that misses one folder often looks for more

    def __init__(self, profile: BwrapProfile, launcher: int, announce: Callable[[], None]) -> None:
        super().__init__(daemon=True, name="missing-files")
        self.profile, self.launcher, self.announce = profile, launcher, announce
        self._soon: threading.Timer | None = None
        self.error = ""
        self._sock: socket.socket | None = None
        self.hidden: list[Path] | None = None

    def run(self) -> None:
        with contextlib.suppress(OSError, ValueError):
            self._listen()

    def _listen(self) -> None:
        deadline = time.monotonic() + _FIND_SANDBOX_S
        while (pid := find_sandbox(self.launcher)) is None:
            if time.monotonic() > deadline or not Path(f"/proc/{self.launcher}").exists():
                return
            time.sleep(0.01)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(str(WATCH_PATH))
            sock.sendall(json.dumps({"pid": pid}).encode() + b"\n")
            self._sock = sock
            with sock.makefile("rb") as lines:
                for line in lines:
                    msg = json.loads(line)
                    if msg.get("type") == "error":
                        self.error = str(msg.get("message", ""))
                        return
                    if msg.get("type") == "files":
                        self.heard(msg["files"])

    def stop(self) -> None:
        """The app has closed. What it missed in its last second still comes in."""
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.shutdown(socket.SHUT_WR)
            self.join(2)
        soon, self._soon = self._soon, None
        if soon is not None and soon.is_alive():
            soon.cancel()  # an app that didn't find its file may well close at once
            self.announce()

    def heard(self, files: list) -> None:
        if self.hidden is None and self.profile.home_mode in ("real_ro", "real_rw"):
            self.hidden = hidden_paths(self.profile)
        missed = []
        for path, error in files:
            grant = grant_for(str(path), int(error), self.profile, self.hidden)
            if grant is not None:
                missed.append((grant, str(path)))
        new = [g for g in remember(self.profile.app_id, missed) if not g.quiet]
        if new and (self._soon is None or not self._soon.is_alive()):
            self._soon = threading.Timer(self.WAIT_S, self.announce)
            self._soon.daemon = True
            self._soon.start()


# ---------------------------------------------------------------------------
# Saying so
# ---------------------------------------------------------------------------
CARD = "fix:"  # its card on the Review page: this and the app's ID


def short(path: str) -> str:
    home = str(Path.home())
    return f"~{path.removeprefix(home)}" if path == home or path.startswith(f"{home}/") else path


def waiting() -> list[tuple[str, str]]:
    """(app ID, name) of the apps that miss files of yours, and whose card you haven't put away."""
    from blocker.backends.desktop_apps import find_desktop_entry

    out = []
    for app_id in apps():
        if not put_away(app_id) and any(not g.quiet for g in load(app_id)):
            entry = find_desktop_entry(app_id)
            out.append((app_id, entry.name if entry is not None else app_id))
    return out


def announcement(app_name: str, grants: list[Grant]) -> tuple[str, str]:
    """(title, text) of the notification."""
    first = grants[0]
    kernel = all(g.kernel for g in grants)
    if len(grants) > 1:
        title = tr("{app} can't open some of your files").format(app=app_name)
        text = tr("Its sandbox keeps these from it: {folders}.").format(
            folders=", ".join(short(g.path) for g in grants)
        )
    elif first.write:
        title = tr("{app} can't save in {folder}").format(app=app_name, folder=short(first.path))
        text = tr("AppArmor doesn't allow it.") if kernel else tr("Its sandbox only lets it read there.")
    else:
        title = tr("{app} can't open {folder}").format(app=app_name, folder=short(first.path))
        text = tr("AppArmor doesn't allow it.") if kernel else tr("Its sandbox hides that.")
        if first.names:
            name = first.names[0]
            name = name if len(name) <= 45 else f"{name[:30]}…{name[-12:]}"  # the ending says what kind of file
            text += " " + tr("It looked for {name} there.").format(name=name)
    return title, text + " " + tr("Blocker can let it in.")


def put_away(app_id: str, now: float | None = None) -> bool:
    """You said "Not now" or "Never" to this app's card."""
    from blocker import review

    return review.is_put_away(f"{CARD}{app_id}", now)


def offer(app_id: str) -> None:
    """Tell what an app missed, and open its card when asked to. In a process of its own, because the
    app may well be closed by the time you look."""
    from blocker.backends import app_link
    from blocker.backends.desktop_apps import find_desktop_entry

    if put_away(app_id) or not load(app_id):
        return
    with (folder() / f".{portal_files.portal_app_id(app_id)}.asking").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return  # it is on the screen already
        grants = [g for g in load(app_id) if not g.quiet]
        if not grants:
            return
        entry = find_desktop_entry(app_id)
        title, text = announcement(entry.name if entry is not None else app_id, grants)
        token = app_link.ask(title, text, tr("Show in Blocker"))
    if token is not None:
        app_link.show("review", f"{CARD}{app_id}", token)


def announce(app_id: str, command: list[str]) -> None:
    """Start `offer` with the sandbox launcher's command."""
    quiet = subprocess.DEVNULL
    with contextlib.suppress(OSError):
        subprocess.Popen([*command, "--offer", app_id], start_new_session=True, stdin=quiet, stdout=quiet, stderr=quiet)


def listen(profile: BwrapProfile, launcher: int, command: list[str]) -> Listener | None:
    """Start listening for one sandbox, when it is turned on and the monitor runs."""
    if not enabled() or not supported():
        return None
    listener = Listener(profile, launcher, lambda: announce(profile.app_id, command))
    listener.start()
    return listener


def check() -> str:
    """Whether the monitor can listen on this system: "" or why not. Tries it on a sandbox of its own,
    through the sandbox launcher, because Blocker's own profile starts no sandboxes."""
    from blocker.backends.bwrap import _resolve_bwrap_exec_command

    if not supported():
        return tr("The monitor isn't running.")
    try:
        res = subprocess.run(
            [*shlex.split(_resolve_bwrap_exec_command()), "--check-files"],
            capture_output=True, text=True, timeout=20, check=False,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError) as exc:
        return str(exc)
    return "" if res.returncode == 0 else res.stderr.strip() or tr("The monitor didn't answer.")


def check_here() -> str:
    """Does the check itself (blocker-bwrap-exec --check-files)."""
    argv = ["bwrap", "--unshare-user", "--ro-bind", "/", "/", "--dev", "/dev", "sleep", "10"]
    with subprocess.Popen(argv) as proc:
        try:
            deadline = time.monotonic() + _FIND_SANDBOX_S
            while (pid := find_sandbox(proc.pid)) is None and time.monotonic() < deadline:
                time.sleep(0.02)
            if pid is None:
                return tr("This system stops sandboxes.")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(8)
                sock.connect(str(WATCH_PATH))
                sock.sendall(json.dumps({"pid": pid}).encode() + b"\n")
                msg = json.loads(sock.makefile("rb").readline() or b"{}")
                if msg.get("type") == "watching":
                    return ""
                return str(msg.get("message") or tr("The monitor didn't answer."))
        except (OSError, ValueError) as exc:
            return str(exc)
        finally:
            proc.kill()
