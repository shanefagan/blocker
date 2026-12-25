"""AppArmor was on, and isn't any more: which apps it held, what turned it off, and the way back.

An update can write the boot entry again without the options that turn AppArmor on. Everything then
starts as usual, only without it. So while AppArmor works, Blocker keeps a note of the kernel, its
boot options and the apps it holds, and compares when it doesn't. Where AppArmor never ran there is
no note, and nothing is said. No Qt.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import re
import shlex
import shutil
import subprocess
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from blocker.backends import apparmor
from blocker.backends.mac import _TOOL_PATH
from blocker.i18n import tr, trn
from blocker.models import AppArmorMode, AppArmorProfile, DesktopApp

NOTE_PATH = Path.home() / ".local" / "share" / "blocker" / "apparmor_on.json"
CMDLINE = Path("/proc/cmdline")
MODULE = Path("/sys/module/apparmor")  # there in every kernel that has AppArmor, on or off
LSM = Path("/sys/kernel/security/lsm")
KEEP_FOR = 3600  # a note that says the same is written again after this long
CARD = "apparmor-off:"  # its card on the Review page: this and the time of the note
OFF, UNLOADED, NO_TOOLS = "off", "unloaded", "no-tools"
_KEYS = ("apparmor", "lsm", "security")
_OPTION = re.compile(rf"(?<![\w.])(?:{'|'.join(_KEYS)})=[^\s\"']+")
# File with the boot options and the folder of more like it, what they are called there, and the commands that
# write the boot entries from them
_BOOT = (
    ("/etc/default/limine", "/etc/limine-entry-tool.d/*.conf", "KERNEL_CMDLINE[default]",
     ("limine-update", "limine-mkinitcpio")),
    ("/etc/sdboot-manage.conf", "", "LINUX_OPTIONS", ("sdboot-manage gen",)),
    ("/etc/default/grub", "/etc/default/grub.d/*.cfg", "GRUB_CMDLINE_LINUX_DEFAULT",
     ("update-grub", "grub-mkconfig -o /boot/grub/grub.cfg")),
)  # fmt: skip
_INSTALL = (
    ("pacman", "pacman -S apparmor"),
    ("apt", "apt install apparmor"),
    ("zypper", "zypper install apparmor-parser"),
)


@dataclass
class Note:
    """How it was when AppArmor last worked."""

    seen: float = 0.0
    kernel: str = ""
    options: list[str] = field(default_factory=list)
    enforced: int = 0  # profiles
    apps: dict[str, str] = field(default_factory=dict)  # app ID -> name, of those it held
    told: bool = False  # a notification was shown


@dataclass
class Lost:
    note: Note
    how: str  # OFF | UNLOADED | NO_TOOLS
    reason: str = ""
    steps: list[str] = field(default_factory=list)  # the way back, in words
    options: str = ""  # to copy: boot options
    command: str = ""  # ... or a command

    @property
    def key(self) -> str:
        return f"{CARD}{int(self.note.seen)}"

    @property
    def title(self) -> str:
        return {
            OFF: tr("AppArmor is off"),
            UNLOADED: tr("AppArmor holds nothing"),
            NO_TOOLS: tr("AppArmor's tools are gone"),
        }[self.how]

    def since(self, apps: int) -> str:
        from blocker.problems import ago

        when = ago(self.note.seen)
        if self.how == NO_TOOLS:
            return tr("Its profiles hold until the next start, and then nothing loads them.")
        if not apps:
            return tr("It still worked {when}. None of your apps relied on it.").format(when=when)
        text = trn(
            "It still worked {when}. {n} app has less protection since.",
            "It still worked {when}. {n} apps have less protection since.",
            apps,
        )
        return text.format(when=when, n=apps)


# ---------------------------------------------------------------------------
# The note
# ---------------------------------------------------------------------------
def load() -> Note | None:
    with contextlib.suppress(OSError, ValueError, TypeError, AttributeError):
        data = json.loads(NOTE_PATH.read_text(encoding="utf-8"))
        known = {f.name for f in dataclasses.fields(Note)}
        note = Note(**{k: v for k, v in data.items() if k in known})
        return dataclasses.replace(note, seen=float(note.seen), apps=dict(note.apps), options=list(note.options))
    return None


def _save(note: Note) -> None:
    with contextlib.suppress(OSError):
        NOTE_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = NOTE_PATH.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(dataclasses.asdict(note), fh, indent=1)
        tmp.replace(NOTE_PATH)


def boot_options() -> list[str]:
    """Those of the running kernel's options that decide about AppArmor. The last one of a kind counts."""
    found: dict[str, str] = {}
    with contextlib.suppress(OSError):
        for word in CMDLINE.read_text(encoding="utf-8", errors="replace").split():
            key, _, value = word.partition("=")
            if key in _KEYS and value:
                found[key] = word
    return [found[k] for k in _KEYS if k in found]


def _confined(running: dict[str, list[tuple[int, str]]]) -> bool:
    return any(label not in ("", "unconfined") for found in running.values() for _pid, label in found)


def state(running: dict[str, list[tuple[int, str]]] | None = None) -> str:
    """ "" while AppArmor holds its profiles, otherwise what is wrong."""
    if not apparmor.is_apparmor_lsm_enabled():
        return OFF
    if not apparmor.APPARMOR_DIR.is_dir() or not shutil.which("apparmor_parser", path=_TOOL_PATH):
        return NO_TOOLS
    _active, service = apparmor.is_apparmor_service_active()
    if service not in ("inactive", "failed"):
        return ""
    # Something else may have loaded them, so only a system where nothing at all is confined counts
    return "" if _confined(apparmor.scan_running_processes() if running is None else running) else UNLOADED


def held(apps: Iterable[DesktopApp], profiles: dict[str, AppArmorProfile]) -> dict[str, str]:
    """The apps that AppArmor holds, alone or on top of their sandbox."""
    from blocker.backends.risk import protection_label

    return {a.app_id: a.name for a in apps if protection_label(a, profiles) in ("Kernel", "Sandbox + kernel")}


def look(
    apps: list[DesktopApp] | None = None,
    profiles: dict[str, AppArmorProfile] | None = None,
    running: dict[str, list[tuple[int, str]]] | None = None,
) -> Lost | None:
    """None while AppArmor works, and then the note is brought up to date. Without `apps` those in the
    note stay: that is cheap enough for every login."""
    note, how = load(), state(running)
    if how:
        return explain(note, how) if note is not None else None
    if note is None and not profiles:
        return None
    new = Note(time.time(), os.uname().release, boot_options(), *((note.enforced, note.apps) if note else (0, {})))
    if apps is not None and profiles is not None:
        new.enforced = sum(not p.is_disabled and p.mode == AppArmorMode.ENFORCE for p in profiles.values())
        new.apps = held(apps, profiles)
    if not new.enforced:
        with contextlib.suppress(OSError):
            NOTE_PATH.unlink(missing_ok=True)  # nothing to lose any more
        return None
    if note is None or new.seen - note.seen > KEEP_FOR or dataclasses.replace(new, seen=note.seen) != note:
        _save(new)
    return None


# ---------------------------------------------------------------------------
# Why, and what to do
# ---------------------------------------------------------------------------
def _on(option: str) -> bool:
    key, _, value = option.partition("=")
    return "apparmor" in value.split(",") if key == "lsm" else value in ("1", "y", "Y", "apparmor")


@dataclass
class Place:
    """Where boot options are kept."""

    file: Path
    more: list[Path]
    name: str
    command: str

    def _options(self) -> list[tuple[Path, str]]:
        """The options about AppArmor in these files, not counting comments. What comes later counts."""
        found = []
        for path in (self.file, *self.more):
            with contextlib.suppress(OSError):
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                text = "\n".join(x for x in lines if not x.lstrip().startswith("#"))
                found += [(path, m.group()) for m in _OPTION.finditer(text)]
        return found

    def file_with(self, options: list[str]) -> Path | None:
        """The file that has all of these, or others that do the same: the order in lsm= may differ."""
        found = {}
        for path, option in self._options():
            key = option.partition("=")[0]
            wanted = next((o for o in options if o.startswith(f"{key}=")), None)
            if wanted is not None and (option == wanted or (_on(option) and _on(wanted))):
                found[key] = path
            else:
                found.pop(key, None)
        return next(iter(found.values())) if options and len(found) == len(options) else None


def _place() -> Place | None:
    """Where this computer's boot options are kept, if that is certain."""
    found = []
    for file, more, name, commands in _BOOT:
        run = next((c for c in commands if shutil.which(c.split()[0], path=_TOOL_PATH)), "")
        if Path(file).is_file() and run:
            folder, _, names = more.rpartition("/")
            found.append(Place(Path(file), sorted(Path(folder).glob(names)) if more else [], name, f"sudo {run}"))
    return found[0] if len(found) == 1 else None


def explain(note: Note, how: str) -> Lost:
    lost = Lost(note, how)
    if how == NO_TOOLS:
        lost.reason = tr("The package with apparmor_parser isn't installed any more.")
        run = next((c for tool, c in _INSTALL if shutil.which(tool)), "")
        lost.command = f"sudo {run}" if run else ""
        lost.steps = [
            tr("Run: {command}").format(command=lost.command) if run else tr("Install AppArmor's tools again.")
        ]
        return lost
    if how == UNLOADED:
        lost.reason = tr("It runs, but its service didn't load the profiles when the computer started.")
        lost.command = "sudo systemctl enable --now apparmor"
        lost.steps = [
            tr("Run: {command}").format(command=lost.command),
            tr("If that fails, this says why: {command}").format(command="systemctl status apparmor"),
        ]
        return lost
    kernel, options = os.uname().release, boot_options()
    if not MODULE.exists():
        lost.reason = tr("This kernel was built without AppArmor: {kernel}.").format(kernel=kernel)
        lost.steps = [tr("Start the kernel you had before: {kernel}.").format(kernel=note.kernel)]
        return lost
    gone = [o for o in note.options if _on(o) and o not in options]
    against = [o for o in options if not _on(o)]
    if gone:
        lost.reason = tr("The computer started without the boot options that turn it on.")
    elif against:
        lost.reason = tr("A boot option turns it off: {option}").format(option=" ".join(against))
    else:
        lost.reason = tr("The kernel is another one, and it doesn't turn AppArmor on by itself: {kernel}.").format(
            kernel=kernel
        )
        with contextlib.suppress(OSError):
            now = [x for x in LSM.read_text(encoding="utf-8").strip().split(",") if x not in ("", "capability")]
            at = now.index("bpf") if "bpf" in now else len(now)
            gone = ["lsm=" + ",".join([*now[:at], "apparmor", *now[at:]])]
    place = _place()
    has = place.file_with(gone) if place is not None else None
    # What is in no file is only in the boot entry, and goes when that is written again
    remove = [(o, place.file_with([o]) if place is not None else None) for o in against]
    remove = [(o, path) for o, path in remove if place is None or path is not None]
    if place is not None and (has or not gone) and not remove:
        text = (
            tr("They are still in {file}, so only the boot entries miss them. Write those again: {command}")
            if gone
            else tr("It isn't in {file}, so only the boot entries have it. Write those again: {command}")
        )
        lost.command = place.command
        lost.steps = [text.format(file=has or place.file, command=place.command)]
    else:

        def where(path: Path | None) -> str:
            if place is None:
                return tr("your boot loader's options")
            return tr("{file} ({name})").format(file=path or place.file, name=place.name)

        for option, path in remove:
            lost.steps.append(tr("Take this out of {where}: {options}").format(where=where(path), options=option))
        if gone and not has:
            lost.options = " ".join(gone)
            lost.steps.append(tr("Add this to {where}: {options}").format(where=where(None), options=lost.options))
        if place is not None:
            lost.command = place.command
            lost.steps.append(tr("Run: {command}").format(command=place.command))
    lost.steps.append(tr("Restart the computer."))
    return lost


# ---------------------------------------------------------------------------
# Saying so
# ---------------------------------------------------------------------------
def news(lost: Lost | None) -> Lost | None:
    """The same, unless you said that it's meant to be so."""
    from blocker import review

    return None if lost is None or review.is_put_away(lost.key) else lost


def announce(command: list[str]) -> None:
    """Show a notification, once for each time AppArmor is lost, with the sandbox launcher's command."""
    lost = news(look())
    if lost is None or lost.note.told:
        return
    _save(dataclasses.replace(lost.note, told=True))
    quiet = subprocess.DEVNULL
    with contextlib.suppress(OSError):
        subprocess.Popen([*command, "--apparmor-lost"], start_new_session=True, stdin=quiet, stdout=quiet, stderr=quiet)


def offer() -> None:
    """The notification, and Blocker's card about it when you ask (blocker-bwrap-exec --apparmor-lost)."""
    from blocker.backends import app_link

    lost = news(look())
    if lost is None:
        return
    text = f"{lost.since(len(lost.note.apps))} {lost.reason}"
    token = app_link.ask(lost.title, text, tr("Show in Blocker"))
    if token is not None:
        app_link.show("review", lost.key, token)


def launcher_command() -> list[str]:
    from blocker.backends.bwrap import _resolve_bwrap_exec_command

    return shlex.split(_resolve_bwrap_exec_command())
