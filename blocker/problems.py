"""What went wrong after a change: said so that it helps, taken back once it is over, and for an app
that doesn't start in its sandbox, which limit is the reason. No Qt."""

from __future__ import annotations

import contextlib
import os
import re
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from blocker import app_updates
from blocker.backends.history_db import ChangeRecord, HistoryDB
from blocker.backends.sandbox_try import Start
from blocker.i18n import tr, trn
from blocker.models import DEFAULT_DBUS_TALK, BwrapProfile, DesktopApp

# Where a problem was noticed (`incidents.source` in the history)
CLOSED, DENIED, BROKEN, MARKED = "bwrap_exit", "apparmor_denied", "profile_invalid", "user_flagged"

EARLY_S = 2.0  # an app that ends with an error this soon hasn't started
SETTLED_S = 10.0  # one that has run this long has
_CRASHES = {4, 5, 6, 7, 8, 11, 31}  # signals a program gets for its own mistakes
_ASKED = {1, 2, 9, 15}  # ... and those that somebody ends it with

_CLOSED = re.compile(r"exited in [\d.]+s with status (-?\d+)")
_DENIED = re.compile(r"DENIED (\S+) on (.*) for profile '")


# ---------------------------------------------------------------------------
# In words
# ---------------------------------------------------------------------------
def _signal(status: int) -> int:
    return -status if status < 0 else status - 128 if 128 < status < 192 else 0


def ended_by_somebody(status: int) -> bool:
    return _signal(status) in _ASKED


def how_it_ended(status: int) -> str:
    if _signal(status) in _CRASHES:
        return tr("it crashed")
    if status in (126, 127):
        return tr("it couldn't be started")
    return tr("it was ended") if _signal(status) else tr("it gave up with an error")


def ago(then: float, now: float | None = None) -> str:
    now = time.time() if now is None else now
    days = (time.mktime((*time.localtime(now)[:3], 0, 0, 0, 0, 0, -1)) - then) / 86400
    if days <= 0:
        return tr("today at {time}").format(time=time.strftime("%H:%M", time.localtime(then)))
    n = int(days) + 1
    return tr("yesterday") if n == 1 else trn("{n} day ago", "{n} days ago", n).format(n=n)


@dataclass
class Problem:
    change: ChangeRecord
    source: str
    app: DesktopApp | None
    title: str  # "KTorrent closed right after it started"
    detail: str
    when: float


def explain(rec: ChangeRecord, apps: list[DesktopApp] = (), now: float | None = None) -> Problem | None:  # type: ignore[assignment]
    """What is wrong since this change, None if nothing is."""
    if rec.status != "problematic":
        return None
    app = next((a for a in apps if rec.subject in (a.app_id, a.binary_name, *a.matched_apparmor)), None)
    name = app.name if app is not None else rec.subject
    mine = [i for i in rec.incidents if not i.resolved and i.source in (CLOSED, DENIED, BROKEN, MARKED)]
    last = max(mine, key=lambda i: i.detected_at, default=None)
    if last is None:
        return Problem(rec, MARKED, app, tr("This change is marked as a problem"), rec.problem_reason, rec.created_at)
    text, when = last.detail, last.detected_at
    same = sum(i.source == last.source for i in mine)
    if last.source == CLOSED:
        title = tr("{app} closed right after it started").format(app=name)
        m = _CLOSED.search(text)
        how = how_it_ended(int(m.group(1))) if m else text
        text = tr("In its sandbox, {when}: {how}.").format(when=ago(when, now), how=how)
        if same > 1:
            text += " " + trn("That was {n} time.", "That happened {n} times.", same).format(n=same)
        if updated := app_updates.suspect(rec.subject, rec.created_at, when):
            text += " " + updated
    elif last.source == DENIED:
        title = tr("AppArmor denied {app} something after this change").format(app=name)
        if m := _DENIED.search(text):
            if m.group(1) == "exec":
                text = tr("It tried to run {path}.").format(path=m.group(2))
            elif m.group(1) in ("open", "file_mmap", "getattr"):
                text = tr("It tried to open {path}.").format(path=m.group(2))
            else:
                text = f"{m.group(1)}: {m.group(2)}."
        if same > 1:
            text += " " + trn("And {n} more.", "And {n} more.", same - 1).format(n=same - 1)
    elif last.source == BROKEN:
        title = tr("The AppArmor profile {name} can't be loaded").format(name=rec.subject)
        text = tr("Until that is fixed, it limits nothing. {error}").format(error=text.rpartition(": ")[2])
    else:
        title = tr("You marked this change as a problem")
    return Problem(rec, last.source, app, title, text, when)


def last_words(problem: Problem, chars: int = 1200) -> str:
    """What the app printed when it closed, from the log of a start in Blocker or the desktop's journal."""
    from blocker.backends.bwrap import LOG_DIR, _sanitize_app_id

    if problem.source != CLOSED:
        return ""
    app_id, when = problem.change.subject, problem.when
    log = LOG_DIR / f"{_sanitize_app_id(app_id)}.log"
    with contextlib.suppress(OSError):
        if abs(log.stat().st_mtime - when) < 5:
            return log.read_text(encoding="utf-8", errors="replace").strip()[-chars:]
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        unit = f"app-*{app_id.replace('-', '*')}*"
        around = [f"--since=@{int(when) - 5}", f"--until=@{int(when) + 2}"]
        res = subprocess.run(
            ["journalctl", "--user", "--no-pager", "-q", "-o", "cat", "-u", unit, *around],
            capture_output=True, text=True, errors="replace", timeout=5, check=False,
        )  # fmt: skip
        said = [x for x in res.stdout.splitlines() if not re.match(r"(Start|Stopp|Main process|app-)", x)]
        return "\n".join(said).strip()[-chars:]
    return ""


def open_problems(changes: list[ChangeRecord], apps: list[DesktopApp]) -> list[Problem]:
    """One for each app or profile, the newest."""
    out: dict[str, Problem] = {}
    for rec in changes:
        if rec.can_revert and rec.subject not in out and (problem := explain(rec, apps)) is not None:
            out[rec.subject] = problem
    return list(out.values())


# ---------------------------------------------------------------------------
# Over
# ---------------------------------------------------------------------------
def _started(pid: int) -> float:
    """When a process started, 0 if that can't be told."""
    try:
        ticks = int(Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rpartition(")")[2].split()[19])
        uptime = float(Path("/proc/uptime").read_text(encoding="ascii").split()[0])
    except (OSError, ValueError, IndexError):
        return 0.0
    return time.time() - uptime + ticks / os.sysconf("SC_CLK_TCK")


def settle_running(db: HistoryDB, apps: list[DesktopApp], started: Callable[[int], float] = _started) -> None:
    """An app that is running in its sandbox now, started after it once didn't: that is over."""
    by_id = {a.app_id: a for a in apps if a.is_bwrap_overridden and a.running_pids}
    if not by_id:
        return
    now = time.time()
    for rec in db.list_changes(limit=100):
        app = by_id.get(rec.subject)
        if app is None or rec.status != "problematic":
            continue
        last = max((i.detected_at for i in rec.incidents if i.source == CLOSED and not i.resolved), default=0.0)
        outside = {gap.pid for gap in app.outside_sandbox}
        inside = [started(pid) for pid, _label in app.running_pids if pid not in outside]
        if last and any(last < t < now - SETTLED_S for t in inside):
            db.settle(CLOSED, change_id=rec.id)


# ---------------------------------------------------------------------------
# Why
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Step:
    """One limit fewer. `text` goes on after "It may"."""

    text: str
    change: Callable[[BwrapProfile], BwrapProfile]


def steps(profile: BwrapProfile) -> list[Step]:
    """The limits of this sandbox that can keep an app from starting, the least harm in lifting them first.
    Your keys, other apps' private data and an unfiltered D-Bus aren't among them."""
    usual = [n for n in DEFAULT_DBUS_TALK if n not in profile.dbus_talk]
    known: list[tuple[bool, str, dict]] = [
        (not profile.gpu_dri, tr("use the graphics card"), {"gpu_dri": True}),
        (not profile.wayland, tr("show windows with Wayland"), {"wayland": True}),
        (not profile.audio_pipewire, tr("play and record sound"), {"audio_pipewire": True}),
        (
            not profile.dbus_session or bool(usual),
            tr("talk to the usual services of your desktop"),
            {"dbus_session": True, "dbus_talk": [*profile.dbus_talk, *usual]},
        ),
        (profile.clear_env, tr("see environment variables"), {"clear_env": False}),
        (
            profile.home_mode not in ("real_ro", "real_rw"),
            tr("read your home folder, without keys and other apps' private data"),
            {"home_mode": "real_ro", "hide_private": True, "hide_ssh_gpg": True},
        ),
        (
            profile.home_mode != "real_rw",
            tr("change files in your home folder, without keys and other apps' private data"),
            {"home_mode": "real_rw", "hide_private": True, "hide_ssh_gpg": True},
        ),
        (profile.hide_others, tr("see other apps' settings in your home folder"), {"hide_others": False}),
        (profile.unshare_ipc, tr("share memory with other programs"), {"unshare_ipc": False}),
        (not profile.x11, tr("use X11, where apps can watch each other"), {"x11": True}),
        (not profile.dbus_system, tr("talk to services of the system"), {"dbus_system": True}),
        (profile.seccomp, tr("make rare system calls"), {"seccomp": False}),
        (
            not profile.share_net or profile.network_isolation == "pasta",
            tr("use the whole network"),
            {"share_net": True, "network_isolation": "host"},
        ),
        (
            profile.landlock_scope,
            tr("reach programs outside through abstract sockets"),
            {"landlock_scope": False},
        ),
    ]
    return [Step(text, lambda p, c=changes: replace(p, **c)) for applies, text, changes in known if applies]


@dataclass
class Finding:
    kind: str  # fine: it starts as it is | found: with `steps` | elsewhere: the sandbox isn't it | stopped
    steps: list[Step] = field(default_factory=list)
    said: str = ""

    def profile(self, profile: BwrapProfile) -> BwrapProfile:
        for step in self.steps:
            profile = step.change(profile)
        return profile


def find_reason(
    profile: BwrapProfile,
    start: Callable[[BwrapProfile], Start],
    tell: Callable[[int, int], None] = lambda _done, _of: None,
    stop: Callable[[], bool] = lambda: False,
) -> Finding:
    """Start the app with one limit fewer after the other. `tell` hears how many of how many starts are done."""
    known = steps(profile)
    most, done = 2 + 2 * len(known), 0

    def runs(tried: list[Step]) -> bool:
        nonlocal done, said
        got = start(Finding("", tried).profile(profile))
        done += 1
        tell(done, most)
        if not got.up:
            said = got.said or said
        return got.up

    said = ""
    if runs([]):
        return Finding("fine")
    first = said
    if stop() or not known:
        return Finding("stopped" if known else "elsewhere", said=first)
    if not runs(known):
        return Finding("stopped" if stop() else "elsewhere", said=said)
    for step in known:
        if stop():
            return Finding("stopped", said=first)
        if runs([step]):
            return Finding("found", [step], first)
    needed = list(known)  # it needs several: leave out one after the other, the most harmful first
    for step in reversed(known):
        if stop():
            return Finding("stopped", said=first)
        fewer = [s for s in needed if s is not step]
        if runs(fewer):
            needed = fewer
    return Finding("found", needed, first)
