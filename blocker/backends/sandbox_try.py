"""Whether an app starts in a sandbox: it is started for some seconds, and closed again."""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import signal
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from blocker.models import BwrapProfile

UP_S = 4.0  # an app that lasts this long has started: those that can't end within a moment


@dataclass
class Start:
    up: bool  # it still ran at the end, or had ended without an error
    status: int | None = None  # how it ended by itself
    said: str = ""  # the last it printed


def _descendants(pid: int) -> list[int]:
    from blocker.backends.missing_files import _children

    out, todo = [], [pid]
    while todo:
        kids = _children(todo.pop())
        out += kids
        todo += kids
    return out


def _end(proc: subprocess.Popen) -> None:
    """Close the app as a logout would, and what doesn't want to by force."""
    inside = _descendants(proc.pid)
    for how, seconds in ((signal.SIGTERM, 3.0), (signal.SIGKILL, 5.0)):
        for pid in inside:
            with contextlib.suppress(OSError):
                if how == signal.SIGKILL or Path(f"/proc/{pid}/exe").readlink().name != "bwrap":
                    os.kill(pid, how)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(seconds)
            return
    proc.kill()
    proc.wait()


def start_here(profile: BwrapProfile, seconds: float = UP_S) -> Start:
    """Raises OSError or RuntimeError when there is no sandbox to be had at all."""
    from blocker.backends.sandbox_launch import prepare_launch

    with prepare_launch(profile) as launch, tempfile.TemporaryFile() as out:
        proc = launch.start(stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
        status: int | None = None
        try:
            status = proc.wait(seconds)
        except subprocess.TimeoutExpired:
            pass
        finally:
            if status is None:
                _end(proc)
        out.seek(max(0, out.seek(0, os.SEEK_END) - 4000))
        said = out.read().decode("utf-8", "replace").strip()
    return Start(not status, status, said)


def start(profile: BwrapProfile, seconds: float = UP_S) -> Start:
    """The same from anywhere: a program under an AppArmor profile, as Blocker's window is, can't start
    sandboxes itself and has the launcher do it."""
    from blocker.backends.bwrap import _resolve_bwrap_exec_command
    from blocker.backends.sandbox_probe import _confined

    if not _confined():
        return start_here(profile, seconds)
    payload = json.dumps({"profile": dataclasses.asdict(profile), "seconds": seconds})
    cmd = [_resolve_bwrap_exec_command(), "--try"]
    res = subprocess.run(cmd, input=payload, capture_output=True, text=True, timeout=seconds + 30, check=False)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip()[-400:] or f"exit {res.returncode}")
    return Start(**json.loads(res.stdout))
