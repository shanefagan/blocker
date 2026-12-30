"""CLI runner invoked by ~/.local/share/applications .desktop overrides to exec an app in bwrap."""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import shlex
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

from blocker import app_updates, problems
from blocker.backends import gone, launcher_exec, missing_files, open_outside
from blocker.backends.bwrap import _resolve_bwrap_exec_command, load_bwrap_profile_by_id
from blocker.backends.history_db import HistoryDB
from blocker.backends.sandbox_launch import notify, run_sandboxed
from blocker.i18n import tr
from blocker.models import BwrapProfile


def _probe() -> int:
    """Probe the sandbox described on stdin (JSON) and print what it could reach. For the app, which
    can't start sandboxes from inside its own AppArmor profile."""
    from blocker.backends.bwrap import bwrap_profile_from_dict
    from blocker.backends.sandbox_probe import observe

    data = json.load(sys.stdin)
    try:
        print(json.dumps(observe(bwrap_profile_from_dict(data, BwrapProfile(app_id=str(data["app_id"]))))))
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 1
    return 0


def _once(path: Path, extra: list[str]) -> int:
    """Run an app once with the profile in this file, to try it out. Nothing is saved or recorded."""
    from blocker.backends.bwrap import bwrap_profile_from_dict

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        path.unlink()
        return run_sandboxed(bwrap_profile_from_dict(data, BwrapProfile(app_id=str(data["app_id"]))), extra)
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        sys.stderr.write(f"blocker-bwrap-exec: could not start sandbox: {exc}\n")
        return 127


def _try() -> int:
    """Whether the app starts with the profile on stdin, for the app: it can't start sandboxes itself."""
    from blocker.backends.bwrap import bwrap_profile_from_dict
    from blocker.backends.sandbox_try import start_here

    try:
        data = json.load(sys.stdin)
        profile = bwrap_profile_from_dict(data["profile"], BwrapProfile(app_id=str(data["profile"]["app_id"])))
        print(json.dumps(dataclasses.asdict(start_here(profile, float(data["seconds"])))))
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 1
    return 0


def _runs_well(app_id: str) -> None:
    """It has started, so what was noted when it once didn't is over."""
    app_updates.note_worked(app_id)
    with contextlib.suppress(OSError, sqlite3.Error):
        HistoryDB().settle(problems.CLOSED, subject=app_id)


def _note_end(profile: BwrapProfile, status: int, elapsed: float) -> None:
    """An app that closes with an error at once can't have started. Its sandbox may be the reason, so the
    change that made it is marked, unless the reason is plain to see."""
    if status == 0:
        _runs_well(profile.app_id)
    elif (
        elapsed < problems.EARLY_S
        and not problems.ended_by_somebody(status)
        # Without a screen it doesn't start outside a sandbox either
        and (os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY") or not (profile.wayland or profile.x11))
    ):
        if status in (1, 126, 127) and not gone.is_there(  # Bubblewrap says 1 when there is nothing to run
            profile.app_id, [launcher_exec.program_of(profile.exec_cmd)]
        ):
            notify(
                tr("{app} isn't installed any more").format(app=profile.app_name or profile.app_id),
                tr("To take its menu entry away too: {command}").format(
                    command=f"blockerctl gone --yes {profile.app_id}"
                ),
            )
            return  # not its sandbox's fault
        HistoryDB().record_incident(
            source=problems.CLOSED,
            subject=profile.app_id,
            detail=f"Sandboxed launch exited in {elapsed:.2f}s with status {status}",
            mark_problematic=True,
        )


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--probe"]:
        return _probe()
    if args == ["--try"]:
        return _try()
    if args[:1] == ["--open"]:
        return open_outside.open_outside(args[1:])
    if args == ["--check-files"]:
        why_not = missing_files.check_here()
        sys.stderr.write(why_not)
        return 1 if why_not else 0
    if args[:1] == ["--offer"] and len(args) == 2:
        missing_files.offer(args[1])
        return 0
    if args == ["--apparmor-lost"]:
        from blocker.backends import apparmor_lost

        apparmor_lost.offer()
        return 0
    if args[:1] == ["--once"] and len(args) > 2 and args[2] == "--":
        return _once(Path(args[1]), args[3:])
    app_id = ""
    extra: list[str] = []

    i = 0
    while i < len(args):
        if args[i] == "--app-id" and i + 1 < len(args):
            app_id = args[i + 1]
            i += 2
        elif args[i] == "--":
            extra = args[i + 1 :]
            break
        else:
            extra.append(args[i])
            i += 1

    if not app_id:
        sys.stderr.write("blocker-bwrap-exec: missing --app-id\n")
        return 2

    if open_outside.inside_sandbox():  # another sandboxed app opened this one: sandboxes don't nest
        return open_outside.open_outside(extra)

    profile = load_bwrap_profile_by_id(app_id)
    if profile is None:
        sys.stderr.write(f"blocker-bwrap-exec: no saved bwrap profile for '{app_id}'\n")
        return 1

    launcher_exec.upgrade_entries()  # entries from older versions: let them outlive Blocker too
    t0 = time.monotonic()
    runner = shlex.split(_resolve_bwrap_exec_command())

    def settled() -> None:
        _runs_well(app_id)
        with contextlib.suppress(Exception):  # nothing about the app, and it must not end for it
            from blocker.backends import apparmor_lost

            apparmor_lost.announce(runner)

    try:
        returncode = run_sandboxed(profile, extra, runner=runner, lasts=(problems.SETTLED_S, settled))
    except (OSError, RuntimeError, ValueError) as exc:
        sys.stderr.write(f"blocker-bwrap-exec: could not start sandbox: {exc}\n")
        notify(tr("{app} didn't start").format(app=profile.app_name or app_id), str(exc))
        returncode = 127
    _note_end(profile, returncode, time.monotonic() - t0)
    return returncode


if __name__ == "__main__":
    raise SystemExit(main())
