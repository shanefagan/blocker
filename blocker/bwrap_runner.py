"""CLI runner invoked by ~/.local/share/applications .desktop overrides to exec an app in bwrap."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

from blocker.backends import launcher_exec, missing_files, open_outside
from blocker.backends.bwrap import _resolve_bwrap_exec_command, load_bwrap_profile_by_id
from blocker.backends.history_db import HistoryDB
from blocker.backends.sandbox_launch import notify, run_sandboxed
from blocker.i18n import tr


def _probe() -> int:
    """Probe the sandbox described on stdin (JSON) and print what it could reach. For the app, which
    can't start sandboxes from inside its own AppArmor profile."""
    from blocker.backends.bwrap import bwrap_profile_from_dict
    from blocker.backends.sandbox_probe import observe
    from blocker.models import BwrapProfile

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
    from blocker.models import BwrapProfile

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        path.unlink()
        return run_sandboxed(bwrap_profile_from_dict(data, BwrapProfile(app_id=str(data["app_id"]))), extra)
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        sys.stderr.write(f"blocker-bwrap-exec: could not start sandbox: {exc}\n")
        return 127


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--probe"]:
        return _probe()
    if args[:1] == ["--open"]:
        return open_outside.open_outside(args[1:])
    if args == ["--check-files"]:
        why_not = missing_files.check_here()
        sys.stderr.write(why_not)
        return 1 if why_not else 0
    if args[:1] == ["--offer"] and len(args) == 2:
        missing_files.offer(args[1])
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
    try:
        returncode = run_sandboxed(profile, extra, runner=shlex.split(_resolve_bwrap_exec_command()))
    except (OSError, RuntimeError, ValueError) as exc:
        sys.stderr.write(f"blocker-bwrap-exec: could not start sandbox: {exc}\n")
        notify(tr("{app} didn't start").format(app=profile.app_name or app_id), str(exc))
        returncode = 127
    elapsed = time.monotonic() - t0

    # If the sandboxed launch crashed within 2 seconds, flag the app's bwrap change as problematic
    if returncode != 0 and elapsed < 2.0:
        unit = os.environ.get("BLOCKER_SCOPE_UNIT", "")
        where = f"; see journalctl --user -u {unit}" if unit else ""
        HistoryDB().record_incident(
            source="bwrap_exit",
            subject=app_id,
            detail=f"Sandboxed launch exited in {elapsed:.2f}s with status {returncode}{where}",
            mark_problematic=True,
        )
    return returncode


if __name__ == "__main__":
    raise SystemExit(main())
