"""CLI runner invoked by ~/.local/share/applications .desktop overrides to exec an app in bwrap."""

from __future__ import annotations

import subprocess
import sys
import time

from blocker.backends.bwrap import build_bwrap_argv, load_bwrap_profile_by_id
from blocker.backends.history_db import HistoryDB


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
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

    profile = load_bwrap_profile_by_id(app_id)
    if profile is None:
        sys.stderr.write(f"blocker-bwrap-exec: no saved bwrap profile for '{app_id}'\n")
        return 1

    bwrap_argv = build_bwrap_argv(profile, extra_exec_args=extra, ensure_dirs=True)
    t0 = time.monotonic()
    res = subprocess.run(bwrap_argv, check=False)
    elapsed = time.monotonic() - t0

    # If the sandboxed launch crashed within 2 seconds, flag the app's bwrap change as problematic
    if res.returncode != 0 and elapsed < 2.0:
        HistoryDB().record_incident(
            source="bwrap_exit",
            subject=app_id,
            detail=f"Sandboxed launch exited in {elapsed:.2f}s with status {res.returncode}",
            mark_problematic=True,
        )
    return res.returncode


if __name__ == "__main__":
    raise SystemExit(main())
