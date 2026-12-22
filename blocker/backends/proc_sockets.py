# ruff: noqa: PTH115, PTH208
"""Which process has which sockets open, from /proc/<pid>/fd.

Plain os calls rather than pathlib: this goes through every open file of every process, once a
second while the app shows live traffic.
"""

from __future__ import annotations

import os
from collections.abc import Iterator


def process_sockets(proc: str = "/proc") -> Iterator[tuple[int, str, list[int]]]:
    """(pid, program, socket inodes) of each process you may look into and that has a socket."""
    try:
        pids = [name for name in os.listdir(proc) if name.isdigit()]
    except OSError:
        return
    for pid in pids:
        fd_dir = f"{proc}/{pid}/fd"
        try:
            exe = os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        inodes = []
        for fd in fds:
            try:
                target = os.readlink(f"{fd_dir}/{fd}")
            except OSError:
                continue
            if target.startswith("socket:[") and target[8:-1].isdigit():
                inodes.append(int(target[8:-1]))
        if inodes:
            yield int(pid), exe, inodes
