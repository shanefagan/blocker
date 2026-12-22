# ruff: noqa: PTH115, PTH208
"""Which process has which sockets and devices open, from /proc/<pid>/fd.

Plain os calls rather than pathlib: this goes through every open file of every process, once a
second while the app shows live traffic.
"""

from __future__ import annotations

import os
from collections.abc import Iterator


def _open_files(proc: str) -> Iterator[tuple[int, str, list[str]]]:
    """(pid, program, what its file descriptors point to) of each process you may look into."""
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
        targets = []
        for fd in fds:
            try:
                targets.append(os.readlink(f"{fd_dir}/{fd}"))
            except OSError:
                continue
        yield int(pid), exe, targets


def process_sockets(proc: str = "/proc") -> Iterator[tuple[int, str, list[int]]]:
    """(pid, program, socket inodes) of each process with a socket."""
    for pid, exe, targets in _open_files(proc):
        inodes = [int(t[8:-1]) for t in targets if t.startswith("socket:[") and t[8:-1].isdigit()]
        if inodes:
            yield pid, exe, inodes


def process_devices(proc: str = "/proc") -> Iterator[tuple[int, str, list[str]]]:
    """(pid, program, devices) of each process with a camera or sound device open."""
    for pid, exe, targets in _open_files(proc):
        if devices := [t for t in targets if t.startswith(("/dev/video", "/dev/snd/"))]:
            yield pid, exe, devices
