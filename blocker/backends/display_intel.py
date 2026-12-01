"""Unprivileged Wayland vs. XWayland display session detector using ss -x + /proc/<pid>/fd."""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
from pathlib import Path


def parse_ss_display_inodes(lines: list[str]) -> tuple[set[int], set[int]]:
    """Parse `ss -x -H` output into `(wayland_peer_inodes, x11_peer_inodes)`."""
    wl_inodes: set[int] = set()
    x11_inodes: set[int] = set()
    for line in lines:
        cols = line.split()
        if len(cols) < 8 or cols[1] != "ESTAB":
            continue
        local_addr = cols[4]
        peer_ino = cols[7]
        if not peer_ino.isdigit():
            continue
        ino = int(peer_ino)
        if "wayland-" in local_addr:
            wl_inodes.add(ino)
        elif ".X11-unix/" in local_addr:
            x11_inodes.add(ino)
    return wl_inodes, x11_inodes


def classify_display_session(has_wayland: bool, has_x11: bool, *, session_is_wayland: bool) -> str:
    """Classify a running app's display protocol: 'wayland', 'xwayland', 'x11', or ''."""
    if has_x11:
        return "xwayland" if session_is_wayland else "x11"
    if has_wayland:
        return "wayland"
    return ""


def scan_display_sessions_by_exe() -> dict[str, str]:
    """Map running executable paths to their active display protocol ('wayland', 'xwayland', 'x11')."""
    if not shutil.which("ss"):
        return {}
    try:
        res = subprocess.run(
            ["ss", "-x", "-H"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    if res.returncode != 0:
        return {}

    wl_inodes, x11_inodes = parse_ss_display_inodes(res.stdout.splitlines())
    if not wl_inodes and not x11_inodes:
        return {}

    session_is_wayland = os.environ.get("XDG_SESSION_TYPE", "").lower() == "wayland" or bool(
        os.environ.get("WAYLAND_DISPLAY")
    )
    exe_flags: dict[str, tuple[bool, bool]] = {}
    proc = Path("/proc")
    with contextlib.suppress(OSError):
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                exe_real = str((entry / "exe").readlink()).removesuffix(" (deleted)")
                fds = list((entry / "fd").iterdir())
            except OSError:
                continue

            has_wl = False
            has_x11 = False
            for fd in fds:
                try:
                    target = str(fd.readlink())
                except OSError:
                    continue
                if not (target.startswith("socket:[") and target.endswith("]")):
                    continue
                with contextlib.suppress(ValueError):
                    ino = int(target[8:-1])
                    if ino in wl_inodes:
                        has_wl = True
                    if ino in x11_inodes:
                        has_x11 = True

            if has_wl or has_x11:
                prev_wl, prev_x11 = exe_flags.get(exe_real, (False, False))
                exe_flags[exe_real] = (prev_wl or has_wl, prev_x11 or has_x11)

    out: dict[str, str] = {}
    for exe, (has_wl, has_x11) in exe_flags.items():
        mode = classify_display_session(has_wl, has_x11, session_is_wayland=session_is_wayland)
        if mode:
            out[exe] = mode
    return out
