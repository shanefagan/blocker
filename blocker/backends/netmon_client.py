"""Talking to the always-on network monitor (blocker-netmon.service), without Qt."""

from __future__ import annotations

import contextlib
import json
import socket
import time
from pathlib import Path

from blocker.backends.privileged_client import HelperResult, run_helper
from blocker.helper.netmon import SOCKET_PATH

UNIT_FILES = tuple(Path(d) / "blocker-netmon.service" for d in ("/usr/lib/systemd/system", "/lib/systemd/system"))
CACHE_S = 60
_cache: tuple[float, dict] = (-CACHE_S, {})


def installed() -> bool:
    return any(p.is_file() for p in UNIT_FILES)


def running() -> bool:
    return SOCKET_PATH.exists()


def set_always_on(enabled: bool) -> HelperResult:
    """Turn the service on (now and at every boot) or off. Needs an administrator."""
    word = "Keep the network monitor on" if enabled else "Turn the network monitor off"
    return run_helper({"actions": [{"kind": "network_monitor", "description": word, "enabled": enabled}]})


def daily_totals(timeout: float = 3.0) -> dict[str, dict[str, list[int]]] | None:
    """{day: {program: [sent, received]}} for you and the system, or None when the monitor is off."""
    with contextlib.suppress(OSError, ValueError), socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(SOCKET_PATH))
        with sock.makefile("rb") as lines:
            for raw in lines:
                msg = json.loads(raw)
                if msg.get("type") == "history":
                    return msg["days"]
    return None


def recent_traffic(days: int = 30) -> dict[str, dict]:
    """{program: {tx, rx, last_seen}} over the last `days` days (asked at most once a minute)."""
    global _cache
    if time.monotonic() - _cache[0] < CACHE_S:
        return _cache[1]
    since = time.strftime("%Y-%m-%d", time.localtime(time.time() - (days - 1) * 86400))
    out: dict[str, dict] = {}
    for day, exes in ((daily_totals() if running() else None) or {}).items():
        if day < since:
            continue
        noon = time.mktime(time.strptime(day, "%Y-%m-%d")) + 43200
        for exe, (tx, rx) in exes.items():
            row = out.setdefault(exe, {"tx": 0, "rx": 0, "last_seen": 0.0})
            row["tx"] += tx
            row["rx"] += rx
            row["last_seen"] = max(row["last_seen"], min(noon, time.time()))
    _cache = (time.monotonic(), out)
    return out
