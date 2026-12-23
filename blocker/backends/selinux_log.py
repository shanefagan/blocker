"""What SELinux denied an app, from the journal. Accounts that may use sudo can read it without root."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

JOURNALS = (Path("/var/log/journal"), Path("/run/log/journal"))

_EVENT = re.compile(
    r"^(?P<ts>\d+\.\d+) .*?avc:\s+denied\s+\{ (?P<perms>[a-z0-9_ ]+) \} for (?P<rest>.*?)"
    r"scontext=(?P<source>\S+) tcontext=(?P<target>\S+) tclass=(?P<cls>\w+)(?: permissive=(?P<permissive>[01]))?"
)
_FIELD = re.compile(r'\b(\w+)=(?:"([^"]*)"|(\S+))')


@dataclass
class Denial:
    """Equal denials together. `target` is a path, the port or the type of what the app wanted."""

    permissions: str  # "open read"
    kind: str  # SELinux's class: file, tcp_socket...
    target_type: str  # http_port_t
    target: str
    only_logged: bool  # its domain doesn't enforce yet
    count: int = 0
    last_ts: float = 0.0


def _type(context: str) -> str:
    return [*context.split(":", 3), "", "", ""][2]


def _name(quoted: str | None, bare: str) -> str:
    """A path as it is. The kernel writes one with a space or an accent as hexadecimal digits."""
    if quoted is not None:
        return quoted
    try:
        return bytes.fromhex(bare).decode("utf-8", "replace").rstrip("\0")
    except ValueError:
        return bare


def parse(lines: list[str], domain: str) -> list[Denial]:
    """The denials of one domain (`blocker_kate_t`) in `journalctl -o short-unix` lines, most frequent first."""
    found: dict[tuple, Denial] = {}
    for line in lines:
        m = _EVENT.search(line)
        if m is None or _type(m["source"]) != domain:
            continue
        fields = {k: (quoted or None, bare) for k, quoted, bare in _FIELD.findall(m["rest"])}
        target = ""
        for key in ("path", "name", "dest", "src"):
            if key in fields:
                quoted, bare = fields[key]
                target = _name(quoted, bare) if key in ("path", "name") else f"port {bare}"
                break
        key = (" ".join(sorted(m["perms"].split())), m["cls"], _type(m["target"]), target, m["permissive"] == "1")
        hit = found.setdefault(key, Denial(*key))
        hit.count += 1
        hit.last_ts = max(hit.last_ts, float(m["ts"]))
    return sorted(found.values(), key=lambda d: (-d.count, -d.last_ts))


def _readable() -> bool:
    """Whether this account sees the system's messages, not only its own: journalctl doesn't say."""
    files = [f for d in JOURNALS for f in d.glob("*/system.journal")]
    return any(os.access(f, os.R_OK) for f in files)


def denials(domain: str, days: int = 7) -> list[Denial]:
    """Raises OSError where the journal can't be read."""
    if not shutil.which("journalctl"):
        raise FileNotFoundError("journalctl isn't installed")
    if not _readable():
        raise PermissionError("only an administrator's account can read the system's journal")
    command = ["journalctl", "--no-pager", "-q", "-o", "short-unix", "--since", f"{days} days ago"]
    try:
        res = subprocess.run(
            [*command, "-g", f"avc: +denied.*:{re.escape(domain)}:"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=20,
            check=False,
        )
    except subprocess.SubprocessError as exc:
        raise OSError(str(exc)) from exc
    return parse(res.stdout.splitlines(), domain)
