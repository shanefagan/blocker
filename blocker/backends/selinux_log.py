"""What SELinux denied an app, from the journal, and what that says about its limits. Accounts that may
use sudo can read it without root.

A denial is one of three things: a limit you chose doing its job (`Found.tried`), something the app would be
denied without Blocker too, or a right that Blocker's domain for the app should have and lacks (`Found.amiss`).
The kernel knows the difference between the last two: it says what an ordinary app may do.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from blocker.backends import selinux
from blocker.helper import selinux_module as sm
from blocker.models import DesktopApp

DAYS = 7
JOURNALS = (Path("/var/log/journal"), Path("/run/log/journal"))

_EVENT = re.compile(
    r"^(?P<ts>\d+\.\d+) .*?avc:\s+denied\s+\{ (?P<perms>[a-z0-9_ ]+) \} for (?P<rest>.*?)"
    r"scontext=(?P<source>\S+) tcontext=(?P<target>\S+) tclass=(?P<cls>\w+)(?: permissive=(?P<permissive>[01]))?"
)
# Where the kernel's audit messages are: the first finds them without reading the whole journal. Without
# auditd they are among the kernel's own messages, and there may be both.
_WHERE = ("_AUDIT_TYPE=1400", "+", "_TRANSPORT=kernel")
_FROM_KERNEL = re.compile(r"^\S+ \S+ kernel: ")
_TYPES = {"camera": ("v4l_device_t",), "usb": ("usb_device_t",), "keys": ("ssh_home_t", "gpg_secret_t")}
_LIMIT_OF_TYPE = {kind: limit for limit, kinds in _TYPES.items() for kind in kinds}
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
    context: str = ""  # the target's whole context


@dataclass
class Tried:
    """How often an app ran into one limit."""

    count: int = 0
    last_ts: float = 0.0


@dataclass
class Found:
    tried: dict[str, Tried] = field(default_factory=dict)  # limit -> how often the app ran into it
    amiss: list[Denial] = field(default_factory=list)  # no limit asks for these, and other apps may do them
    since: float = 0.0  # its limits are as they are since then
    unreadable: str = ""  # why there is nothing to say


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


def parse(lines: list[str], domain: str, since: float = 0.0) -> list[Denial]:
    """The denials of one domain (`blocker_kate_t`) in `journalctl -o short-unix` lines, most frequent first."""
    found: dict[tuple, Denial] = {}
    for line in lines:
        m = _EVENT.search(line)
        if m is None or _type(m["source"]) != domain or float(m["ts"]) < since:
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
        hit.context = m["target"]
    return sorted(found.values(), key=lambda d: (-d.count, -d.last_ts))


def _readable() -> bool:
    """Whether this account sees the system's messages, not only its own: journalctl doesn't say."""
    files = [f for d in JOURNALS for f in d.glob("*/system.journal")]
    return any(os.access(f, os.R_OK) for f in files)


def _read(domain: str, days: int) -> list[str]:
    """The log's lines about a domain, given as a regular expression. OSError where it can't be read."""
    if not shutil.which("journalctl"):
        raise FileNotFoundError("journalctl isn't installed")
    if not _readable():
        raise PermissionError("only an administrator's account can read the system's journal")
    command = ["journalctl", "--no-pager", "-q", "-o", "short-unix", "--since", f"{days} days ago"]
    try:
        res = subprocess.run(
            [*command, "-g", f"avc: +denied.*:{domain}:", *_WHERE],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=20,
            check=False,
        )
    except subprocess.SubprocessError as exc:
        raise OSError(str(exc)) from exc
    lines = res.stdout.splitlines()
    return [line for line in lines if not _FROM_KERNEL.match(line)] or lines


def denials(domain: str, days: int = DAYS) -> list[Denial]:
    """Raises OSError where the journal can't be read."""
    return parse(_read(re.escape(domain), days), domain)


# ---------------------------------------------------------------------------
# What it says about an app's limits
# ---------------------------------------------------------------------------
def limit_of(d: Denial, domain: str) -> str:
    """The limit that denies this, or '' when none of them does."""
    if d.target_type == domain:
        return "network" if d.kind in sm.SOCKETS and "create" in d.permissions.split() else ""
    return _LIMIT_OF_TYPE.get(d.target_type, "")


def _on_purpose(d: Denial) -> bool:
    """Taking over programs outside its domain is what no app with limits may do."""
    return d.target_type == "unconfined_t" and d.kind == "process"


def _others_may(d: Denial, domain: str) -> bool:
    """Whether the kernel denies this to the app's domain, and not to an app without limits."""
    own, app = ":".join(selinux.own_context()), selinux.domain(domain.removesuffix("_t"))
    if not own or not app:
        return False
    to_itself = d.target_type == domain
    with contextlib.suppress(OSError, ValueError, IndexError):
        return any(
            not selinux.allowed(app, app if to_itself else d.context, d.kind, perm)[0]
            and selinux.allowed(own, own if to_itself else d.context, d.kind, perm)[0]
            for perm in d.permissions.split()
        )
    return False


def _sort_out(denied: list[Denial], limits: list[str], domain: str) -> Found:
    out = Found()
    for d in denied:
        if limit := limit_of(d, domain):
            if limit in limits:
                hit = out.tried.setdefault(limit, Tried())
                hit.count += d.count
                hit.last_ts = max(hit.last_ts, d.last_ts)
        elif not _on_purpose(d) and _others_may(d, domain):
            out.amiss.append(d)
    return out


def look(apps: list[DesktopApp], days: int = DAYS) -> None:
    """Fill in `app.selinux.found` for the apps SELinux limits. Reads the log only when there are any."""
    layers = [app.selinux for app in apps if app.selinux is not None and app.selinux.limits]
    if not layers:
        return
    try:
        lines = _read("blocker_[a-z0-9_]+_t", days)
    except OSError as exc:
        for layer in layers:
            layer.found = Found(unreadable=str(exc))
        return
    for layer in layers:
        name = sm.module_name(layer.programs[0])
        since = 0.0
        with contextlib.suppress(OSError):
            since = (sm.STORE / f"{name}.json").stat().st_mtime  # what was denied before says nothing now
        layer.found = _sort_out(parse(lines, f"{name}_t", since), layer.limits, f"{name}_t")
        layer.found.since = since
