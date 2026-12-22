"""Opening a link or file from inside a sandbox: ask the desktop to do it, outside.

An app started by a sandboxed app inherits its sandbox. A link clicked in Kate would start a browser
that sees none of your profile, or can't start, and a wrapped launcher never can, since sandboxes
don't nest. Both come here instead, and the OpenURI portal opens the file or link with your default
app, with that app's own limits:

- `blocker-bwrap-exec`, which wrapped launchers run, notices it is inside a sandbox.
- In a sandbox, the launchers of browsers and mail apps run `blocker-bwrap-exec --open`.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

from blocker.backends.portal_files import runtime_dir

MARKER = "BLOCKER_SANDBOX"  # set in every sandbox: how the runner knows it is inside one
_LINK_HANDLER = re.compile(r"^MimeType=.*x-scheme-handler/(https?|mailto)\b", re.MULTILINE)
WAIT_S = 300  # the portal closes its "open with" question when the caller goes away
KEEP_S = 86400
_PORTAL = "org.freedesktop.portal.Desktop"


def inside_sandbox() -> bool:
    return bool(os.environ.get(MARKER))


def link_launchers(runner: str, own: str, real_home: bool) -> list[tuple[str, str]]:
    """(changed copy, launcher it replaces in the sandbox) for every app that handles links but `own`."""
    dirs = [Path("/usr/local/share/applications"), Path("/usr/share/applications")]
    if real_home:
        dirs.append(Path.home() / ".local" / "share" / "applications")
    folder = runtime_dir() / "blocker" / "links"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    out = []
    for i, base in enumerate(dirs):
        for launcher in sorted(base.glob("*.desktop")) if base.is_dir() else []:
            with contextlib.suppress(OSError, UnicodeDecodeError):
                text = launcher.read_text(encoding="utf-8")
                if launcher.name == own or launcher.is_symlink() or not _LINK_HANDLER.search(text):
                    continue
                text = re.sub(r"^Exec=.*$", lambda _m: f"Exec={runner} --open %U", text, flags=re.MULTILINE)
                text = re.sub(r"^DBusActivatable=.*$", "DBusActivatable=false", text, flags=re.MULTILINE)
                copy = folder / f"{i}-{launcher.name}"
                if not copy.exists() or copy.read_text(encoding="utf-8") != text:
                    fresh = copy.with_suffix(f".{os.getpid()}")  # running sandboxes keep the old one
                    fresh.write_text(text, encoding="utf-8")
                    fresh.replace(copy)
                out.append((str(copy), str(launcher)))
    return out


def _share(path: Path) -> Path:
    """A path the desktop can open too. The sandbox's /tmp is its own, so files there (what Ark
    unpacks to show you) are copied to your cache, read-only because changes wouldn't get back."""
    if not str(path).startswith("/tmp/"):  # noqa: S108  # nosec B108
        return path
    base = Path.home() / ".cache" / "blocker" / "opened"
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    for old in base.iterdir():
        with contextlib.suppress(OSError):
            if old.stat().st_mtime < time.time() - KEEP_S:
                shutil.rmtree(old, ignore_errors=True)
    copy = Path(tempfile.mkdtemp(dir=base)) / path.name
    if path.is_dir():
        shutil.copytree(path, copy, symlinks=True)
    else:
        shutil.copyfile(path, copy)
        copy.chmod(0o400)
    return copy


def open_outside(targets: list[str]) -> int:
    """Open each link or file with the desktop's default app. 0 when all were taken on."""
    from blocker.backends.portal_files import _local_path

    if not targets:
        sys.stderr.write("An app inside a sandbox can open files and links in other apps, but not start them empty.\n")
        return 1
    failed = 0
    for target in targets:
        path = _local_path(target)
        try:
            if path is not None:
                _call("OpenFile", path=_share(path.resolve()))
            elif "://" in target or target.startswith("mailto:"):
                _call("OpenURI", uri=target)
            else:
                raise OSError("no such file")
        except Exception as exc:  # noqa: BLE001 - no portal, a refusal, a vanished file: say which and go on
            sys.stderr.write(f"Could not open {target} outside the sandbox: {exc}\n")
            failed += 1
    return 1 if failed else 0


def _call(method: str, *, uri: str = "", path: Path | None = None) -> None:
    from jeepney import DBusAddress, MatchRule, MessageType, message_bus, new_method_call
    from jeepney.io.blocking import Proxy, open_dbus_connection

    portal = DBusAddress("/org/freedesktop/portal/desktop", bus_name=_PORTAL, interface=f"{_PORTAL[:-8]}.OpenURI")
    with open_dbus_connection(bus="SESSION", enable_fds=True) as conn:
        rule = MatchRule(type="signal", interface=f"{_PORTAL[:-8]}.Request", member="Response")
        Proxy(message_bus, conn).AddMatch(rule)
        with conn.filter(rule) as responses:
            if path is None:
                call = new_method_call(portal, method, "ssa{sv}", ("", uri, {}))
                reply = conn.send_and_get_reply(call, timeout=10)
            else:
                fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
                try:
                    reply = conn.send_and_get_reply(
                        new_method_call(portal, method, "sha{sv}", ("", fd, {})), timeout=10
                    )
                finally:
                    os.close(fd)
            if reply.header.message_type is not MessageType.method_return:
                raise RuntimeError(str(reply.body[0]) if reply.body else "the portal refused")
            handle, deadline = reply.body[0], time.monotonic() + WAIT_S
            while (left := deadline - time.monotonic()) > 0:
                signal = conn.recv_until_filtered(responses, timeout=left)
                if signal.header.fields.get(1) == handle:
                    if signal.body[0] == 2:
                        raise RuntimeError("the desktop couldn't open it")
                    return  # opened, or you closed the question
