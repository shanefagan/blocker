"""What this desktop hands to any app, and tagging a sandbox so the compositor holds back.

Wayland itself lets no app see another's windows, but compositors offer extra interfaces for
taskbars, screenshot tools and remote control. Sway and other wlroots desktops, and KWin from
Plasma 6.8 on, offer them to every app except those in a sandbox, which they recognise by a
"security context": a socket of its own the sandbox launcher asked for. Flatpak makes one for its
apps; this does the same for Blocker's sandboxes. The few messages needed are written by hand, so
there is no Wayland library to depend on.

https://wayland.app/protocols/security-context-v1
"""

from __future__ import annotations

import contextlib
import os
import re
import secrets
import socket
import struct
import time
from dataclasses import dataclass
from pathlib import Path

ENGINE = "com.performativenonsense.blocker"
MANAGER = "wp_security_context_manager_v1"
TIMEOUT_S = 2.0
CAPTURE, INPUT, CLIPBOARD, WINDOWS = "capture", "input", "clipboard", "windows"
POWERS = {
    "zkde_screencast_unstable_v1": CAPTURE,
    "zwlr_screencopy_manager_v1": CAPTURE,
    "ext_image_copy_capture_manager_v1": CAPTURE,
    "zwlr_export_dmabuf_manager_v1": CAPTURE,
    "org_kde_kwin_fake_input": INPUT,
    "zwlr_virtual_pointer_manager_v1": INPUT,
    "zwp_virtual_keyboard_manager_v1": INPUT,
    "zwlr_data_control_manager_v1": CLIPBOARD,
    "ext_data_control_manager_v1": CLIPBOARD,
    "org_kde_plasma_window_management": WINDOWS,
    "zwlr_foreign_toplevel_manager_v1": WINDOWS,
    "ext_foreign_toplevel_list_v1": WINDOWS,
}


class WaylandError(Exception):
    """The compositor didn't answer, or refused."""


@dataclass(frozen=True)
class Desktop:
    """What the compositor offers an app that isn't in a sandbox, without asking you."""

    powers: frozenset[str] = frozenset()
    can_tag: bool = False  # it can hold these back from a sandbox


def display_path() -> Path | None:
    """The compositor's socket, or None outside a Wayland session."""
    name = os.environ.get("WAYLAND_DISPLAY", "")
    if not name:
        return None
    return Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")) / name  # an absolute name stays itself


def _string(text: str) -> bytes:
    raw = text.encode() + b"\0"
    return struct.pack("=I", len(raw)) + raw + bytes(-len(raw) % 4)


def _read_string(body: bytes, at: int) -> tuple[str, int]:
    (size,) = struct.unpack_from("=I", body, at)
    text = body[at + 4 : at + 4 + max(size - 1, 0)].decode("utf-8", errors="replace")
    return text, at + 4 + size + (-size % 4)


class _Connection:
    """Just enough of a Wayland client: requests out, and the registry, `done` and errors in."""

    DISPLAY, REGISTRY = 1, 2

    def __init__(self, path: Path) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        self.sock.settimeout(TIMEOUT_S)
        self.last_id = self.REGISTRY
        self.buffer = b""
        self.globals: dict[str, tuple[int, int]] = {}  # interface -> (name, version)
        try:
            self.sock.connect(str(path))
            self.send(self.DISPLAY, 1, struct.pack("=I", self.REGISTRY))  # get_registry
            self.roundtrip()
        except (OSError, struct.error) as exc:
            self.sock.close()
            raise WaylandError(str(exc) or "no answer") from exc
        except WaylandError:
            self.sock.close()
            raise

    def __enter__(self) -> _Connection:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.sock.close()

    def new_id(self) -> int:
        self.last_id += 1
        return self.last_id

    def send(self, obj: int, opcode: int, body: bytes = b"", fds: tuple[int, ...] = ()) -> None:
        message = struct.pack("=II", obj, (8 + len(body)) << 16 | opcode) + body
        if fds:
            socket.send_fds(self.sock, [message], list(fds))
        else:
            self.sock.sendall(message)

    def roundtrip(self) -> None:
        """Wait until the compositor has handled everything sent so far."""
        callback = self.new_id()
        self.send(self.DISPLAY, 0, struct.pack("=I", callback))  # sync
        while True:
            while len(self.buffer) >= 8:
                obj, word = struct.unpack_from("=II", self.buffer)
                size, opcode = word >> 16, word & 0xFFFF
                if size < 8:
                    raise WaylandError("malformed message")
                if len(self.buffer) < size:
                    break
                body, self.buffer = self.buffer[8:size], self.buffer[size:]
                if obj == callback:
                    return
                if obj == self.DISPLAY and opcode == 0:
                    raise WaylandError(_read_string(body, 8)[0])
                if obj == self.REGISTRY and opcode == 0:
                    interface, at = _read_string(body, 4)
                    self.globals[interface] = (
                        struct.unpack_from("=I", body)[0],
                        struct.unpack_from("=I", body, at)[0],
                    )
            chunk = self.sock.recv(65536)
            if not chunk:
                raise WaylandError("the compositor closed the connection")
            self.buffer += chunk

    def bind(self, interface: str, version: int = 1) -> int:
        name, _offered = self.globals[interface]
        obj = self.new_id()
        self.send(self.REGISTRY, 0, struct.pack("=I", name) + _string(interface) + struct.pack("=II", version, obj))
        return obj


def look() -> Desktop | None:
    """What the desktop offers this very process, which is what it offers any app outside a sandbox.
    None when there is no Wayland session or it doesn't answer."""
    path = display_path()
    if path is None:
        return None
    try:
        with _Connection(path) as conn:
            offered = conn.globals
    except (WaylandError, OSError):
        return None
    return Desktop(frozenset(POWERS[i] for i in offered if i in POWERS), MANAGER in offered)


def sweep_sockets(folder: Path, older_than: float = 60.0) -> None:
    """Remove socket files of launchers that were killed: nobody listens on them any more. (A new one
    is left alone: an app starting at the same moment may not listen yet.)"""
    for path in folder.iterdir():
        with contextlib.suppress(OSError):
            if time.time() - path.stat().st_mtime < older_than:
                continue
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.2)
            try:
                probe.connect(str(path))
            except ConnectionRefusedError:
                with contextlib.suppress(OSError):
                    path.unlink()
            except OSError:
                pass


def can_tag() -> bool:
    desktop = look()
    return desktop is not None and desktop.can_tag


class SecurityContext:
    """A compositor socket for one sandbox. Apps connecting through it count as sandboxed."""

    def __init__(self, app_id: str) -> None:
        """Raises WaylandError when the desktop can't do it, LookupError when it has nothing to hold back."""
        path = display_path()
        if path is None:
            raise LookupError("no Wayland session")
        runtime = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}"))
        safe_id = re.sub(r"[^A-Za-z0-9_.-]", "_", app_id)[:40] or "app"
        with _Connection(path) as conn:
            if MANAGER not in conn.globals:
                if any(i in POWERS for i in conn.globals):
                    raise WaylandError("it has no security contexts")
                raise LookupError("nothing to hold back")
            instance = secrets.token_hex(4)
            folder = runtime / "blocker" / "wayland"
            self.socket_path = str(folder / f"{safe_id}-{instance}")
            self._keep = -1
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
            theirs = -1
            try:
                folder.mkdir(parents=True, exist_ok=True, mode=0o700)
                sweep_sockets(folder)
                listener.bind(self.socket_path)
                listener.listen(16)
                # The context lasts until our end of this pipe closes, at the latest with this process
                theirs, self._keep = os.pipe2(os.O_CLOEXEC)
                manager = conn.bind(MANAGER)
                context = conn.new_id()
                conn.send(manager, 1, struct.pack("=I", context), (listener.fileno(), theirs))  # create_listener
                for opcode, text in ((1, ENGINE), (2, app_id), (3, instance)):  # engine, app id, instance
                    conn.send(context, opcode, _string(text))
                conn.send(context, 4)  # commit
                conn.roundtrip()
            except (OSError, WaylandError) as exc:
                self.close()
                raise WaylandError(str(exc)) from exc
            finally:
                listener.close()
                if theirs >= 0:
                    os.close(theirs)

    def close(self) -> None:
        if self._keep >= 0:
            os.close(self._keep)
            self._keep = -1
        with contextlib.suppress(OSError):
            Path(self.socket_path).unlink()
