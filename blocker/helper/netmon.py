"""The network monitor as a system service: traffic per app, counted for as long as it is turned on.

It uses the same eBPF programs as the monitor that runs while Blocker is open (`ebpf_monitor`), in
a service of its own that can do nothing else. It counts bytes and packets per program. It never
sees what is sent, or to whom.

Programs connect to /run/blocker-netmon/socket and get JSON lines: `ready`, `history` (daily totals
for the last KEEP_DAYS days), then a `tick` every second. The kernel says who is connecting, and
they get their own programs' traffic and the system's, never another user's; root gets everything.
With nobody connected it looks every IDLE_TICK_S seconds, which is enough for the totals.

A second socket, /run/blocker-netmon/files, is for the launcher of one sandbox: it names a process in
it and hears which files the app looked for and couldn't open (`filewatch`), until it hangs up. That
is its own sandbox and nobody else's, and only while it asks.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import selectors
import signal
import socket
import struct
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from blocker.helper import ebpf_monitor as em
from blocker.helper import filewatch

SOCKET_PATH = Path("/run/blocker-netmon/socket")
WATCH_PATH = Path("/run/blocker-netmon/files")
HISTORY_PATH = Path("/var/lib/blocker-netmon/history.json")
HISTORY_VERSION = 1
KEEP_DAYS = 90
MAX_EXES_PER_DAY = 1000
SAVE_S = 300
IDLE_TICK_S = 10.0
MAX_PENDING = 16 * 1024**2
MAX_CLIENTS, MAX_CLIENTS_PER_UID = 32, 4
MAX_WATCHERS, MAX_WATCHERS_PER_UID = filewatch.MAX_SANDBOXES, 64
MAX_REQUEST = 256
UNHOOK_S = 30.0  # after the last sandbox is gone; hooking in takes a moment, and apps come in bunches
FIRST_USER_UID = 1000


def today() -> str:
    return time.strftime("%Y-%m-%d")


@dataclass
class Process:
    exe: str
    uid: int
    unit: str = ""
    seen: tuple[int, ...] = (0, 0, 0, 0)


@dataclass
class Meter:
    """Turns the kernel's counters (per process ID, for as long as the ID has an entry) into traffic
    per user and program that survives processes ending and their IDs being used again."""

    resolve: Callable[[int, str, int], Process | None]  # (pid, name, cgroup id) -> who it is
    procs: dict[int, Process] = field(default_factory=dict)
    totals: dict[tuple[int, str], list[int]] = field(default_factory=dict)  # since the start
    units: dict[tuple[int, str], str] = field(default_factory=dict)

    def update(self, counters: dict[int, tuple], alive: Callable[[int], bool]) -> tuple[dict, list[int]]:
        """(traffic since the last call by (uid, exe), process IDs whose kernel entry can go)."""
        delta: dict[tuple[int, str], list[int]] = {}
        ended = []
        for pid, (*now, comm, cgid) in counters.items():
            proc = self.procs.get(pid)
            if proc is None or any(a < b for a, b in zip(now, proc.seen, strict=True)):
                proc = self.resolve(pid, comm, cgid)  # new, or its entry was dropped and started again
                if proc is None:
                    continue
                self.procs[pid] = proc
            grown = [a - b for a, b in zip(now, proc.seen, strict=True)]
            proc.seen = tuple(now)
            key = (proc.uid, proc.exe)
            if proc.unit:
                self.units[key] = proc.unit
            if any(grown):
                for acc in (delta.setdefault(key, [0, 0, 0, 0]), self.totals.setdefault(key, [0, 0, 0, 0])):
                    for i, n in enumerate(grown):
                        acc[i] += n
            if not alive(pid):
                ended.append(pid)
        for pid in [p for p in self.procs if p not in counters or p in ended]:
            del self.procs[pid]
        return delta, ended


class History:
    """{day: {uid: {exe: [sent, received]}}}, kept KEEP_DAYS days in a file only root can read."""

    def __init__(self, path: Path = HISTORY_PATH) -> None:
        self.path = path
        self.days: dict[str, dict[str, dict[str, list[int]]]] = {}
        with contextlib.suppress(OSError, ValueError, KeyError):
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("version") == HISTORY_VERSION:
                self.days = data["days"]
        self.dirty = False

    def add(self, delta: dict[tuple[int, str], list[int]], day: str | None = None) -> None:
        for (uid, exe), (tx, rx, *_packets) in delta.items():
            exes = self.days.setdefault(day or today(), {}).setdefault(str(uid), {})
            if exe not in exes and len(exes) >= MAX_EXES_PER_DAY:
                exe = "other"
            row = exes.setdefault(exe, [0, 0])
            row[0] += tx
            row[1] += rx
            self.dirty = True

    def save(self) -> None:
        if not self.dirty:
            return
        for old in sorted(self.days)[:-KEEP_DAYS]:
            del self.days[old]
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"version": HISTORY_VERSION, "days": self.days}, fh, separators=(",", ":"))
        tmp.replace(self.path)
        self.dirty = False

    def visible(self, uid: int) -> dict[str, dict[str, list[int]]]:
        """{day: {exe: [sent, received]}} for one user."""
        out: dict[str, dict[str, list[int]]] = {}
        for day, users in self.days.items():
            for owner, exes in users.items():
                if can_see(uid, int(owner)):
                    rows = out.setdefault(day, {})
                    for exe, (tx, rx) in exes.items():
                        row = rows.setdefault(exe, [0, 0])
                        row[0] += tx
                        row[1] += rx
        return out


def can_see(viewer: int, owner: int) -> bool:
    return viewer == 0 or owner in (viewer, 0) or owner < FIRST_USER_UID


# --- who a process is ------------------------------------------------------------------------------
class Identify:
    def __init__(self) -> None:
        self.cgroups = em._CgroupUnits()

    def __call__(self, pid: int, comm: str, cgid: int) -> Process | None:
        exe, uid = "", 0
        with contextlib.suppress(OSError):
            exe = str(Path(f"/proc/{pid}/exe").readlink()).removesuffix(" (deleted)")
            uid = Path(f"/proc/{pid}").stat().st_uid
        unit = self.cgroups.unit_for(cgid) if cgid else ""
        if not exe:  # already gone: its name, and the user its cgroup belongs to
            if not comm:
                return None
            exe, uid = f"comm:{comm}", self.cgroups.uid_for(cgid)
        return Process(exe, uid, unit)


def _alive(pid: int) -> bool:
    return Path(f"/proc/{pid}").exists()


# --- serving ---------------------------------------------------------------------------------------
@dataclass
class Client:
    sock: socket.socket
    uid: int
    out: bytearray = field(default_factory=bytearray)  # what it hasn't taken yet


@dataclass
class Watcher(Client):
    """The launcher of one sandbox, on the files socket."""

    pid: int = 0
    asked: bytearray = field(default_factory=bytearray)
    namespace: int = 0


class Server:
    def __init__(
        self,
        read_counters,
        forget,
        *,
        resolve=None,
        alive=_alive,
        history: History | None = None,
        files: filewatch.FileWatch | None = None,
    ) -> None:
        self.files = files
        self.watchers: list[Watcher] = []
        self._unhook_at = math.inf
        self.read_counters, self.forget, self.alive = read_counters, forget, alive
        self.meter = Meter(resolve or Identify())
        self.history = history or History()
        self.clients: list[Client] = []
        self.selector = selectors.DefaultSelector()
        self.stopping = False
        self._last = time.monotonic()

    def listen(self, path: Path = SOCKET_PATH, watch_path: Path | None = None) -> None:
        self.listener = self._listen(path, self.accept)
        if self.files is not None:
            self.watch_listener = self._listen(watch_path or path.with_name(WATCH_PATH.name), self.accept_watcher)

    def _listen(self, path: Path, accept: Callable[[], None]) -> socket.socket:
        path.unlink(missing_ok=True)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_NONBLOCK)
        listener.bind(str(path))
        path.chmod(0o666)  # anyone may ask; the kernel says who they are, and they see only their own
        listener.listen(8)
        self.selector.register(listener, selectors.EVENT_READ, accept)
        return listener

    def accept(self) -> None:
        with contextlib.suppress(OSError):
            sock, _ = self.listener.accept()
            _pid, uid, _gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            mine = sum(c.uid == uid for c in self.clients)
            if len(self.clients) >= MAX_CLIENTS or (uid and mine >= MAX_CLIENTS_PER_UID):
                sock.close()
                return
            sock.setblocking(False)
            if time.monotonic() - self._last > 0.5:  # (not for each of somebody's thousand connections)
                self.tick()  # so the history it gets is up to date
            client = Client(sock, uid)
            self.clients.append(client)
            self.selector.register(sock, selectors.EVENT_READ, client)
            self._send(client, {"type": "ready", "always_on": True})
            self._send(client, {"type": "history", "days": self.history.visible(uid)})

    def accept_watcher(self) -> None:
        with contextlib.suppress(OSError):
            sock, _ = self.watch_listener.accept()
            pid, uid, _gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            mine = sum(w.uid == uid for w in self.watchers)
            if len(self.watchers) >= MAX_WATCHERS or mine >= MAX_WATCHERS_PER_UID:
                sock.close()
                return
            sock.setblocking(False)
            watcher = Watcher(sock, uid, pid=pid)
            self.watchers.append(watcher)
            self.selector.register(sock, selectors.EVENT_READ, watcher)

    def _asked(self, watcher: Watcher, data: bytes) -> None:
        """One line, `{"pid": N}`: a process in the sandbox to watch."""
        if watcher.namespace:
            return  # it has said what it wants
        watcher.asked += data
        if b"\n" not in watcher.asked:
            if len(watcher.asked) > MAX_REQUEST:
                self._drop(watcher)
            return
        try:
            asked = json.loads(watcher.asked.split(b"\n", 1)[0])
            pid = asked["pid"]
            if type(pid) is not int or not 1 < pid < 1 << 31:
                raise ValueError("not a process")
            namespace = filewatch.sandbox_to_watch(pid, watcher.uid, watcher.pid)
            if any(w.namespace == namespace for w in self.watchers):
                raise ValueError("already watched")
            self.files.watch(namespace, watcher.uid)
        except (OSError, RuntimeError, ValueError, KeyError, TypeError, RecursionError) as exc:
            self._send(watcher, {"type": "error", "message": str(exc)[:500]})
            self._drop(watcher)
            return
        watcher.namespace = namespace
        self._send(watcher, {"type": "watching"})

    def _drop(self, client: Client) -> None:
        group = self.watchers if isinstance(client, Watcher) else self.clients
        if client not in group:
            return
        group.remove(client)
        with contextlib.suppress(KeyError, ValueError):
            self.selector.unregister(client.sock)
        client.sock.close()
        if isinstance(client, Watcher) and client.namespace:
            self.files.unwatch(client.namespace)
            self._unhook_at = time.monotonic() + UNHOOK_S

    def tell_watchers(self) -> None:
        if not any(w.namespace for w in self.watchers):
            return
        missed = self.files.take()
        for watcher in list(self.watchers):
            if files := missed.get(watcher.namespace):
                self._send(watcher, {"type": "files", "files": list(files.items())})

    def _send(self, client: Client, msg: dict) -> None:
        """Never waits: a client that doesn't keep up is dropped once too much is due to it."""
        client.out += (json.dumps(msg, separators=(",", ":")) + "\n").encode()
        self._flush(client)
        if len(client.out) > MAX_PENDING:
            self._drop(client)

    def _flush(self, client: Client) -> None:
        try:
            while client.out:
                del client.out[: client.sock.send(client.out)]
        except BlockingIOError:
            pass
        except OSError:
            self._drop(client)
            return
        with contextlib.suppress(KeyError, ValueError):
            wanted = selectors.EVENT_READ | (selectors.EVENT_WRITE if client.out else 0)
            self.selector.modify(client.sock, wanted, client)

    def tick(self) -> None:
        now = time.monotonic()
        dt, self._last = max(0.1, now - self._last), now
        delta, ended = self.meter.update(self.read_counters(), self.alive)
        for pid in ended:
            self.forget(pid)
        self.history.add(delta)
        for client in list(self.clients):
            exes: dict[str, dict] = {}
            for (uid, exe), (tx, rx, tx_p, rx_p) in self.meter.totals.items():
                if not can_see(client.uid, uid):
                    continue
                grown = delta.get((uid, exe), (0, 0, 0, 0))
                row = exes.setdefault(
                    exe, dict.fromkeys(("tx_bytes", "rx_bytes", "tx_pkts", "rx_pkts", "tx_rate", "rx_rate"), 0)
                )
                row["tx_bytes"] += tx
                row["rx_bytes"] += rx
                row["tx_pkts"] += tx_p
                row["rx_pkts"] += rx_p
                row["tx_rate"] += round(grown[0] / dt, 1)
                row["rx_rate"] += round(grown[1] / dt, 1)
                row["unit"] = self.meter.units.get((uid, exe), "")
            self._send(client, {"type": "tick", "exes": exes})

    def run(self) -> None:
        next_tick, next_save, next_files = 0.0, time.monotonic() + SAVE_S, 0.0
        while not self.stopping:
            now = time.monotonic()
            if self.files is not None and not self.watchers and now >= self._unhook_at:
                self.files.close()  # nothing is hooked while nobody asks
                self._unhook_at = math.inf
            if self.watchers and now >= next_files:
                self.tell_watchers()
                next_files = now + 1.0
            if now >= next_tick:
                self.tick()
                next_tick = now + (1.0 if self.clients else IDLE_TICK_S)
            if now >= next_save:
                self.history.save()
                next_save = now + SAVE_S
            wake = min(next_tick, next_files if self.watchers else self._unhook_at)
            for key, events in self.selector.select(max(0.0, wake - time.monotonic())):
                if callable(key.data):  # a listener: somebody new
                    key.data()
                    next_tick = min(next_tick, time.monotonic() + (1.0 if self.clients else IDLE_TICK_S))
                    continue
                if not isinstance(key.data, Client):
                    continue  # the signal pipe: `stopping` is set
                if events & selectors.EVENT_WRITE:
                    self._flush(key.data)
                if not events & selectors.EVENT_READ or key.data not in (*self.clients, *self.watchers):
                    continue
                with contextlib.suppress(BlockingIOError):
                    data = b""
                    with contextlib.suppress(ConnectionError):
                        data = key.fileobj.recv(1024)
                    if not data:
                        if isinstance(key.data, Watcher):
                            self.tell_watchers()  # its app has closed: the last it missed
                        self._drop(key.data)
                    elif isinstance(key.data, Watcher):  # (other clients have nothing to say)
                        self._asked(key.data, data)
        self.tick()
        self.history.save()


def main() -> int:
    os.umask(0o077)
    fds: list[int] = []
    try:
        bpf, map_fd, value_size = em.attach(fds)
        server = Server(
            lambda: bpf.iter_pid_counters(map_fd, value_size),
            lambda pid: bpf.delete_pid(map_fd, pid),
            files=filewatch.FileWatch(bpf),
        )

        def stop(*_args) -> None:
            server.stopping = True

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        read, write = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)  # a signal ends the wait below at once
        signal.set_wakeup_fd(write)
        server.selector.register(read, selectors.EVENT_READ, "signal")
        server.listen()
        server.run()
    except (OSError, RuntimeError) as exc:
        sys.stderr.write(f"The network monitor can't run here: {exc}\n")
        return 1
    finally:
        for fd in reversed(fds):
            with contextlib.suppress(OSError):
                os.close(fd)
    return 0
