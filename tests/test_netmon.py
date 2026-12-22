"""The always-on network monitor: counting across processes, who sees what, and its socket."""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import socket
import struct
import tempfile
import threading
import time
from pathlib import Path

import pytest

from blocker.backends import netmon_client
from blocker.helper import ebpf_monitor as em
from blocker.helper import netmon as nm


def _row(tx, rx, comm="app", cgid=0):
    return (tx, rx, 1 if tx else 0, 1 if rx else 0, comm, cgid)


def test_map_calls_use_the_kernels_layout():
    """union bpf_attr puts the key pointer at offset 8, after padding; at 4 every read fails."""

    class Attr(ctypes.Structure):
        _fields_ = [("map_fd", ctypes.c_uint32), ("key", ctypes.c_uint64), ("value", ctypes.c_uint64)]

    packed = struct.pack(em.MAP_ELEM_ATTR, 3, 0x1111, 0x2222)
    attr = Attr.from_buffer_copy(packed)
    assert (attr.map_fd, attr.key, attr.value) == (3, 0x1111, 0x2222) and len(packed) == 24


class Vm:
    """Runs the monitor's eBPF programs: just the instructions and helpers they use."""

    SOCK = 0x5000_0000
    STACK = 0x7000_0000

    def __init__(self, family: int, daddr: bytes) -> None:
        self.sock = daddr + bytes(12) + struct.pack("<H", family) + bytes(8)
        self.map: dict[int, bytearray] = {}
        self.pid = 42

    def _mem(self, addr: int):
        if self.STACK - 512 <= addr < self.STACK:
            return self.stack, addr - (self.STACK - 512)
        if self.SOCK <= addr < self.SOCK + len(self.sock):
            return bytearray(self.sock), addr - self.SOCK
        if addr >= 0x9000_0000:
            pid, off = divmod(addr - 0x9000_0000, 4096)
            return self.map[pid], off
        return self.ctx, addr - 0x1000

    def _load(self, addr: int, size: int) -> int:
        mem, off = self._mem(addr)
        assert 0 <= off <= len(mem) - size
        return int.from_bytes(mem[off : off + size], "little")

    def _store(self, addr: int, size: int, value: int) -> None:
        mem, off = self._mem(addr)
        assert 0 <= off <= len(mem) - size
        mem[off : off + size] = (value & (1 << 8 * size) - 1).to_bytes(size, "little")

    def run(self, code: bytes, ret: int) -> None:
        self.ctx = bytearray(struct.pack("<QQQ", self.SOCK, ret & 0xFFFF_FFFF, 0))
        self.stack = bytearray(512)
        r = [0] * 11
        r[1], r[10] = 0x1000, self.STACK
        full, pc = (1 << 64) - 1, 0
        for _ in range(1000):
            op, regs, off, imm = struct.unpack_from("<BBhi", code, pc * 8)
            d, s, pc = regs & 15, regs >> 4, pc + 1
            size = {0x18: 8, 0x10: 1, 0x08: 2, 0x00: 4}[op & 0x18]
            if op == 0x95:
                return
            if op == 0x18:
                r[d], pc = imm, pc + 1
            elif op & 7 == 1:
                r[d] = self._load(r[s] + off, size)
            elif op & 7 == 2:
                self._store(r[d] + off, size, imm)
            elif op == 0xDB:
                self._store(r[d] + off, 8, self._load(r[d] + off, 8) + r[s])
            elif op & 7 == 3:
                self._store(r[d] + off, size, r[s])
            elif op == 0xBF:
                r[d] = r[s]
            elif op == 0xBC:
                r[d] = r[s] & 0xFFFF_FFFF
            elif op == 0xB7:
                r[d] = imm & full
            elif op == 0x07:
                r[d] = r[d] + imm & full
            elif op == 0x77:
                r[d] >>= imm
            elif op == 0x85:
                r[0] = self._helper(imm, r)
            else:
                signed = ctypes.c_int32(r[d] & 0xFFFF_FFFF).value
                # Opcodes from linux/bpf.h: JA, JEQ, JNE; JMP32 with JSGE, JSLE
                jump = {0x05: True, 0x15: r[d] == imm, 0x55: r[d] != imm, 0x76: signed >= imm, 0xD6: signed <= imm}
                pc += off if jump[op] else 0
        raise AssertionError("it doesn't end")

    def _helper(self, number: int, r: list[int]) -> int:
        if number == em.BPF_FUNC_PROBE_READ_KERNEL:
            self._store(r[1], r[2], self._load(r[3], r[2]))
        elif number == em.BPF_FUNC_GET_CURRENT_PID_TGID:
            return self.pid << 32 | 99
        elif number == em.BPF_FUNC_GET_CURRENT_COMM:
            self._store(r[1], r[2], int.from_bytes(b"app", "little"))
        elif number == em.BPF_FUNC_GET_CURRENT_CGROUP_ID:
            return 1234
        elif number == em.BPF_FUNC_MAP_LOOKUP_ELEM:
            pid = self._load(r[2], 4)
            return 0x9000_0000 + pid * 4096 if pid in self.map else 0
        elif number == em.BPF_FUNC_MAP_UPDATE_ELEM:
            self.map[self._load(r[2], 4)] = bytearray(self._load(r[3], 56).to_bytes(56, "little"))
        return 0


@pytest.mark.parametrize("family", [em.AF_INET, em.AF_INET6])
def test_the_programs_count_what_was_sent_and_received(family):
    vm = Vm(family, bytes([93, 184, 1, 1]))
    send, recv = (em.build_sock_tracepoint_prog(3, tx, with_identity=True)[0] for tx in (True, False))
    vm.run(send, 1000)
    vm.run(send, 500)
    vm.run(recv, 70000)
    for nothing in (0, -11, -104):  # closed, "try again", an error: not traffic
        vm.run(recv, nothing)
        vm.run(send, nothing)
    assert set(vm.map) == {42}
    assert struct.unpack("<QQQQ16sQ", vm.map[42]) == (1500, 70000, 2, 1, b"app".ljust(16, b"\0"), 1234)


@pytest.mark.parametrize(("family", "daddr"), [(em.AF_INET, bytes([127, 0, 0, 1])), (1, bytes(4))])
def test_loopback_and_unix_sockets_are_not_counted(family, daddr):
    vm = Vm(family, daddr)
    vm.run(em.build_sock_tracepoint_prog(3, True, with_identity=True)[0], 1000)
    assert vm.map == {}


# --- counting --------------------------------------------------------------------------------------
def test_traffic_survives_processes_and_reused_ids():
    who = {7: nm.Process("/usr/bin/a", 1000)}
    meter = nm.Meter(lambda pid, comm, cgid: who.get(pid))
    alive = {7}
    delta, ended = meter.update({7: _row(100, 50)}, alive.__contains__)
    assert delta == {(1000, "/usr/bin/a"): [100, 50, 1, 1]} and ended == []
    delta, _ = meter.update({7: _row(130, 50)}, alive.__contains__)
    assert delta == {(1000, "/usr/bin/a"): [30, 0, 0, 0]}
    assert meter.update({7: _row(130, 50)}, alive.__contains__)[0] == {}  # quiet
    alive.clear()
    delta, ended = meter.update({7: _row(140, 50)}, alive.__contains__)
    assert delta == {(1000, "/usr/bin/a"): [10, 0, 0, 0]} and ended == [7]  # its last bytes count
    who[7] = nm.Process("/usr/bin/b", 1000)
    alive.add(7)
    delta, _ = meter.update({7: _row(5, 5)}, alive.__contains__)  # same ID, another program
    assert delta == {(1000, "/usr/bin/b"): [5, 5, 1, 1]}
    assert meter.totals[(1000, "/usr/bin/a")][:2] == [140, 50]


def test_an_entry_the_kernel_dropped_starts_again():
    meter = nm.Meter(lambda pid, comm, cgid: nm.Process("/a", 1000))
    meter.update({7: _row(1000, 0)}, lambda p: True)
    delta, _ = meter.update({7: _row(10, 0)}, lambda p: True)
    assert delta[(1000, "/a")][0] == 10


def test_history_is_private_capped_and_pruned(tmp_path, monkeypatch):
    monkeypatch.setattr(nm, "MAX_EXES_PER_DAY", 2)
    path = tmp_path / "h.json"
    hist = nm.History(path)
    for day in range(1, 100):
        hist.add({(1000, "/a"): [1, 2, 0, 0]}, f"2026-{day // 28 + 1:02d}-{day % 28 + 1:02d}")
    last = max(hist.days)
    hist.add({(1000, "/b"): [1, 1, 0, 0], (1000, "/c"): [1, 1, 0, 0], (1001, "/secret"): [9, 9, 0, 0]}, last)
    hist.add({(0, "/usr/bin/pacman"): [3, 4, 0, 0]}, last)
    hist.save()
    assert path.stat().st_mode & 0o777 == 0o600
    again = nm.History(path)
    assert len(again.days) == nm.KEEP_DAYS and last in again.days
    assert again.visible(1000)[last] == {"/a": [1, 2], "/b": [1, 1], "other": [1, 1], "/usr/bin/pacman": [3, 4]}
    assert "/secret" not in str(again.visible(1000)) and "/secret" in str(again.visible(0))


def test_a_damaged_history_starts_empty(tmp_path):
    for text in ("{nope", "[]", '{"2026-12-22": {"0": {"/a": [1, 2]}}}', '{"version": 1}'):
        (tmp_path / "h.json").write_text(text)
        assert nm.History(tmp_path / "h.json").days == {}


# --- the socket ------------------------------------------------------------------------------------
@pytest.fixture
def server(tmp_path, monkeypatch):
    uid = os.getuid()
    counters = {1: _row(100, 200), 2: _row(7, 7)}
    who = {1: nm.Process("/usr/bin/mine", uid, "app-mine-1.scope"), 2: nm.Process("/usr/bin/theirs", uid + 5000)}
    monkeypatch.setattr(nm, "can_see", lambda viewer, owner: owner in (viewer, 0))  # also when tests run as root
    srv = nm.Server(
        lambda: dict(counters), lambda pid: None, resolve=lambda pid, *_: who[pid], alive=lambda pid: True,
        history=nm.History(tmp_path / "h.json"),
    )  # fmt: skip
    folder = Path(tempfile.mkdtemp(prefix="nm", dir="/tmp"))  # socket paths must stay short
    path = folder / "s"
    srv.listen(path)
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    monkeypatch.setattr(netmon_client, "SOCKET_PATH", path)
    yield srv, counters, path
    srv.stopping = True
    thread.join(15)
    shutil.rmtree(folder, ignore_errors=True)


def _connect(path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(5)
    sock.connect(str(path))
    return sock, sock.makefile("rb")


def test_a_client_gets_its_own_traffic_then_live_ticks(server):
    _srv, counters, path = server
    sock, lines = _connect(path)
    with sock:
        assert json.loads(lines.readline())["always_on"] is True
        days = json.loads(lines.readline())["days"]
        assert days == {nm.today(): {"/usr/bin/mine": [100, 200]}}
        counters[1] = _row(1100, 200)
        tick = json.loads(lines.readline())
        assert set(tick["exes"]) == {"/usr/bin/mine"}
        row = tick["exes"]["/usr/bin/mine"]
        assert row["tx_bytes"] == 1100 and row["tx_rate"] > 0 and row["unit"] == "app-mine-1.scope"


def test_too_many_connections_and_a_client_that_never_reads(server, monkeypatch):
    srv, _counters, path = server
    monkeypatch.setattr(nm, "MAX_CLIENTS", 3)
    monkeypatch.setattr(nm, "MAX_PENDING", 20000)
    socks = [_connect(path) for _ in range(3)]
    for _sock, lines in socks:
        assert lines.readline()
    extra, lines = _connect(path)
    assert lines.readline() == b""  # refused
    extra.close()
    deadline = time.monotonic() + 5
    socks[0][0].close(), socks[0][1].close()
    while len(srv.clients) != 2 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert len(srv.clients) == 2
    srv._send(srv.clients[0], {"x": "y" * 5_000_000})  # it doesn't read: dropped, not waited for
    assert len(srv.clients) == 1


def test_recent_traffic_for_the_app(server):
    found = netmon_client.recent_traffic()
    assert found["/usr/bin/mine"]["tx"] == 100 and abs(found["/usr/bin/mine"]["last_seen"] - time.time()) < 86400


def test_off_means_no_answer():
    assert netmon_client.daily_totals() is None and netmon_client.recent_traffic() == {}
