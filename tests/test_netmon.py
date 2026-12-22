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
    (tmp_path / "h.json").write_text("{nope")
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
