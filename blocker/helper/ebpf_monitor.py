#!/usr/bin/env python3
"""Ephemeral, zero-dependency eBPF per-process network monitor (runs ONLY while Blocker is open).

Loads two minimal BPF_PROG_TYPE_RAW_TRACEPOINT programs (`sock_send_length` and
`sock_recv_length`) and an LRU hash map directly via Linux `SYS_bpf` using `ctypes` —
no clang, llvm, bcc, or bpftrace required. Nothing is pinned to bpffs: closing stdin
or exiting Blocker immediately closes the file descriptors and detaches all hooks.
"""

from __future__ import annotations

import contextlib
import ctypes
import ctypes.util
import json
import os
import platform
import re
import signal
import struct
import sys
import threading
import time
from pathlib import Path

# Linux uapi/linux/bpf.h constants
BPF_MAP_CREATE = 0
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_DELETE_ELEM = 3
BPF_MAP_GET_NEXT_KEY = 4
BPF_PROG_LOAD = 5
BPF_RAW_TRACEPOINT_OPEN = 17

# union bpf_attr for map elements: u32 map_fd, 4 bytes of padding, u64 key, u64 value or next_key
MAP_ELEM_ATTR = "<I4xQQ"

BPF_MAP_TYPE_LRU_HASH = 9
BPF_PROG_TYPE_RAW_TRACEPOINT = 17
BPF_PSEUDO_MAP_FD = 1

# BPF helpers
BPF_FUNC_MAP_LOOKUP_ELEM = 1
BPF_FUNC_MAP_UPDATE_ELEM = 2
BPF_FUNC_GET_CURRENT_PID_TGID = 14
BPF_FUNC_GET_CURRENT_COMM = 16
BPF_FUNC_GET_CURRENT_CGROUP_ID = 80
VALUE_SIZE_BASIC = 32  # 4 x u64 counters
VALUE_SIZE_IDENTITY = 56  # counters + comm[16] + cgroup id (u64)
BPF_FUNC_PROBE_READ_KERNEL = 113

AF_INET = 2
AF_INET6 = 10
PR_SET_PDEATHSIG = 1

_SYSCALL_BPF_BY_ARCH = {
    "x86_64": 321,
    "aarch64": 280,
    "riscv64": 280,
}


def resolve_skc_family_offset(btf_path: Path = Path("/sys/kernel/btf/vmlinux")) -> int:
    """Read exact byte offset of `sock_common.skc_family` from kernel BTF (default 16)."""
    if not btf_path.is_file():
        return 16
    with contextlib.suppress(OSError, struct.error):
        raw = btf_path.read_bytes()
        magic, _ver, _flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from("<HBBIIIII", raw, 0)
        if magic != 0xEB9F:
            return 16
        t_start = hdr_len + type_off
        t_end = t_start + type_len
        s_start = hdr_len + str_off
        strs = raw[s_start : s_start + str_len]

        def _s(off: int) -> str:
            if off <= 0 or off >= len(strs):
                return ""
            end = strs.find(b"\x00", off)
            return strs[off : end if end != -1 else len(strs)].decode("utf-8", errors="ignore")

        pos = t_start
        while pos + 12 <= t_end:
            name_off, info, _size_or_type = struct.unpack_from("<III", raw, pos)
            kind = (info >> 24) & 0x1F
            vlen = info & 0xFFFF
            kflag = (info >> 31) & 1
            pos += 12

            if kind in (4, 5):  # BTF_KIND_STRUCT / BTF_KIND_UNION
                is_sock_common = kind == 4 and _s(name_off) == "sock_common"
                for _ in range(vlen):
                    m_name_off, _m_type, m_off = struct.unpack_from("<III", raw, pos)
                    pos += 12
                    if is_sock_common and _s(m_name_off) == "skc_family":
                        bit_off = (m_off & 0xFFFFFF) if kflag else m_off
                        if 0 < bit_off < 4096 and bit_off % 8 == 0:
                            return bit_off // 8
            elif kind == 3:  # ARRAY
                pos += 12
            elif kind == 6:  # ENUM
                pos += vlen * 8
            elif kind == 19:  # ENUM64
                pos += vlen * 12
            elif kind == 1:  # INT
                pos += 4
            elif kind == 13:  # FUNC_PROTO
                pos += vlen * 8
            elif kind == 14:  # VAR
                pos += 4
            elif kind == 15:  # DATASEC
                pos += vlen * 12
            elif kind == 17:  # DECL_TAG
                pos += 4
    return 16


class _BpfAsm:
    """Minimal two-pass assembler for 64-bit eBPF instructions (`struct bpf_insn`)."""

    def __init__(self) -> None:
        self._items: list[tuple[int, int, int, int | str, int]] = []
        self._labels: dict[str, int] = {}

    def label(self, name: str) -> None:
        self._labels[name] = len(self._items)

    def emit(self, code: int, dst: int = 0, src: int = 0, off: int | str = 0, imm: int = 0) -> None:
        self._items.append((code, dst & 0xF, src & 0xF, off, imm))

    def ld_map_fd(self, dst: int, map_fd: int) -> None:
        # 16-byte LD_IMM64 instruction with src_reg = BPF_PSEUDO_MAP_FD
        self.emit(0x18, dst=dst, src=BPF_PSEUDO_MAP_FD, off=0, imm=map_fd)
        self.emit(0x00, dst=0, src=0, off=0, imm=0)

    def build(self) -> tuple[bytes, int]:
        buf = bytearray()
        for idx, (code, dst, src, off, imm) in enumerate(self._items):
            if isinstance(off, str):
                target = self._labels[off]
                rel_off = target - (idx + 1)
            else:
                rel_off = off
            regs = ((src & 0xF) << 4) | (dst & 0xF)
            buf.extend(struct.pack("<BBhi", code, regs, rel_off, imm))
        return bytes(buf), len(self._items)


def build_sock_tracepoint_prog(
    map_fd: int, is_tx: bool, skc_family_off: int = 16, with_identity: bool = False
) -> tuple[bytes, int]:
    """Assemble raw_tracepoint BPF bytecode for sock_send_length (TX) or sock_recv_length (RX).

    Map value layout (32 bytes, 4 x u64):
      offset  0: tx_bytes
      offset  8: rx_bytes
      offset 16: tx_pkts
      offset 24: rx_pkts
    Stack layout:
      fp -  2: u16 family
      fp -  4: u32 daddr (IPv4 loopback check)
      fp -  8: u32 tgid (map key)
      fp - 40 .. fp - 8: 32-byte initial value struct
    """
    byte_slot_off = 0 if is_tx else 8
    pkt_slot_off = 16 if is_tx else 24

    a = _BpfAsm()
    # r6 = *(u64 *)(r1 + 0)  [struct sock *sk]
    a.emit(0x79, dst=6, src=1, off=0)
    a.emit(0x15, dst=6, off="exit_0", imm=0)  # if r6 == 0 goto exit_0

    # r7 = *(u64 *)(r1 + 8)  [int ret]
    a.emit(0x79, dst=7, src=1, off=8)
    a.emit(0xD6, dst=7, off="exit_0", imm=0)  # if (s32)w7 <= 0 goto exit_0 (JMP32 JSLE_K): an error
    a.emit(0xBC, dst=7, src=7)  # w7 = w7 (zero-extend positive 32-bit int to u64 r7)

    # Read u16 skc_family via bpf_probe_read_kernel(&family, 2, sk + skc_family_off)
    a.emit(0x6A, dst=10, off=-2, imm=0)  # *(u16 *)(fp - 2) = 0
    a.emit(0xBF, dst=1, src=10)  # r1 = fp
    a.emit(0x07, dst=1, imm=-2)  # r1 += -2
    a.emit(0xB7, dst=2, imm=2)  # r2 = 2
    a.emit(0xBF, dst=3, src=6)  # r3 = sk
    a.emit(0x07, dst=3, imm=skc_family_off)  # r3 += skc_family_off
    a.emit(0x85, imm=BPF_FUNC_PROBE_READ_KERNEL)  # call bpf_probe_read_kernel

    a.emit(0x69, dst=8, src=10, off=-2)  # r8 = *(u16 *)(fp - 2)
    a.emit(0x15, dst=8, off="check_v4_loop", imm=AF_INET)  # if r8 == AF_INET goto check_v4_loop
    a.emit(0x55, dst=8, off="exit_0", imm=AF_INET6)  # if r8 != AF_INET6 goto exit_0
    a.emit(0x05, off="count_pid")  # goto count_pid

    # Skip 127.0.0.0/8 loopback on IPv4 (skc_daddr is at offset 0 of sock_common; first byte == 127)
    a.label("check_v4_loop")
    a.emit(0x62, dst=10, off=-8, imm=0)  # *(u32 *)(fp - 8) = 0
    a.emit(0xBF, dst=1, src=10)
    a.emit(0x07, dst=1, imm=-8)
    a.emit(0xB7, dst=2, imm=4)
    a.emit(0xBF, dst=3, src=6)  # sk + 0 = skc_daddr
    a.emit(0x85, imm=BPF_FUNC_PROBE_READ_KERNEL)
    a.emit(0x71, dst=1, src=10, off=-8)  # r1 = *(u8 *)(fp - 8) (first network-order octet)
    a.emit(0x15, dst=1, off="exit_0", imm=127)  # if octet == 127 goto exit_0

    a.label("count_pid")
    a.emit(0x85, imm=BPF_FUNC_GET_CURRENT_PID_TGID)
    a.emit(0x77, dst=0, imm=32)  # r0 >>= 32 (tgid)
    a.emit(0x15, dst=0, off="exit_0", imm=0)
    a.emit(0x63, dst=10, src=0, off=-8)  # *(u32 *)(fp - 8) = tgid

    # Lookup tgid in LRU hash map
    a.ld_map_fd(1, map_fd)
    a.emit(0xBF, dst=2, src=10)
    a.emit(0x07, dst=2, imm=-8)
    a.emit(0x85, imm=BPF_FUNC_MAP_LOOKUP_ELEM)
    a.emit(0x15, dst=0, off="init_elem", imm=0)  # if r0 == NULL goto init_elem

    # Atomic in-place update of existing entry
    a.emit(0xB7, dst=1, imm=1)  # r1 = 1
    a.emit(0xDB, dst=0, src=7, off=byte_slot_off, imm=0)  # lock *(u64 *)(r0 + byte_off) += r7
    a.emit(0xDB, dst=0, src=1, off=pkt_slot_off, imm=0)  # lock *(u64 *)(r0 + pkt_off) += 1
    a.emit(0xB7, dst=0, imm=0)
    a.emit(0x95)

    # First packet for this PID: initialise the value struct on the stack, ending at fp - 8.
    # With identity, it also records comm and cgroup id at first sight, so processes that exit
    # before userspace polls (/proc/<tgid>/exe gone) are still attributed by name and systemd scope.
    vsize = VALUE_SIZE_IDENTITY if with_identity else VALUE_SIZE_BASIC
    base = -8 - vsize
    a.label("init_elem")
    for slot in range(base, -8, 8):
        a.emit(0x7A, dst=10, off=slot, imm=0)
    a.emit(0x7B, dst=10, src=7, off=base + byte_slot_off)  # *(u64 *)(value + byte_off) = r7
    a.emit(0x7A, dst=10, off=base + pkt_slot_off, imm=1)  # *(u64 *)(value + pkt_off) = 1
    if with_identity:
        a.emit(0xBF, dst=1, src=10)
        a.emit(0x07, dst=1, imm=base + 32)  # comm buffer at value + 32
        a.emit(0xB7, dst=2, imm=16)
        a.emit(0x85, imm=BPF_FUNC_GET_CURRENT_COMM)
        a.emit(0x85, imm=BPF_FUNC_GET_CURRENT_CGROUP_ID)
        a.emit(0x7B, dst=10, src=0, off=base + 48)  # *(u64 *)(value + 48) = cgroup id
    a.ld_map_fd(1, map_fd)
    a.emit(0xBF, dst=2, src=10)
    a.emit(0x07, dst=2, imm=-8)  # key = fp - 8
    a.emit(0xBF, dst=3, src=10)
    a.emit(0x07, dst=3, imm=base)  # value
    a.emit(0xB7, dst=4, imm=0)  # BPF_ANY
    a.emit(0x85, imm=BPF_FUNC_MAP_UPDATE_ELEM)
    a.label("exit_0")
    a.emit(0xB7, dst=0, imm=0)
    a.emit(0x95)
    return a.build()


class _BpfSyscall:
    """Thin ctypes wrapper around Linux SYS_bpf."""

    def __init__(self) -> None:
        arch = platform.machine()
        if arch not in _SYSCALL_BPF_BY_ARCH:
            raise RuntimeError(f"Unsupported architecture for raw SYS_bpf: {arch}")
        self._nr = _SYSCALL_BPF_BY_ARCH[arch]
        libc_name = ctypes.util.find_library("c") or "libc.so.6"
        self.libc = ctypes.CDLL(libc_name, use_errno=True)
        self.libc.syscall.restype = ctypes.c_long

    def set_pdeathsig(self) -> None:
        with contextlib.suppress(AttributeError, OSError):
            self.libc.prctl(PR_SET_PDEATHSIG, signal.SIGTERM, 0, 0, 0)

    def bpf(self, cmd: int, attr_buf: ctypes.Array[ctypes.c_char]) -> int:
        rc = self.libc.syscall(
            ctypes.c_long(self._nr),
            ctypes.c_int(cmd),
            ctypes.byref(attr_buf),
            ctypes.c_uint(len(attr_buf)),
        )
        if rc < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        return int(rc)

    def create_lru_map(self, max_entries: int = 2048, value_size: int = VALUE_SIZE_BASIC) -> int:
        attr = ctypes.create_string_buffer(128)
        # map_type (u32), key_size=4 (u32), value_size (u32), max_entries (u32)
        struct.pack_into("<IIII", attr, 0, BPF_MAP_TYPE_LRU_HASH, 4, value_size, max_entries)
        return self.bpf(BPF_MAP_CREATE, attr)

    def load_raw_tp_prog(self, insns_bytes: bytes, insn_cnt: int) -> int:
        insns_buf = ctypes.create_string_buffer(insns_bytes)
        lic_buf = ctypes.create_string_buffer(b"Dual MIT/GPL\x00")
        log_buf = ctypes.create_string_buffer(16384)

        attr = ctypes.create_string_buffer(128)
        struct.pack_into(
            "<IIQQIIQ",
            attr,
            0,
            BPF_PROG_TYPE_RAW_TRACEPOINT,
            insn_cnt,
            ctypes.addressof(insns_buf),
            ctypes.addressof(lic_buf),
            1,  # log_level = 1 for verifier diagnostics on failure
            len(log_buf),
            ctypes.addressof(log_buf),
        )
        try:
            return self.bpf(BPF_PROG_LOAD, attr)
        except OSError as exc:
            vlog = log_buf.value.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"BPF_PROG_LOAD failed ({exc}): {vlog}") from exc

    def attach_raw_tracepoint(self, tp_name: str, prog_fd: int) -> int:
        name_buf = ctypes.create_string_buffer(tp_name.encode("ascii") + b"\x00")
        attr = ctypes.create_string_buffer(128)
        struct.pack_into("<QI", attr, 0, ctypes.addressof(name_buf), prog_fd)
        return self.bpf(BPF_RAW_TRACEPOINT_OPEN, attr)

    def delete_pid(self, map_fd: int, pid: int) -> None:
        """Forget a process that ended, so the next one with its ID starts from zero."""
        key = ctypes.create_string_buffer(struct.pack("<I", pid), 4)
        attr = ctypes.create_string_buffer(64)
        struct.pack_into(MAP_ELEM_ATTR, attr, 0, map_fd, ctypes.addressof(key), 0)
        with contextlib.suppress(OSError):  # it may have been evicted meanwhile
            self.bpf(BPF_MAP_DELETE_ELEM, attr)

    def iter_pid_counters(self, map_fd: int, value_size: int = VALUE_SIZE_BASIC) -> dict[int, tuple]:
        """{tgid: (tx_b, rx_b, tx_p, rx_p, comm, cgroup_id)} (comm/cgroup empty without identity)."""
        out: dict[int, tuple] = {}
        cur_key = ctypes.create_string_buffer(4)
        next_key = ctypes.create_string_buffer(4)
        val_buf = ctypes.create_string_buffer(value_size)
        attr = ctypes.create_string_buffer(64)

        first = True
        while True:
            ctypes.memset(attr, 0, len(attr))
            key_ptr = 0 if first else ctypes.addressof(cur_key)
            struct.pack_into(MAP_ELEM_ATTR, attr, 0, map_fd, key_ptr, ctypes.addressof(next_key))
            rc = self.libc.syscall(
                ctypes.c_long(self._nr),
                ctypes.c_int(BPF_MAP_GET_NEXT_KEY),
                ctypes.byref(attr),
                ctypes.c_uint(24),
            )
            if rc < 0:
                break
            first = False
            ctypes.memmove(cur_key, next_key, 4)

            ctypes.memset(attr, 0, len(attr))
            struct.pack_into(MAP_ELEM_ATTR, attr, 0, map_fd, ctypes.addressof(cur_key), ctypes.addressof(val_buf))
            lrc = self.libc.syscall(
                ctypes.c_long(self._nr),
                ctypes.c_int(BPF_MAP_LOOKUP_ELEM),
                ctypes.byref(attr),
                ctypes.c_uint(24),
            )
            if lrc == 0:
                tgid = struct.unpack_from("<I", cur_key, 0)[0]
                tx_b, rx_b, tx_p, rx_p = struct.unpack_from("<QQQQ", val_buf, 0)
                comm, cgid = "", 0
                if value_size >= VALUE_SIZE_IDENTITY:
                    raw_comm, cgid = struct.unpack_from("<16sQ", val_buf, 32)
                    comm = raw_comm.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                out[tgid] = (tx_b, rx_b, tx_p, rx_p, comm, cgid)
        return out


class _CgroupUnits:
    """Map cgroup v2 ids (inode numbers) to systemd unit names such as app-firefox-1234.scope."""

    ROOT = Path("/sys/fs/cgroup")

    def __init__(self) -> None:
        self._units: dict[int, str] = {}
        self._uids: dict[int, int] = {}
        self._last_scan = 0.0

    def unit_for(self, cgid: int) -> str:
        if cgid not in self._units and time.monotonic() - self._last_scan > 5.0:
            self._rescan()
        return self._units.get(cgid, "")

    def uid_for(self, cgid: int) -> int:
        """The user whose slice the cgroup is in; 0 for system services."""
        self.unit_for(cgid)
        return self._uids.get(cgid, 0)

    def _rescan(self) -> None:
        self._last_scan = time.monotonic()
        user_slice = self.ROOT / "user.slice"
        with contextlib.suppress(OSError):
            for dirpath, dirnames, _files in os.walk(user_slice):
                for d in dirnames:
                    if d.endswith((".scope", ".service")):
                        with contextlib.suppress(OSError):
                            ino = (Path(dirpath) / d).stat().st_ino
                            self._units[ino] = d
                            if m := re.search(r"/user-(\d+)\.slice", f"{dirpath}/"):
                                self._uids[ino] = int(m[1])


def attach(open_fds: list[int], *, end_with_parent: bool = False) -> tuple[_BpfSyscall, int, int]:
    """Load and attach both programs: (syscalls, map, value size). Closing `open_fds` detaches them."""
    sys_bpf = _BpfSyscall()
    if end_with_parent:
        sys_bpf.set_pdeathsig()
    fam_off = resolve_skc_family_offset()

    def _load(with_identity: bool) -> tuple[int, list[int]]:
        vsize = VALUE_SIZE_IDENTITY if with_identity else VALUE_SIZE_BASIC
        fds: list[int] = []
        try:
            m_fd = sys_bpf.create_lru_map(max_entries=2048, value_size=vsize)
            fds.append(m_fd)
            for is_tx in (True, False):
                insns, cnt = build_sock_tracepoint_prog(m_fd, is_tx, fam_off, with_identity=with_identity)
                fds.append(sys_bpf.load_raw_tp_prog(insns, cnt))
        except (OSError, RuntimeError):
            for fd in fds:
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise
        return vsize, fds

    try:
        value_size, prog_fds = _load(with_identity=True)
    except RuntimeError:
        # Older kernels or stricter verifiers: fall back to counters only
        value_size, prog_fds = _load(with_identity=False)
    map_fd, tx_prog_fd, rx_prog_fd = prog_fds
    open_fds.extend(prog_fds)
    open_fds.append(sys_bpf.attach_raw_tracepoint("sock_send_length", tx_prog_fd))
    open_fds.append(sys_bpf.attach_raw_tracepoint("sock_recv_length", rx_prog_fd))
    return sys_bpf, map_fd, value_size


def _emit_json(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--self-test-bytecode" in args:
        off = resolve_skc_family_offset()
        for ident in (False, True):
            tx_b, tx_n = build_sock_tracepoint_prog(map_fd=3, is_tx=True, skc_family_off=off, with_identity=ident)
            rx_b, rx_n = build_sock_tracepoint_prog(map_fd=3, is_tx=False, skc_family_off=off, with_identity=ident)
            if len(tx_b) != tx_n * 8 or len(rx_b) != rx_n * 8:
                return 1
            print(f"ok identity={ident} skc_family_off={off} tx_insns={tx_n} rx_insns={rx_n}")
        return 0

    stop_event = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop_event.set())
    signal.signal(signal.SIGINT, lambda *_: stop_event.set())

    # Watch stdin for EOF: the instant Blocker closes or stops the QProcess, exit immediately
    def _watch_stdin() -> None:
        with contextlib.suppress(OSError):
            while sys.stdin.buffer.read(1):
                pass
        stop_event.set()

    threading.Thread(target=_watch_stdin, daemon=True).start()

    open_fds: list[int] = []
    try:
        sys_bpf, map_fd, value_size = attach(open_fds, end_with_parent=True)

        _emit_json({"type": "ready", "identity": value_size == VALUE_SIZE_IDENTITY})

        exe_cache: dict[int, str] = {}
        cgroups = _CgroupUnits()
        prev_totals: dict[str, tuple[int, int]] = {}
        prev_ts = time.monotonic()

        while not stop_event.wait(1.0):
            now = time.monotonic()
            dt = max(0.1, now - prev_ts)
            prev_ts = now

            pid_stats = sys_bpf.iter_pid_counters(map_fd, value_size)
            by_exe: dict[str, list[int]] = {}
            scope_of: dict[str, str] = {}

            for tgid, (tx_b, rx_b, tx_p, rx_p, comm, cgid) in pid_stats.items():
                exe = exe_cache.get(tgid)
                if not exe:
                    with contextlib.suppress(OSError):
                        exe = str(Path(f"/proc/{tgid}/exe").readlink()).removesuffix(" (deleted)")
                        exe_cache[tgid] = exe
                if not exe and comm:
                    exe = f"comm:{comm}"  # process already exited: keep its traffic under its name
                if not exe:
                    continue
                if cgid and exe not in scope_of and (unit := cgroups.unit_for(cgid)):
                    scope_of[exe] = unit
                acc = by_exe.setdefault(exe, [0, 0, 0, 0])
                acc[0] += tx_b
                acc[1] += rx_b
                acc[2] += tx_p
                acc[3] += rx_p

            out_exes: dict[str, dict] = {}
            for exe, (tx_b, rx_b, tx_p, rx_p) in by_exe.items():
                old_tx, old_rx = prev_totals.get(exe, (tx_b, rx_b))
                tx_rate = max(0.0, (tx_b - old_tx) / dt)
                rx_rate = max(0.0, (rx_b - old_rx) / dt)
                prev_totals[exe] = (tx_b, rx_b)
                out_exes[exe] = {
                    "tx_bytes": tx_b,
                    "rx_bytes": rx_b,
                    "tx_pkts": tx_p,
                    "rx_pkts": rx_p,
                    "tx_rate": round(tx_rate, 1),
                    "rx_rate": round(rx_rate, 1),
                    "unit": scope_of.get(exe, ""),
                }

            _emit_json({"type": "tick", "exes": out_exes})

    except (OSError, RuntimeError) as exc:
        _emit_json({"type": "error", "message": str(exc)})
        return 1
    finally:
        for fd in reversed(open_fds):
            with contextlib.suppress(OSError):
                os.close(fd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
