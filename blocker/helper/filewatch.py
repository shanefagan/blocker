"""Which files a sandboxed app looked for and couldn't open, for the monitor service (`netmon`).

A file that a sandbox hides simply isn't there for the app, and nothing logs that. This hooks the
kernel where it opens and looks up paths, after it is done, and notes only failures, only of
sandboxes somebody asked about. A sandbox is told by its mount namespace; whoever asks has to own a
process in it. Nothing is hooked while nobody asks, and nothing is written to disk.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import os
import struct
from pathlib import Path

from blocker.helper import ebpf_monitor as em
from blocker.helper.btf import Btf

BPF_MAP_UPDATE_ELEM = 2
BPF_MAP_TYPE_HASH = 1
BPF_PROG_TYPE_TRACING = 26
BPF_TRACE_FEXIT = 25
FUNC_GET_CURRENT_UID_GID = 15
FUNC_GET_CURRENT_TASK = 35
FUNC_PROBE_READ_KERNEL_STR = 115

PATH_MAX = 380  # a BPF program has 512 bytes of stack; longer paths are left out
KEY_SIZE = 4 + PATH_MAX  # mount namespace, path
MAX_SANDBOXES = 256
MAX_FILES = 4096
# Hidden, not allowed, read-only. Anything else is the app's own business
ERRORS = (errno.ENOENT, errno.EACCES, errno.EROFS)
# Where a sandbox shows the system as it is; programs look for hundreds of files there that never existed
SYSTEM = (b"/usr", b"/etc", b"/pro", b"/sys", b"/lib", b"/dev", b"/tmp", b"/bin", b"/opt")


def build_program(
    watched_fd: int, files_fd: int, *, path_arg: int, args: int, returns_pointer: bool, offsets: tuple[int, int, int]
) -> tuple[bytes, int]:
    """An fexit program for `f(..., struct filename *path, ...)`. Its context is the arguments and
    then the return value, 8 bytes each. offsets = task->nsproxy, nsproxy->mnt_ns, mnt_ns->ns.inum."""
    a = em._BpfAsm()
    key = -8 - KEY_SIZE  # fp-8: scratch; below it the key: u32 namespace, char path[]

    def read(size: int, at: int, base: int, offset: int) -> None:
        """Copy `size` bytes from kernel memory at register `base` + offset to fp + at."""
        a.emit(0xBF, dst=1, src=10)
        a.emit(0x07, dst=1, imm=at)
        a.emit(0xB7, dst=2, imm=size)
        a.emit(0xBF, dst=3, src=base)
        a.emit(0x07, dst=3, imm=offset)
        a.emit(0x85, imm=em.BPF_FUNC_PROBE_READ_KERNEL)

    a.emit(0xBF, dst=9, src=1)  # r9 = context
    a.emit(0x79, dst=7, src=9, off=args * 8)  # r7 = what the function returned
    equal = 0x15 if returns_pointer else 0x16  # an int has only its lower half
    for err in ERRORS:
        a.emit(0xB7, dst=8, imm=err)
        a.emit(equal, dst=7, off="failed", imm=-err)
    a.emit(0x05, off="done")

    a.label("failed")  # r8 = the error
    a.emit(0x85, imm=FUNC_GET_CURRENT_TASK)
    a.emit(0xBF, dst=6, src=0)
    a.emit(0x7A, dst=10, off=-8, imm=0)
    read(8, -8, 6, offsets[0])
    a.emit(0x79, dst=6, src=10, off=-8)
    a.emit(0x15, dst=6, off="done", imm=0)
    read(8, -8, 6, offsets[1])
    a.emit(0x79, dst=6, src=10, off=-8)
    a.emit(0x15, dst=6, off="done", imm=0)
    a.emit(0x7A, dst=10, off=-8, imm=0)
    read(4, -8, 6, offsets[2])

    a.ld_map_fd(1, watched_fd)  # is it a sandbox somebody asked about, and one of their processes?
    a.emit(0xBF, dst=2, src=10)
    a.emit(0x07, dst=2, imm=-8)
    a.emit(0x85, imm=em.BPF_FUNC_MAP_LOOKUP_ELEM)
    a.emit(0x15, dst=0, off="done", imm=0)
    a.emit(0x61, dst=6, src=0, off=0)  # w6 = the user it was asked for
    a.emit(0x85, imm=FUNC_GET_CURRENT_UID_GID)
    a.emit(0xBC, dst=0, src=0)
    a.emit(0x5D, dst=0, src=6, off="done")

    for slot in range(key, -8, 8):
        a.emit(0x7A, dst=10, off=slot, imm=0)
    a.emit(0x61, dst=1, src=10, off=-8)
    a.emit(0x63, dst=10, src=1, off=key)
    a.emit(0x79, dst=6, src=9, off=path_arg * 8)  # struct filename: the path's address comes first
    a.emit(0x15, dst=6, off="done", imm=0)
    read(8, -8, 6, 0)
    a.emit(0xBF, dst=1, src=10)
    a.emit(0x07, dst=1, imm=key + 4)
    a.emit(0xB7, dst=2, imm=PATH_MAX)
    a.emit(0x79, dst=3, src=10, off=-8)
    a.emit(0x85, imm=FUNC_PROBE_READ_KERNEL_STR)
    a.emit(0xC5, dst=0, off="done", imm=2)  # nothing read (signed <)
    a.emit(0x35, dst=0, off="done", imm=PATH_MAX)  # cut short
    a.emit(0x61, dst=1, src=10, off=key + 4)
    for start in SYSTEM:
        a.emit(0x16, dst=1, off="done", imm=struct.unpack("<i", start)[0])
    a.emit(0x71, dst=1, src=10, off=key + 4)
    a.emit(0x55, dst=1, off="done", imm=ord("/"))

    a.emit(0x63, dst=10, src=8, off=-8)
    a.ld_map_fd(1, files_fd)
    a.emit(0xBF, dst=2, src=10)
    a.emit(0x07, dst=2, imm=key)
    a.emit(0xBF, dst=3, src=10)
    a.emit(0x07, dst=3, imm=-8)
    a.emit(0xB7, dst=4, imm=0)
    a.emit(0x85, imm=em.BPF_FUNC_MAP_UPDATE_ELEM)
    a.label("done")
    a.emit(0xB7, dst=0, imm=0)
    a.emit(0x95)
    return a.build()


class FileWatch:
    """The hooks, attached while there is a sandbox to watch."""

    def __init__(self, bpf: em._BpfSyscall) -> None:
        self.bpf = bpf
        self.fds: list[int] = []
        self.watched_fd = self.files_fd = -1
        self.refused = ""  # why this kernel can't do it: it won't before the next start, so ask it once

    def _map(self, kind: int, key: int, value: int, entries: int) -> int:
        attr = ctypes.create_string_buffer(128)
        struct.pack_into("<IIII", attr, 0, kind, key, value, entries)
        return self.bpf.bpf(em.BPF_MAP_CREATE, attr)

    def _load(self, code: bytes, count: int, function: int) -> int:
        """Load a tracing program for one kernel function, and attach it."""
        insns, licence = ctypes.create_string_buffer(code), ctypes.create_string_buffer(b"Dual MIT/GPL\0")
        log = ctypes.create_string_buffer(65536)
        attr = ctypes.create_string_buffer(128)
        addresses = [ctypes.addressof(x) for x in (insns, licence, log)]
        struct.pack_into(
            "<IIQQIIQ", attr, 0, BPF_PROG_TYPE_TRACING, count, addresses[0], addresses[1], 1, len(log), addresses[2]
        )
        struct.pack_into("<I", attr, 68, BPF_TRACE_FEXIT)  # expected_attach_type
        struct.pack_into("<I", attr, 108, function)  # attach_btf_id
        try:
            prog = self.bpf.bpf(em.BPF_PROG_LOAD, attr)
        except OSError as exc:
            said = log.value.decode("utf-8", "replace").strip()[-600:]
            raise RuntimeError(f"the kernel refused the program ({exc.strerror}): {said}") from exc
        self.fds.append(prog)
        attr = ctypes.create_string_buffer(128)
        struct.pack_into("<QI", attr, 0, 0, prog)
        return self.bpf.bpf(em.BPF_RAW_TRACEPOINT_OPEN, attr)

    def _attach(self) -> None:
        btf = Btf()
        offsets = (
            btf.offset("task_struct", "nsproxy"),
            btf.offset("nsproxy", "mnt_ns"),
            btf.offset("mnt_namespace", "ns") + btf.offset("ns_common", "inum"),
        )
        try:
            self.watched_fd = self._map(BPF_MAP_TYPE_HASH, 4, 4, MAX_SANDBOXES)
            self.fds.append(self.watched_fd)
            self.files_fd = self._map(em.BPF_MAP_TYPE_LRU_HASH, KEY_SIZE, 4, MAX_FILES)
            self.fds.append(self.files_fd)
            # Opening a file (its name since Linux 6.19, and before), then looking one up: stat, access
            for names, returns_pointer in ((("do_file_open", "do_filp_open"), True), (("filename_lookup",), False)):
                function, params = btf.function(*names)
                path_arg = next(i for i, p in enumerate(params) if p in ("pathname", "name", "filename"))
                code = build_program(
                    self.watched_fd,
                    self.files_fd,
                    path_arg=path_arg,
                    args=len(params),
                    returns_pointer=returns_pointer,
                    offsets=offsets,
                )
                self.fds.append(self._load(*code, function))
        except BaseException:
            self.close()
            raise

    def watch(self, namespace: int, uid: int) -> None:
        """OSError, RuntimeError or ValueError when this kernel can't do it."""
        if self.refused:
            raise RuntimeError(self.refused)
        if not self.fds:
            try:
                self._attach()
            except (OSError, RuntimeError, ValueError, KeyError, StopIteration) as exc:
                self.refused = str(exc) or type(exc).__name__
                raise RuntimeError(self.refused) from exc
        self._set(namespace, uid)

    def _set(self, namespace: int, uid: int) -> None:
        key, value = (ctypes.create_string_buffer(struct.pack("<I", n), 4) for n in (namespace, uid))
        attr = ctypes.create_string_buffer(64)
        struct.pack_into("<I4xQQQ", attr, 0, self.watched_fd, ctypes.addressof(key), ctypes.addressof(value), 0)
        self.bpf.bpf(BPF_MAP_UPDATE_ELEM, attr)

    def unwatch(self, namespace: int) -> None:
        self.bpf.delete_pid(self.watched_fd, namespace)

    def close(self) -> None:
        for fd in reversed(self.fds):
            with contextlib.suppress(OSError):
                os.close(fd)
        self.fds = []

    def take(self) -> dict[int, dict[str, int]]:
        """{mount namespace: {path: error}} since the last call."""
        out: dict[int, dict[str, int]] = {}
        if not self.fds:
            return out
        key, value = ctypes.create_string_buffer(KEY_SIZE), ctypes.create_string_buffer(4)
        attr = ctypes.create_string_buffer(64)
        for _ in range(MAX_FILES * 2):  # new ones come in while this reads
            struct.pack_into(em.MAP_ELEM_ATTR, attr, 0, self.files_fd, 0, ctypes.addressof(key))
            try:  # always the first: each one read is removed
                self.bpf.bpf(em.BPF_MAP_GET_NEXT_KEY, attr)
                struct.pack_into(
                    em.MAP_ELEM_ATTR, attr, 0, self.files_fd, ctypes.addressof(key), ctypes.addressof(value)
                )
                self.bpf.bpf(em.BPF_MAP_LOOKUP_ELEM, attr)
            except OSError:
                break
            namespace, path = struct.unpack(f"<I{PATH_MAX}s", key.raw)
            name = os.fsdecode(path.split(b"\0", 1)[0])
            out.setdefault(namespace, {})[name] = struct.unpack("<I", value.raw)[0]
            struct.pack_into(em.MAP_ELEM_ATTR, attr, 0, self.files_fd, ctypes.addressof(key), 0)
            with contextlib.suppress(OSError):
                self.bpf.bpf(em.BPF_MAP_DELETE_ELEM, attr)
        return out


def namespace_of(pid: int) -> int:
    return Path(f"/proc/{pid}/ns/mnt").stat().st_ino


def user_of(pid: int) -> int:
    for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("Uid:"):
            return int(line.split()[1])
    raise OSError(errno.ESRCH, "no such process")


def sandbox_to_watch(pid: int, asker_uid: int, asker_pid: int) -> int:
    """The mount namespace of a process, if whoever asks may watch it: it has to be their own, and in
    a namespace apart from the system's and from theirs. ValueError or OSError if not."""
    namespace = namespace_of(pid)
    if user_of(pid) != asker_uid:
        raise ValueError("not your process")
    if namespace in (namespace_of(1), namespace_of(asker_pid)):
        raise ValueError("not a sandbox")
    if namespace_of(pid) != namespace:  # the ID was used again meanwhile
        raise ValueError("it ended")
    return namespace
