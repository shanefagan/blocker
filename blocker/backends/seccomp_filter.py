"""Dependency-free seccomp filter for Bubblewrap sandboxes (`bwrap --seccomp FD`).

Generates a classic-BPF program modelled on Flatpak's default blocklist:

* `ioctl(TIOCSTI)` / `ioctl(TIOCLINUX)` terminal input injection -> EPERM
* nested user namespaces via `clone`/`unshare(CLONE_NEWUSER)` -> EPERM, `clone3` -> ENOSYS
  (glibc falls back to `clone`, whose flags we can inspect)
* kernel keyring, perf, bpf, userfaultfd, kexec, module loading, mount API, syslog -> EPERM
* the x32 ABI on x86_64 -> EPERM

The filter is installed by bwrap right before it executes the application, so bwrap's own
setup (mounts, namespaces) is unaffected. Unknown compat ABIs are refused with ENOSYS so a
32-bit syscall entry point cannot be used to sidestep the native table.
"""

from __future__ import annotations

import os
import platform
import struct

# linux/audit.h
AUDIT_ARCH_X86_64 = 0xC000003E
AUDIT_ARCH_I386 = 0x40000003
AUDIT_ARCH_AARCH64 = 0xC00000B7

# linux/seccomp.h return actions
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
EPERM = 1
ENOSYS = 38

TIOCSTI = 0x5412
TIOCLINUX = 0x541C
CLONE_NEWUSER = 0x10000000
X32_SYSCALL_BIT = 0x40000000

# Classic BPF opcodes (linux/filter.h)
BPF_LD_W_ABS = 0x20
BPF_JEQ_K = 0x15
BPF_JGE_K = 0x35
BPF_AND_K = 0x54
BPF_RET_K = 0x06

# seccomp_data offsets (little-endian: low 32 bits of each 64-bit arg come first)
OFF_NR = 0
OFF_ARCH = 4
OFF_ARG0_LO = 16
OFF_ARG1_LO = 24

_DENY_NAMES = (
    "keyctl",
    "add_key",
    "request_key",
    "perf_event_open",
    "bpf",
    "userfaultfd",
    "kexec_load",
    "kexec_file_load",
    "init_module",
    "finit_module",
    "delete_module",
    "mount",
    "umount2",
    "pivot_root",
    "move_mount",
    "open_tree",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "syslog",
)

# Syscall numbers per ABI (verified against the kernel uapi unistd headers).
_SYSCALLS: dict[int, dict[str, int]] = {
    AUDIT_ARCH_X86_64: {
        "ioctl": 16,
        "clone": 56,
        "clone3": 435,
        "unshare": 272,
        "keyctl": 250,
        "add_key": 248,
        "request_key": 249,
        "perf_event_open": 298,
        "bpf": 321,
        "userfaultfd": 323,
        "kexec_load": 246,
        "kexec_file_load": 320,
        "init_module": 175,
        "finit_module": 313,
        "delete_module": 176,
        "mount": 165,
        "umount2": 166,
        "pivot_root": 155,
        "move_mount": 429,
        "open_tree": 428,
        "fsopen": 430,
        "fsconfig": 431,
        "fsmount": 432,
        "fspick": 433,
        "syslog": 103,
    },
    AUDIT_ARCH_I386: {
        "ioctl": 54,
        "clone": 120,
        "clone3": 435,
        "unshare": 310,
        "keyctl": 288,
        "add_key": 286,
        "request_key": 287,
        "perf_event_open": 336,
        "bpf": 357,
        "userfaultfd": 374,
        "kexec_load": 283,
        "init_module": 128,
        "finit_module": 350,
        "delete_module": 129,
        "mount": 21,
        "umount2": 52,
        "pivot_root": 217,
        "move_mount": 429,
        "open_tree": 428,
        "fsopen": 430,
        "fsconfig": 431,
        "fsmount": 432,
        "fspick": 433,
        "syslog": 103,
    },
    AUDIT_ARCH_AARCH64: {
        "ioctl": 29,
        "clone": 220,
        "clone3": 435,
        "unshare": 97,
        "keyctl": 219,
        "add_key": 217,
        "request_key": 218,
        "perf_event_open": 241,
        "bpf": 280,
        "userfaultfd": 282,
        "kexec_load": 104,
        "kexec_file_load": 294,
        "init_module": 105,
        "finit_module": 273,
        "delete_module": 106,
        "mount": 40,
        "umount2": 39,
        "pivot_root": 41,
        "move_mount": 429,
        "open_tree": 428,
        "fsopen": 430,
        "fsconfig": 431,
        "fsmount": 432,
        "fspick": 433,
        "syslog": 116,
    },
}

# Which ABIs a kernel of a given machine type accepts from userspace
_ARCHES_FOR_MACHINE: dict[str, tuple[int, ...]] = {
    "x86_64": (AUDIT_ARCH_X86_64, AUDIT_ARCH_I386),
    "aarch64": (AUDIT_ARCH_AARCH64,),
}


class _Asm:
    """Tiny two-pass classic-BPF assembler with forward label jumps."""

    def __init__(self) -> None:
        self._ins: list[tuple[int, int | str, int | str, int]] = []
        self._labels: dict[str, int] = {}

    def label(self, name: str) -> None:
        self._labels[name] = len(self._ins)

    def ld(self, off: int) -> None:
        self._ins.append((BPF_LD_W_ABS, 0, 0, off))

    def jeq(self, k: int, jt: int | str, jf: int | str = 0) -> None:
        self._ins.append((BPF_JEQ_K, jt, jf, k))

    def jge(self, k: int, jt: int | str, jf: int | str = 0) -> None:
        self._ins.append((BPF_JGE_K, jt, jf, k))

    def and_(self, k: int) -> None:
        self._ins.append((BPF_AND_K, 0, 0, k))

    def ret(self, k: int) -> None:
        self._ins.append((BPF_RET_K, 0, 0, k))

    def build(self) -> bytes:
        out = bytearray()
        for idx, (code, jt, jf, k) in enumerate(self._ins):

            def _rel(t: int | str, idx: int = idx) -> int:
                if isinstance(t, int):
                    return t
                rel = self._labels[t] - (idx + 1)
                if not 0 <= rel <= 255:
                    raise ValueError(f"seccomp jump to {t} out of range ({rel})")
                return rel

            out += struct.pack("<HBBI", code, _rel(jt), _rel(jf), k & 0xFFFFFFFF)
        return bytes(out)


def build_filter(machine: str | None = None) -> bytes | None:
    """Return the compiled `struct sock_filter[]` for this machine, or None if unsupported."""
    arches = _ARCHES_FOR_MACHINE.get(machine or platform.machine())
    if not arches:
        return None

    a = _Asm()
    a.ld(OFF_ARCH)
    for arch in arches:
        a.jeq(arch, f"arch_{arch:x}")
    a.ret(SECCOMP_RET_ERRNO | ENOSYS)  # unknown ABI: refuse rather than bypass the table

    for arch in arches:
        nrs = _SYSCALLS[arch]
        tag = f"{arch:x}"
        a.label(f"arch_{tag}")
        a.ld(OFF_NR)
        if arch == AUDIT_ARCH_X86_64:
            a.jge(X32_SYSCALL_BIT, "eperm")
        a.jeq(nrs["ioctl"], f"ioctl_{tag}")
        a.jeq(nrs["clone"], f"flags_{tag}")
        a.jeq(nrs["unshare"], f"flags_{tag}")
        a.jeq(nrs["clone3"], "enosys")
        for name in _DENY_NAMES:
            if name in nrs:
                a.jeq(nrs[name], "eperm")
        a.ret(SECCOMP_RET_ALLOW)

        a.label(f"ioctl_{tag}")
        a.ld(OFF_ARG1_LO)
        a.jeq(TIOCSTI, "eperm")
        a.jeq(TIOCLINUX, "eperm")
        a.ret(SECCOMP_RET_ALLOW)

        a.label(f"flags_{tag}")
        a.ld(OFF_ARG0_LO)
        a.and_(CLONE_NEWUSER)
        a.jeq(CLONE_NEWUSER, "eperm")
        a.ret(SECCOMP_RET_ALLOW)

    a.label("eperm")
    a.ret(SECCOMP_RET_ERRNO | EPERM)
    a.label("enosys")
    a.ret(SECCOMP_RET_ERRNO | ENOSYS)
    return a.build()


def filter_memfd(machine: str | None = None) -> int | None:
    """Write the compiled filter into an anonymous memfd (rewound) for `bwrap --seccomp FD`."""
    prog = build_filter(machine)
    if prog is None:
        return None
    fd = os.memfd_create("blocker-seccomp", 0)
    os.write(fd, prog)
    os.lseek(fd, 0, os.SEEK_SET)
    return fd
