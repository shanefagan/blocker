"""Unprivileged Landlock IPC scoping for sandboxed launches (Linux 6.12+, Landlock ABI 6).

`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` stops a sandboxed process from connecting to abstract
Unix sockets created outside its Landlock domain - most importantly Xwayland's
`@/tmp/.X11-unix/X0`, which is reachable from any sandbox that shares the host network
namespace. `LANDLOCK_SCOPE_SIGNAL` stops it from signalling processes outside the domain.

The restriction is applied in the forked child right before `bwrap` is executed, so bwrap and
everything it starts inherit the domain. No filesystem or network rights are handled, so
bwrap's own mount setup is unaffected.
"""

from __future__ import annotations

import ctypes
import functools
import os
import struct
from collections.abc import Callable

# Generic syscall numbers (identical on x86_64, aarch64 and riscv64)
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_RESTRICT_SELF = 446

LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
LANDLOCK_SCOPE_SIGNAL = 1 << 1
SCOPE_ABI = 6

PR_SET_NO_NEW_PRIVS = 38


def _libc() -> ctypes.CDLL:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


@functools.lru_cache(maxsize=1)
def abi_version() -> int:
    """Return the running kernel's Landlock ABI version (0 if Landlock is unavailable)."""
    try:
        rc = _libc().syscall(
            ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET), None, ctypes.c_size_t(0), LANDLOCK_CREATE_RULESET_VERSION
        )
    except (OSError, AttributeError):
        return 0
    return int(rc) if rc > 0 else 0


def scope_supported() -> bool:
    return abi_version() >= SCOPE_ABI


def restrict_self(scopes: int = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL) -> None:
    """Enter a new Landlock domain that scopes abstract Unix sockets and signals (raises OSError)."""
    libc = _libc()
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"prctl(NO_NEW_PRIVS): {os.strerror(err)}")
    # struct landlock_ruleset_attr { u64 handled_access_fs; u64 handled_access_net; u64 scoped; }
    attr = ctypes.create_string_buffer(struct.pack("<QQQ", 0, 0, scopes))
    rs_fd = libc.syscall(ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET), attr, ctypes.c_size_t(len(attr) - 1), 0)
    if rs_fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"landlock_create_ruleset: {os.strerror(err)}")
    try:
        if libc.syscall(ctypes.c_long(SYS_LANDLOCK_RESTRICT_SELF), ctypes.c_int(rs_fd), 0) != 0:
            err = ctypes.get_errno()
            raise OSError(err, f"landlock_restrict_self: {os.strerror(err)}")
    finally:
        os.close(rs_fd)


def scope_preexec(*, x11: bool = False) -> Callable[[], None] | None:
    """`preexec_fn` that scopes the child, or None when the kernel lacks Landlock ABI 6.

    An app allowed to use X11 keeps abstract sockets: libxcb tries that one first and gives up
    when it is refused, so the socket file in /tmp/.X11-unix is never reached.
    """
    if not scope_supported():
        return None
    return functools.partial(restrict_self, LANDLOCK_SCOPE_SIGNAL) if x11 else restrict_self
