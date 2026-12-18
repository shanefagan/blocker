"""Firewall backend detection and a small interface the UI can grow other backends behind.

UFW is the only backend Blocker can edit today. On Fedora (firewalld) or machines with a
hand-written nftables ruleset, editing UFW would fight the active firewall, so the UI checks
which backend is in charge first. Per-app network control belongs to AppArmor, Bubblewrap and
Landlock; a host firewall only filters by port and address.
"""

from __future__ import annotations

import contextlib
import shutil
import subprocess
from pathlib import Path
from typing import Literal, Protocol

from blocker.backends.ufw import is_ufw_service_active, load_ufw_state
from blocker.models import UfwState

FirewallKind = Literal["ufw", "firewalld", "nftables", "none"]


class FirewallBackend(Protocol):
    name: FirewallKind

    def is_active(self) -> bool: ...

    def editable(self) -> bool: ...


class UfwBackend:
    name: FirewallKind = "ufw"

    def is_active(self) -> bool:
        return is_ufw_service_active()

    def editable(self) -> bool:
        return shutil.which("ufw") is not None or Path("/usr/sbin/ufw").exists()

    def load_state(self) -> UfwState:
        return load_ufw_state()


def _unit_active(unit: str) -> bool:
    if not shutil.which("systemctl"):
        return False
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        return subprocess.run(["systemctl", "is-active", "--quiet", unit], timeout=3, check=False).returncode == 0
    return False


def detect_firewall_backend() -> FirewallKind:
    """Which firewall manages this host: firewalld wins over UFW, then a plain nftables service."""
    if _unit_active("firewalld.service"):
        return "firewalld"
    if is_ufw_service_active():
        return "ufw"
    if _unit_active("nftables.service"):
        return "nftables"
    return "none"
