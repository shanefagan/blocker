"""Which mandatory access control (MAC) layers Blocker offers on this machine.

Bubblewrap (with seccomp and Landlock) is the baseline and needs no MAC layer. AppArmor features
(the policy page, per-app profile tab, AppArmor AI suggestions and MCP fields) only appear when
AppArmor is enabled in the running kernel and its tools are installed. Blocker never asks people
to turn a MAC layer on: Bubblewrap is a complete option on its own. SELinux works the same way: its
limits appear only where it runs and Blocker can use it.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass

# apparmor_parser lives in sbin on Debian-family systems, which is not on a normal user's PATH
_TOOL_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


@dataclass(frozen=True)
class MacSupport:
    apparmor: bool = False
    selinux: bool = False

    @property
    def names(self) -> list[str]:
        return [name for name, on in (("AppArmor", self.apparmor), ("SELinux", self.selinux)) if on]

    @property
    def any(self) -> bool:
        return self.apparmor or self.selinux


def apparmor_usable() -> bool:
    """Enabled in the running kernel, with apparmor_parser and /etc/apparmor.d present."""
    from blocker.backends.apparmor import APPARMOR_DIR, is_apparmor_lsm_enabled

    return (
        APPARMOR_DIR.is_dir()
        and shutil.which("apparmor_parser", path=_TOOL_PATH) is not None
        and is_apparmor_lsm_enabled()
    )


def detect_mac_support() -> MacSupport:
    """Cheap (sysfs reads and a PATH lookup); availability only changes across reboots."""
    from blocker.backends import selinux

    aa = apparmor_usable()
    return MacSupport(apparmor=aa, selinux=not aa and selinux.usable())  # both at once: AppArmor holds more
