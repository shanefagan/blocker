"""SELinux as a kernel layer: which limits it holds for an app, as the running kernel itself says.

The root side (helper/selinux_module.py) gives an app a domain of its own. Here nothing needs root:
/sys/fs/selinux answers whether a domain exists and what it may do, so Blocker shows what the kernel
enforces, not what was once configured.
"""

from __future__ import annotations

import contextlib
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from blocker.helper import selinux_module as sm
from blocker.models import AppArmorManagedOverrides, AppArmorMode, DesktopApp, PrivilegedAction

if TYPE_CHECKING:
    from blocker.backends.selinux_log import Found

FS = Path("/sys/fs/selinux")
OWN_CONTEXT = Path("/proc/self/attr/current")
_TOOL_PATH = "/usr/local/sbin:/usr/sbin:/sbin:/usr/bin"
# Limit -> the settings Blocker already has for the same limit in AppArmor, and one question to the
# kernel that shows it: (target type or "" for the domain itself, class, permission)
FIELDS = {
    "network": ("deny_network_ipv4", "deny_network_ipv6"),
    "camera": ("deny_camera",),
    "usb": ("deny_usb",),
    "keys": ("deny_ssh_gpg",),
}
_PROOF = {
    "network": ("", "tcp_socket", "create"),
    "camera": ("v4l_device_t", "chr_file", "open"),
    "usb": ("usb_device_t", "chr_file", "open"),
    "keys": ("ssh_home_t", "file", "open"),
}
ROWS = ("network", "camera", "usb", "keys")  # permission rows SELinux can hold (see permissions.py)


@dataclass
class SelinuxConfinement:
    """What SELinux holds for one app. Reads like an AppArmorProfile where permissions are shown."""

    programs: list[str]  # the app's own program files; the first names its domain
    limits: list[str] = field(default_factory=list)  # held by the kernel now
    log_only: bool = False
    missing: list[str] = field(default_factory=list)  # chosen, but not what the kernel does
    found: Found | None = None  # what the app ran into; only where the log was read (selinux_log.look)

    @property
    def filename(self) -> str:
        return "SELinux"

    profile_name = filename

    @property
    def mode(self) -> AppArmorMode | None:
        if not self.limits:
            return None
        return AppArmorMode.COMPLAIN if self.log_only else AppArmorMode.ENFORCE

    @property
    def managed_overrides(self) -> AppArmorManagedOverrides:
        """The limits as the deny switches Blocker's permission rows know."""
        return AppArmorManagedOverrides(**{f: True for x in self.limits for f in FIELDS[x]})


def own_context() -> list[str]:
    with contextlib.suppress(OSError):
        parts = OWN_CONTEXT.read_text(encoding="utf-8").strip("\0\n ").split(":", 3)
        if len(parts) == 4:
            return parts
    return []


def usable() -> bool:
    """SELinux runs, its tools are there, and you log in as `unconfined_t` (as on Fedora's desktops)."""
    own = own_context()
    return (
        (FS / "enforce").exists()
        and shutil.which("semodule", path=_TOOL_PATH) is not None
        and own[2:3] == ["unconfined_t"]
    )


def enforcing() -> bool:
    """False when SELinux as a whole only logs (`setenforce 0`)."""
    with contextlib.suppress(OSError):
        return (FS / "enforce").read_text(encoding="utf-8").strip() == "1"
    return False


def domain(name: str) -> str:
    """The full context of an app's domain, or '' when the kernel doesn't know it."""
    own = own_context()
    if not own:
        return ""
    context = f"{own[0]}:{own[1]}:{name}_t:{own[3]}"
    try:
        fd = os.open(FS / "context", os.O_RDWR)
    except OSError:
        return ""
    try:
        os.write(fd, context.encode() + b"\0")
    except OSError:  # EINVAL: no such type
        return ""
    finally:
        os.close(fd)
    return context


def allowed(source: str, target: str, cls: str, perm: str) -> tuple[bool, bool]:
    """(does the policy allow it, is the source permissive), from the kernel's own access check."""
    number = int((FS / "class" / cls / "index").read_text(encoding="utf-8"))
    bit = int((FS / "class" / cls / "perms" / perm).read_text(encoding="utf-8")) - 1
    fd = os.open(FS / "access", os.O_RDWR)
    try:
        os.write(fd, f"{source} {target} {number}".encode())
        words = os.read(fd, 4096).decode().split()
    finally:
        os.close(fd)
    return bool(int(words[0], 16) >> bit & 1), len(words) > 5 and bool(int(words[5], 16) & 1)


def confinement(programs: list[str]) -> SelinuxConfinement:
    """What the kernel holds for the app with these programs."""
    out = SelinuxConfinement(programs)
    name = sm.module_name(programs[0])
    chosen = sm.read_state(sm.STORE / f"{name}.json")
    if chosen is None:
        return out
    context = domain(name)
    if context:
        for limit, (target, cls, perm) in _PROOF.items():
            with contextlib.suppress(OSError, ValueError, IndexError):
                goal = f"system_u:object_r:{target}:s0" if target else context
                ok, permissive = allowed(context, goal, cls, perm)
                if not ok:
                    out.limits.append(limit)
                    out.log_only = permissive
    out.limits.sort()
    out.missing = sorted(set(chosen["limits"]) - set(out.limits))
    return out


def programs_of(app: DesktopApp) -> list[str]:
    """The app's own program files that can have a domain: what its launcher starts, and what that runs."""
    from blocker.backends.net_intel import resolve_wrapper_targets

    if not app.binary_path:
        return []
    found = []
    for raw in (app.binary_path, *resolve_wrapper_targets(app.binary_path)):
        with contextlib.suppress(OSError):
            found.append(str(Path(raw).resolve(strict=True)))
    return [p for p in dict.fromkeys(found) if not sm.program_problem(p)][: sm.MAX_PROGRAMS]


def attach(apps: list[DesktopApp]) -> None:
    """Fill in `app.selinux` for every app SELinux can limit."""
    if not usable():
        return
    for app in apps:
        if programs := programs_of(app):
            app.selinux = confinement(programs)


def confine_action(layer: SelinuxConfinement, limits: list[str], *, log_only: bool, tag: str = "") -> PrivilegedAction:
    """The root change that makes SELinux hold exactly these limits for the app (none: remove its domain)."""
    program = Path(layer.programs[0]).name
    if not limits:
        what, argv = f"Remove SELinux's limits on {program}", [sm.OFF]
    else:
        what = f"Make SELinux {'log' if log_only else 'hold'} these limits for {program}: {', '.join(sorted(limits))}"
        argv = [sm.LOG if log_only else sm.ENFORCE, *sorted(limits), *layer.programs[1:]]
    return PrivilegedAction(
        kind="selinux_confine",
        description=f"{what} {tag}".strip(),
        target_path=layer.programs[0],
        argv=argv,
        old_content=" ".join([sm.LOG if layer.log_only else sm.ENFORCE, *layer.limits]) if layer.limits else sm.OFF,
    )


def override_actions(
    layer: SelinuxConfinement, overrides: AppArmorManagedOverrides, tag: str
) -> list[PrivilegedAction]:
    """The change that turns Blocker's deny switches into SELinux limits; [] when nothing changes."""
    limits = [x for x, fields in FIELDS.items() if all(getattr(overrides, f) for f in fields)]
    if sorted(limits) == sorted(layer.limits) and not layer.missing:
        return []
    return [confine_action(layer, limits, log_only=layer.log_only, tag=tag)]


def module_text(act: PrivilegedAction) -> str:
    """The policy module an action would load, for the review dialog ('' when it removes one)."""
    wanted = sm.parse(act.target_path, act.argv)
    if wanted is None:
        return ""
    state = {**wanted, "programs": [{"path": p, "label": sm.own_label(p, {})} for p in wanted["programs"]]}
    return sm.render(sm.module_name(act.target_path), state)


def shell_lines(act: PrivilegedAction) -> list[str]:
    """The equivalent commands, for review and export."""
    import shlex

    name = sm.module_name(act.target_path)
    programs = " ".join(shlex.quote(a) for a in (act.target_path, *act.argv) if a.startswith("/"))
    if act.argv == [sm.OFF]:
        return [f"semodule -r {name}", f"restorecon -F {programs}"]
    return [
        f"cat > {name}.cil <<'EOF'\n{module_text(act)}EOF",
        f"semodule -i {name}.cil",
        f"restorecon -F {programs}",
    ]
