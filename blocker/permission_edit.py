"""Editing an app's permission list: the choices each row offers and how they map back.

Every choice sets Bubblewrap fields (the launcher) and, where AppArmor can enforce it for this
app, Blocker's own AppArmor deny rules (the kernel). Kernel choices only appear when AppArmor is
usable and a profile actually confines the app, or when SELinux can hold that limit. Picking a
launcher-only choice also removes a matching Blocker deny rule, so the list always means what it says.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from blocker import policy, policy_render
from blocker.backends.apparmor import APPARMOR_DIR, serialize_local_override, validate_profile_text
from blocker.backends.selinux import FIELDS, SelinuxConfinement
from blocker.backends.selinux import ROWS as SELINUX_ROWS
from blocker.backends.selinux import override_actions as selinux_actions
from blocker.models import (
    AppArmorManagedOverrides,
    AppArmorMode,
    AppArmorProfile,
    BwrapProfile,
    DesktopApp,
    PrivilegedAction,
)
from blocker.permissions import XDG_ORDER

if TYPE_CHECKING:
    from blocker.backends.history_db import HistoryDB

KERNEL_SUFFIX = ", also in kernel"
Pairs = tuple[tuple[str, Any], ...]


@dataclass(frozen=True)
class Choice:
    label: str
    bwrap: Pairs = ()  # (BwrapProfile field or "xdg_folders.<Folder>", value)
    kernel: Pairs = ()  # (AppArmorManagedOverrides field or "xdg_access.<Folder>", value)


def kernel_capable(aa: AppArmorProfile | SelinuxConfinement | None) -> bool:
    """Blocker's deny rules hold in Enforce and Complain mode; a stub or disabled profile enforces nothing.
    SELinux can always start holding a limit."""
    if isinstance(aa, SelinuxConfinement):
        return True
    return aa is not None and aa.mode in (AppArmorMode.ENFORCE, AppArmorMode.COMPLAIN)


def _toggle(field: str, on: str, off: str, deny: str | None, kernel: bool, *, block_when: bool = False) -> list[Choice]:
    """A two-way launcher setting; `block_when` is the field value that blocks."""
    k_off: Pairs = ((deny, False),) if deny and kernel else ()
    out = [Choice(on, ((field, not block_when),), k_off), Choice(off, ((field, block_when),), k_off)]
    if deny and kernel:
        out.append(Choice(off + KERNEL_SUFFIX, ((field, block_when),), ((deny, True),)))
    return out


def choices_for(key: str, kernel: bool) -> list[Choice]:
    """The choices a row offers; [] for rows that cannot be edited here."""
    if key == "network":
        k_off: Pairs = (("deny_network_ipv4", False), ("deny_network_ipv6", False)) if kernel else ()
        out = [
            Choice("Allowed", (("share_net", True), ("network_isolation", "host")), k_off),
            Choice("Internet only", (("share_net", True), ("network_isolation", "pasta")), k_off),
            Choice("Blocked", (("share_net", False),), k_off),
        ]
        if kernel:
            out.append(
                Choice(
                    "Blocked" + KERNEL_SUFFIX,
                    (("share_net", False),),
                    (("deny_network_ipv4", True), ("deny_network_ipv6", True)),
                )
            )
        return out
    simple = {
        "wayland": ("wayland", "deny_wayland"),
        "x11": ("x11", "deny_x11"),
        "audio": ("audio_pipewire", "deny_audio"),
        "camera": ("camera", "deny_camera"),
        "gpu": ("gpu_dri", None),
        "usb": ("usb_devices", "deny_usb"),
        "system_bus": ("dbus_system", None),
    }
    if key in simple:
        field, deny = simple[key]
        return _toggle(field, "Allowed", "Blocked", deny, kernel)
    if key == "home":
        return [
            Choice("Separate sandbox home", (("home_mode", "sandbox"),)),
            Choice("Empty, discarded on exit", (("home_mode", "tmpfs"),)),
            Choice("Read-only", (("home_mode", "real_ro"),)),
            Choice("Allowed", (("home_mode", "real_rw"),)),
        ]
    if key.startswith("xdg:") and key[4:] in XDG_ORDER:
        f = key[4:]
        k_default: Pairs = ((f"xdg_access.{f}", "default"),) if kernel else ()
        out = [
            Choice("Hidden", ((f"xdg_folders.{f}", "none"),), k_default),
            Choice("Read-only", ((f"xdg_folders.{f}", "ro"),), k_default),
            Choice("Allowed", ((f"xdg_folders.{f}", "rw"),), k_default),
        ]
        if kernel:
            out.append(
                Choice("Hidden" + KERNEL_SUFFIX, ((f"xdg_folders.{f}", "none"),), ((f"xdg_access.{f}", "deny"),))
            )
        return out
    if key == "keys":
        return _toggle("hide_ssh_gpg", "Allowed", "Hidden", "deny_ssh_gpg", kernel, block_when=True)
    if key == "drives":
        return [Choice(x, (("drives", v),)) for x, v in (("Hidden", "none"), ("Read-only", "ro"), ("Allowed", "rw"))]
    if key == "private":
        k_off = (("deny_private_files", False),) if kernel else ()
        out = [
            Choice("Allowed", (("hide_private", False), ("hide_others", False)), k_off),
            Choice("Hidden", (("hide_private", True), ("hide_others", False)), k_off),
            Choice("Only its own", (("hide_private", True), ("hide_others", True)), k_off),
        ]
        if kernel:
            out += [Choice(c.label + KERNEL_SUFFIX, c.bwrap, (("deny_private_files", True),)) for c in list(out[1:])]
        return out
    if key == "startup":
        return _toggle("protect_startup", "Allowed", "Read-only", None, False, block_when=True)
    if key == "screen":
        return _toggle("wayland_control", "Allowed", "Asks first", None, False)
    if key == "session_bus":
        return [
            Choice("Filtered", (("dbus_session", True), ("dbus_unfiltered", False))),
            Choice("Blocked", (("dbus_session", False), ("dbus_unfiltered", False))),
        ]
    if key == "pids":
        return _toggle("unshare_pid", "Visible", "Hidden", None, False, block_when=True)
    if key == "groups":
        return _toggle("unshare_user", "Kept", "Dropped", None, False, block_when=True)
    if key == "secrets":
        return [
            Choice("Removed", (("scrub_secrets", True), ("clear_env", False))),
            Choice("Whole environment cleared", (("scrub_secrets", True), ("clear_env", True))),
            Choice("Kept", (("scrub_secrets", False), ("clear_env", False))),
        ]
    if key == "syscalls":
        return _toggle("seccomp", "Allowed", "Blocked", None, False, block_when=True)
    return []


def held_by_home(key: str, bw: BwrapProfile, kernel: bool) -> bool:
    """Nothing to choose: with a home of its own the app has none of your hidden or start-up files."""
    return key in ("private", "startup") and bw.home_mode in ("sandbox", "tmpfs") and not kernel


def _get(obj: object, path: str) -> Any:
    if "." in path:
        attr, sub = path.split(".", 1)
        default = "none" if attr == "xdg_folders" else "default"
        return getattr(obj, attr).get(sub, default)
    return getattr(obj, path)


def current_index(choices: list[Choice], bw: BwrapProfile, ov: AppArmorManagedOverrides | None) -> int:
    """The choice matching today's settings, or -1 when they were set some other way (e.g. unfiltered bus)."""
    for i, c in enumerate(choices):
        if all(_get(bw, f) == v for f, v in c.bwrap) and (ov is None or all(_get(ov, f) == v for f, v in c.kernel)):
            return i
    for i, c in enumerate(choices):  # what the kernel denies is denied, whatever the sandbox would allow
        if ov is not None and any(v for _f, v in c.kernel) and all(_get(ov, f) == v for f, v in c.kernel):
            return i
    return -1


def _set(obj: Any, pairs: Pairs) -> None:
    for path, value in pairs:
        if "." in path:
            attr, sub = path.split(".", 1)
            getattr(obj, attr)[sub] = value
        else:
            setattr(obj, path, value)


def apply_choices(
    bw: BwrapProfile, ov: AppArmorManagedOverrides | None, picks: list[Choice]
) -> tuple[BwrapProfile, AppArmorManagedOverrides | None]:
    """New Bubblewrap profile and overrides with the picked choices applied (inputs untouched)."""
    new_bw = dataclasses.replace(bw, xdg_folders=dict(bw.xdg_folders))
    new_ov = dataclasses.replace(ov, xdg_access=dict(ov.xdg_access)) if ov is not None else None
    for c in picks:
        _set(new_bw, c.bwrap)
        if new_ov is not None:
            _set(new_ov, c.kernel)
    return new_bw, new_ov


def allow(app: DesktopApp, rows: list[str], db: HistoryDB | None = None) -> None:
    """Let an app have these permissions again, in its sandbox and its policy, so that neither blocks them or
    asks the kernel to. What the kernel holds now is changed by the caller, with root's help."""
    from blocker.backends.bwrap import load_bwrap_profile, save_bwrap_profile

    if not rows or not (app.has_saved_bwrap or app.is_bwrap_overridden):
        return  # no settings of its own: only the kernel holds these
    before = load_bwrap_profile(app)
    picks = [choices_for(row, True)[0] for row in rows]
    # (the first field is the one that blocks; an app that may use the internet only keeps that)
    after, _ = apply_choices(before, None, [p for p in picks if _get(before, p.bwrap[0][0]) != p.bwrap[0][1]])
    if after != before:
        save_bwrap_profile(after, title=f"Changed permissions of {app.name}", db=db)
    if policy_render.policy_enabled():
        policy_render.record_kernel_choices(app.app_id, {policy_render.ROW_TO_POLICY[row]: False for row in rows})


def kernel_holds(aa: AppArmorProfile | SelinuxConfinement | None, key: str) -> bool:
    """Whether the app's kernel layer can hold this permission row."""
    return kernel_capable(aa) and (not isinstance(aa, SelinuxConfinement) or key in SELINUX_ROWS)


def kernel_wanted(
    aa: AppArmorProfile | SelinuxConfinement, res: policy.Resolved, base: AppArmorManagedOverrides
) -> AppArmorManagedOverrides:
    """`base` plus the rules the policy asks the kernel for, as far as this kernel layer can hold them."""
    wanted = policy_render.kernel_overrides(res, base)
    if isinstance(aa, SelinuxConfinement):
        can = {f for fields in FIELDS.values() for f in fields}
        return dataclasses.replace(base, **{f: getattr(wanted, f) for f in can})
    return wanted


def local_override_actions(
    profile: AppArmorProfile | SelinuxConfinement, overrides: AppArmorManagedOverrides, tag: str
) -> list[PrivilegedAction]:
    """Write the profile's local/ override and reload it; ValueError when the result does not compile.
    For SELinux: load the app's domain with these limits."""
    if isinstance(profile, SelinuxConfinement):
        return selinux_actions(profile, overrides, tag)
    local_rel = profile.local_include or f"local/{profile.filename}"
    local_abs = Path(profile.local_file_path or str(APPARMOR_DIR / local_rel))
    old_local = local_abs.read_text(encoding="utf-8", errors="replace") if local_abs.exists() else ""
    new_local = serialize_local_override(profile.local_unmanaged_content, overrides)
    if new_local == old_local:
        return []
    ok, err = validate_profile_text(profile.raw_content, staged_rel_files={local_rel: new_local})
    if not ok:
        raise ValueError(f"The AppArmor rules do not compile: {err.splitlines()[0] if err else 'unknown error'}")
    return [
        PrivilegedAction(
            kind="write_file",
            description=f"Update local AppArmor overrides for {profile.profile_name} {tag}",
            target_path=str(local_abs),
            old_content=old_local,
            new_content=new_local,
        ),
        PrivilegedAction(
            kind="reload_apparmor",
            description=f"Reload AppArmor profile {profile.filename} {tag}",
            target_path=profile.file_path,
        ),
    ]
