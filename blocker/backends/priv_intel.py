"""Privilege, file capability, Polkit helper, and user/group access inspector."""

from __future__ import annotations

import contextlib
import grp
import os
import pwd
import shlex
import stat
import struct
import xml.etree.ElementTree as ET  # nosec B405
from dataclasses import dataclass
from pathlib import Path

from blocker.models import (
    AppArmorProfile,
    AppPrivilegeReport,
    DesktopApp,
    PrivilegeTier,
)

POLKIT_ACTIONS_DIR = Path("/usr/share/polkit-1/actions")

LINUX_CAP_NAMES: dict[int, str] = {
    0: "cap_chown",
    1: "cap_dac_override",
    2: "cap_dac_read_search",
    3: "cap_fowner",
    4: "cap_fsetid",
    5: "cap_kill",
    6: "cap_setgid",
    7: "cap_setuid",
    8: "cap_setpcap",
    9: "cap_linux_immutable",
    10: "cap_net_bind_service",
    11: "cap_net_broadcast",
    12: "cap_net_admin",
    13: "cap_net_raw",
    14: "cap_ipc_lock",
    15: "cap_ipc_owner",
    16: "cap_sys_module",
    17: "cap_sys_rawio",
    18: "cap_sys_chroot",
    19: "cap_sys_ptrace",
    20: "cap_sys_pacct",
    21: "cap_sys_admin",
    22: "cap_sys_boot",
    23: "cap_sys_nice",
    24: "cap_sys_resource",
    25: "cap_sys_time",
    26: "cap_sys_tty_config",
    27: "cap_mknod",
    28: "cap_lease",
    29: "cap_audit_write",
    30: "cap_audit_control",
    31: "cap_setfcap",
    32: "cap_mac_override",
    33: "cap_mac_admin",
    34: "cap_syslog",
    35: "cap_wake_alarm",
    36: "cap_block_suspend",
    37: "cap_audit_read",
    38: "cap_perfmon",
    39: "cap_bpf",
    40: "cap_checkpoint_restore",
}

# Groups that grant meaningful host, hardware, or administrative reach to userspace apps
SENSITIVE_GROUP_NOTES: dict[str, str] = {
    "wheel": "sudo / Polkit admin group",
    "sudo": "sudo admin group",
    "adm": "system logs & monitoring",
    "sys": "CUPS / system administration",
    "disk": "raw host block disks (root-equivalent)",
    "docker": "Docker daemon socket (root-equivalent)",
    "libvirt": "VM hypervisor control",
    "lxd": "LXD container daemon (root-equivalent)",
    "incus": "Incus daemon (root-equivalent)",
    "kvm": "hardware virtualization (/dev/kvm)",
    "storage": "removable & block storage devices",
    "input": "raw keyboard/mouse input (/dev/input/*)",
    "i2c": "direct SMBus / DDC hardware (/dev/i2c-*)",
    "uucp": "raw serial & microcontroller ports (/dev/ttyACM*, /dev/ttyUSB*)",
    "plugdev": "raw USB & HID peripherals",
    "rfkill": "toggle Wi-Fi & Bluetooth radios (/dev/rfkill)",
    "network": "NetworkManager configuration",
    "wireshark": "raw packet capture",
    "video": "GPU & V4L2 camera nodes (/dev/video*)",
    "render": "DRM render nodes (/dev/dri/renderD*)",
    "audio": "direct ALSA sound devices (/dev/snd/*)",
    "lp": "printer hardware nodes",
    "realtime": "realtime CPU scheduling",
}

ROOT_LAUNCH_WRAPPERS = {"pkexec", "kdesu", "kdesudo", "sudo", "run0", "gksu", "gksudo"}


@dataclass
class HostUserContext:
    username: str
    uid: int
    primary_group: str
    groups: list[str]
    sensitive_groups: list[tuple[str, str]]


def get_current_user_context() -> HostUserContext:
    uid = os.getuid()
    gid = os.getgid()
    try:
        username = pwd.getpwuid(uid).pw_name
    except KeyError:
        username = str(uid)
    try:
        primary_grp = grp.getgrgid(gid).gr_name
    except KeyError:
        primary_grp = str(gid)

    gids = sorted(set(os.getgroups()) | {gid})
    group_names: list[str] = []
    for g in gids:
        with contextlib.suppress(KeyError):
            name = grp.getgrgid(g).gr_name
            if name not in group_names:
                group_names.append(name)

    sensitive = [(g, SENSITIVE_GROUP_NOTES[g]) for g in group_names if g in SENSITIVE_GROUP_NOTES]
    return HostUserContext(
        username=username,
        uid=uid,
        primary_group=primary_grp,
        groups=group_names,
        sensitive_groups=sensitive,
    )


def read_file_capabilities(binary_path: Path) -> list[str]:
    """Decode Linux `security.capability` vfs_cap_data xattr in pure Python."""
    try:
        raw = os.getxattr(binary_path, "security.capability", follow_symlinks=True)
    except OSError:
        return []

    if len(raw) < 20:
        return []
    with contextlib.suppress(struct.error):
        magic_etc, p0, i0, p1, i1 = struct.unpack_from("<IIIII", raw, 0)
        version = magic_etc & 0xFF000000
        if version not in (0x01000000, 0x02000000, 0x03000000):
            return []
        bits = (p0 | i0) | ((p1 | i1) << 32)
        return [LINUX_CAP_NAMES.get(b, f"cap_{b}") for b in range(64) if bits & (1 << b)]
    return []


def load_polkit_action_index(polkit_dir: Path = POLKIT_ACTIONS_DIR) -> list[tuple[str, str, str]]:
    """Return [(action_id, policy_filename_stem, exec_path)] from /usr/share/polkit-1/actions/."""
    entries: list[tuple[str, str, str]] = []
    if not polkit_dir.is_dir():
        return entries

    for p in sorted(polkit_dir.glob("*.policy")):
        stem = p.stem.lower()
        with contextlib.suppress(OSError, ET.ParseError):
            # Policy files are trusted root-owned XML in /usr/share/polkit-1/actions
            root = ET.fromstring(p.read_text(encoding="utf-8", errors="replace"))  # noqa: S314  # nosec B314
            for act in root.findall(".//action"):
                act_id = (act.attrib.get("id") or "").strip()
                exec_path = ""
                for ann in act.findall("annotate"):
                    if ann.attrib.get("key") == "org.freedesktop.policykit.exec.path":
                        exec_path = (ann.text or "").strip()
                if act_id:
                    entries.append((act_id, stem, exec_path))
    return entries


def _detect_exec_escalation(exec_line: str) -> str:
    if "admin://" in exec_line:
        return "admin:// GVFS/KIO root URI"
    try:
        tokens = shlex.split(exec_line)
    except ValueError:
        tokens = exec_line.split()

    for tok in tokens[:3]:
        base = Path(tok).name.lower()
        if base in ROOT_LAUNCH_WRAPPERS:
            return base
    return ""


def _read_running_proc_uid(pids: list[tuple[int, str]]) -> int | None:
    for pid, _ in pids:
        status_file = Path(f"/proc/{pid}/status")
        with contextlib.suppress(OSError, ValueError):
            for line in status_file.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("Uid:"):
                    parts = line.split()
                    if len(parts) >= 3:
                        return int(parts[2])  # effective UID
    return None


def analyze_app_privilege(
    app: DesktopApp,
    user_ctx: HostUserContext,
    polkit_index: list[tuple[str, str, str]],
    profiles_by_file: dict[str, AppArmorProfile],
) -> AppPrivilegeReport:
    """Assess whether an app runs as root, holds file caps/Polkit helpers, or inherits user groups."""
    reasons: list[str] = []
    escalation = _detect_exec_escalation(app.exec_line)
    file_caps: list[str] = []
    setuid_user = ""
    setgid_group = ""
    matched_polkit: list[str] = []

    bin_real = Path(app.binary_path).resolve() if (app.binary_path and Path(app.binary_path).exists()) else None
    if bin_real and bin_real.is_file():
        with contextlib.suppress(OSError):
            st = bin_real.stat()
            if st.st_mode & stat.S_ISUID:
                try:
                    setuid_user = pwd.getpwuid(st.st_uid).pw_name
                except KeyError:
                    setuid_user = str(st.st_uid)
            if st.st_mode & stat.S_ISGID:
                try:
                    setgid_group = grp.getgrgid(st.st_gid).gr_name
                except KeyError:
                    setgid_group = str(st.st_gid)
        file_caps = read_file_capabilities(bin_real)

    # Match Polkit root helper policies
    app_tokens = {
        app.app_id.lower(),
        app.binary_name.lower(),
    }
    app_tokens.discard("")
    # Avoid self-matching Blocker's own polkit policy to unrelated apps
    for act_id, stem, exec_path in polkit_index:
        act_low = act_id.lower()
        is_match = any(
            len(tok) >= 5 and (tok == act_low or act_low.startswith(f"{tok}.") or stem == tok) for tok in app_tokens
        ) or (bool(app.binary_name) and len(app.binary_name) >= 5 and exec_path.endswith(f"/{app.binary_name}"))
        if is_match and act_id not in matched_polkit:
            matched_polkit.append(act_id)

    live_euid = _read_running_proc_uid(app.running_pids)

    # Determine PrivilegeTier
    tier = PrivilegeTier.USER
    run_user = user_ctx.username
    run_uid = user_ctx.uid

    if escalation:
        tier = PrivilegeTier.ROOT
        run_user = "root"
        run_uid = 0
        reasons.append(f"Launcher escalates to root via {escalation}")
    if setuid_user == "root" or live_euid == 0:
        tier = PrivilegeTier.ROOT
        run_user = "root"
        run_uid = 0
        reasons.append("Runs with effective UID 0 (root)")
    elif setuid_user:
        tier = PrivilegeTier.ELEVATED
        reasons.append(f"Setuid binary owned by '{setuid_user}'")

    if setgid_group:
        if tier == PrivilegeTier.USER:
            tier = PrivilegeTier.ELEVATED
        reasons.append(f"Setgid binary ('{setgid_group}' group)")

    if file_caps:
        if tier == PrivilegeTier.USER:
            tier = PrivilegeTier.ELEVATED
        reasons.append(f"File capabilities on binary: {', '.join(file_caps)}")

    if matched_polkit:
        if tier == PrivilegeTier.USER:
            tier = PrivilegeTier.ELEVATED
        reasons.append(f"Polkit privileged helper: {', '.join(matched_polkit[:2])}")

    # Check matched AppArmor profile capabilities
    for fname in app.matched_apparmor:
        prof = profiles_by_file.get(fname)
        if prof and prof.capabilities:
            reasons.append(f"AppArmor profile declares capabilities: {', '.join(prof.capabilities[:4])}")
            break

    groups_isolated = (app.is_bwrap_overridden or app.has_saved_bwrap) and app.bwrap_unshares_user

    if tier == PrivilegeTier.USER:
        if groups_isolated:
            reasons.append(
                f"Runs as {user_ctx.username} (uid={user_ctx.uid}) with bwrap --unshare-user "
                "(supplementary host groups & file caps stripped)"
            )
        elif user_ctx.sensitive_groups:
            grp_list = ", ".join(g for g, _ in user_ctx.sensitive_groups[:6])
            reasons.append(
                f"Runs as {user_ctx.username} (uid={user_ctx.uid}) inheriting {len(user_ctx.groups)} "
                f"groups including: {grp_list}"
            )
        else:
            reasons.append(f"Runs as standard user {user_ctx.username} (uid={user_ctx.uid})")

    return AppPrivilegeReport(
        tier=tier,
        run_user=run_user,
        run_uid=run_uid,
        primary_group="root" if run_uid == 0 else user_ctx.primary_group,
        supplementary_groups=[] if run_uid == 0 else list(user_ctx.groups),
        sensitive_groups=[] if run_uid == 0 else list(user_ctx.sensitive_groups),
        file_caps=file_caps,
        setuid_user=setuid_user,
        setgid_group=setgid_group,
        polkit_actions=matched_polkit,
        escalation_cmd=escalation,
        groups_isolated_by_bwrap=groups_isolated,
        reasons=reasons,
    )
