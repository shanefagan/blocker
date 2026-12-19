"""One permission list per app: what it can reach, and which layer enforces each limit.

Blocker's settings are mechanisms (bwrap flags, AppArmor deny switches). This module reads them
as the permissions people recognise from Flatpak and Flatseal, grouped the same way, and says
for each one whether the launcher (Bubblewrap), the kernel (AppArmor) or nothing restricts it.
Being honest about coverage matters most: a Bubblewrap limit only applies to launches that go
through the sandbox. Blocker's AppArmor rules are explicit deny rules, which the kernel enforces
in Enforce and Complain mode alike (Complain only relaxes a profile's other rules). Edits made in
the list go through permission_edit.py, which maps each choice back onto the same settings.
"""

from __future__ import annotations

from dataclasses import dataclass

from blocker.models import AppArmorMode, AppArmorProfile, BwrapProfile

LAUNCH_WRAPPED = "wrapped"  # the desktop launcher always starts the app in its sandbox
LAUNCH_ON_DEMAND = "on_demand"  # a saved sandbox, used only through "Run in bwrap"
LAUNCH_NONE = "none"  # no sandbox at all

LAUNCHER, KERNEL = "launcher", "kernel"
GROUPS = ("Network", "Display", "Audio and video", "Devices", "Files", "Session bus", "Isolation")
XDG_ORDER = ("Downloads", "Documents", "Pictures", "Music", "Videos", "Desktop")


@dataclass(frozen=True)
class Permission:
    group: str
    label: str
    access: str  # plain words: "Allowed", "Blocked", "Read-only", "Hidden", "Filtered", ...
    enforced_by: tuple[str, ...] = ()  # LAUNCHER and/or KERNEL; empty = nothing restricts it
    note: str = ""
    key: str = ""  # stable id used by permission_edit (network, x11, xdg:Documents, ...)

    @property
    def restricted(self) -> bool:
        return bool(self.enforced_by)


def enforced_label(p: Permission) -> str:
    names = {LAUNCHER: "Launcher", KERNEL: "Kernel"}
    return " + ".join(names[x] for x in p.enforced_by) or "Nothing"


def launch_mode(*, wrapped: bool, saved: bool) -> str:
    return LAUNCH_WRAPPED if wrapped else LAUNCH_ON_DEMAND if saved else LAUNCH_NONE


class _Builder:
    def __init__(self, launch: str, aa: AppArmorProfile | None) -> None:
        self.launcher = launch in (LAUNCH_WRAPPED, LAUNCH_ON_DEMAND)
        self.aa = aa
        self.kernel_mode = aa.mode if aa is not None else None
        self.rows: list[Permission] = []

    def add(
        self, key: str, group: str, label: str, launcher: str | None, kernel: bool = False, *, note: str = ""
    ) -> None:
        """launcher = the limit the sandbox sets (None: none); kernel = a Blocker deny rule covers it."""
        by: list[str] = []
        access = "Allowed"
        notes = [note] if note else []
        if self.launcher and launcher:  # on-demand sandboxes: launch_summary says when these apply
            by.append(LAUNCHER)
            access = launcher
        # Explicit deny rules hold in Complain mode too; a stub (unconfined) or disabled profile enforces nothing
        if kernel and self.kernel_mode in (AppArmorMode.ENFORCE, AppArmorMode.COMPLAIN):
            by.append(KERNEL)
            access = "Blocked"
        self.rows.append(Permission(group, label, access, tuple(by), "; ".join(notes), key))


def permission_rows(bw: BwrapProfile, launch: str, aa: AppArmorProfile | None = None) -> list[Permission]:
    """The app's permissions, given its Bubblewrap profile, how it launches and its AppArmor profile.

    `aa` is the profile that actually confines the app, or None when AppArmor is not usable or no
    profile matches. The kernel column only counts Blocker's own deny rules; a profile's built-in
    rules may restrict more than shown here.
    """
    ov = aa.managed_overrides if aa is not None else None
    b = _Builder(launch, aa)

    def deny(name: str) -> bool:
        return bool(ov is not None and getattr(ov, name, False))

    # Network
    net = "Blocked" if not bw.share_net else "Internet only" if bw.network_isolation == "pasta" else None
    net_note = "host services on localhost are hidden" if bw.share_net and bw.network_isolation == "pasta" else ""
    b.add(
        "network",
        "Network",
        "Network access",
        net,
        deny("deny_network_ipv4") and deny("deny_network_ipv6"),
        note=net_note,
    )

    # Display
    b.add("wayland", "Display", "Wayland", None if bw.wayland else "Blocked", deny("deny_wayland"))
    x11_note = "" if not bw.x11 else "X11 apps can read other X11 windows and keystrokes"
    b.add("x11", "Display", "X11 (XWayland)", None if bw.x11 else "Blocked", deny("deny_x11"), note=x11_note)

    # Audio and video
    b.add(
        "audio",
        "Audio and video",
        "Audio playback and microphone",
        None if bw.audio_pipewire else "Blocked",
        deny("deny_audio"),
    )
    b.add("camera", "Audio and video", "Camera", None if bw.camera else "Blocked", deny("deny_camera"))

    # Devices
    b.add("gpu", "Devices", "GPU acceleration", None if bw.gpu_dri else "Blocked")
    b.add("usb", "Devices", "USB devices", None if bw.usb_devices else "Blocked", deny("deny_usb"))

    # Files
    home = {"sandbox": "Separate sandbox home", "tmpfs": "Empty, discarded on exit", "real_ro": "Read-only"}
    b.add("home", "Files", "Home folder", home.get(bw.home_mode))
    folder_access = {"none": "Hidden", "ro": "Read-only", "rw": None}
    xdg_access = ov.xdg_access if ov is not None else {}
    for folder in XDG_ORDER:
        mode = bw.xdg_folders.get(folder, "none")
        b.add(f"xdg:{folder}", "Files", folder, folder_access.get(mode), xdg_access.get(folder) == "deny")
    hidden_home = bw.home_mode in ("sandbox", "tmpfs")
    b.add(
        "keys",
        "Files",
        "SSH, GPG and cloud keys",
        "Hidden" if hidden_home or bw.hide_ssh_gpg else None,
        deny("deny_ssh_gpg"),
    )
    private = "Hidden" if hidden_home else "Read-only" if bw.home_mode == "real_ro" else None
    b.add("private", "Files", "Browser profiles, mail and wallets", private, deny("deny_private_files"))
    if bw.extra_binds:
        n = len(bw.extra_binds)
        b.add(
            "extra",
            "Files",
            f"{n} extra folder{'s' if n != 1 else ''}",
            "Shared",
            note="mounted into the sandbox on purpose",
        )

    # Session bus
    if not bw.dbus_session:
        bus, bus_note = "Blocked", ""
    elif bw.dbus_unfiltered:
        bus, bus_note = None, "unfiltered: it can start programs outside the sandbox through systemd"
    else:
        bus, bus_note = "Filtered", f"may talk to {len(bw.dbus_talk)} names (portals, notifications, tray)"
    b.add("session_bus", "Session bus", "Session bus", bus, note=bus_note)
    b.add("system_bus", "Session bus", "System bus", None if bw.dbus_system else "Blocked")

    # Isolation
    b.add("pids", "Isolation", "Other apps' processes", "Hidden" if bw.unshare_pid else None)
    b.add("groups", "Isolation", "Host groups and file capabilities", "Dropped" if bw.unshare_user else None)
    secrets = "Cleared" if bw.clear_env else "Removed" if bw.scrub_secrets else None
    b.add("secrets", "Isolation", "Tokens and agent sockets in the environment", secrets)
    b.add("syscalls", "Isolation", "Dangerous system calls", "Blocked" if bw.seccomp else None, note="seccomp filter")
    return b.rows


def launch_summary(name: str, launch: str, aa: AppArmorProfile | None, outside: int = 0) -> str:
    """One or two plain sentences on what the list below covers."""
    parts = {
        LAUNCH_WRAPPED: f"Launcher limits apply every time {name} starts from its desktop launcher.",
        LAUNCH_ON_DEMAND: (
            f'Launcher limits apply only when {name} is started with "Run in bwrap"; its desktop launcher '
            "is not wrapped."
        ),
        LAUNCH_NONE: f"{name} has no sandbox, so no launcher limits apply.",
    }
    out = [parts[launch]]
    if aa is not None:
        mode = {
            AppArmorMode.ENFORCE: "enforces its rules",
            AppArmorMode.COMPLAIN: "is in Complain mode: Blocker's deny rules still block, its other rules only log",
            AppArmorMode.UNCONFINED: "is a stub that confines nothing",
            AppArmorMode.DISABLED: "is disabled",
        }[aa.mode]
        out.append(f"AppArmor profile {aa.filename} {mode}.")
    if outside:
        out.append(f"⚠ {outside} running instance{'s are' if outside != 1 else ' is'} outside the sandbox right now.")
    return " ".join(out)


def as_dicts(rows: list[Permission]) -> list[dict]:
    """For blocker-mcp and blockerctl --json."""
    return [
        {
            "group": r.group,
            "permission": r.label,
            "access": r.access,
            "enforced_by": list(r.enforced_by),
            "note": r.note,
        }
        for r in rows
    ]
