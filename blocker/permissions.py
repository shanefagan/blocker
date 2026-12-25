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

import time
from dataclasses import dataclass
from typing import Any

from blocker.backends import drives
from blocker.i18n import N_, tr, trn
from blocker.models import AppArmorMode, AppArmorProfile, BwrapProfile, DesktopApp

LAUNCH_WRAPPED = "wrapped"  # the desktop launcher always starts the app in its sandbox
LAUNCH_ON_DEMAND = "on_demand"  # a saved sandbox, used only through "Run Sandboxed"
LAUNCH_NONE = "none"  # no sandbox at all

LAUNCHER, KERNEL = "launcher", "kernel"
GROUPS = (
    N_("Network"),
    N_("Display"),
    N_("Audio and video"),
    N_("Devices"),
    N_("Files"),
    N_("Session bus"),
    N_("Isolation"),
)
XDG_ORDER = ("Downloads", "Documents", "Pictures", "Music", "Videos", "Desktop")


@dataclass(frozen=True)
class Permission:
    group: str
    label: str
    access: str  # plain words: N_("Allowed"), N_("Blocked"), N_("Read-only"), N_("Hidden"), N_("Filtered"), ...
    enforced_by: tuple[str, ...] = ()  # LAUNCHER and/or KERNEL; empty = nothing restricts it
    note: str = ""
    key: str = ""  # stable id used by permission_edit (network, x11, xdg:Documents, ...)

    @property
    def restricted(self) -> bool:
        return bool(self.enforced_by)


def enforced_label(p: Permission) -> str:
    names = {LAUNCHER: tr("Sandbox"), KERNEL: tr("Kernel")}
    return " + ".join(names[x] for x in p.enforced_by) or tr("Nothing")


def launch_mode(*, wrapped: bool, saved: bool) -> str:
    return LAUNCH_WRAPPED if wrapped else LAUNCH_ON_DEMAND if saved else LAUNCH_NONE


class _Builder:
    def __init__(self, launch: str, aa: AppArmorProfile | None) -> None:
        self.launcher = launch in (LAUNCH_WRAPPED, LAUNCH_ON_DEMAND)
        self.aa = aa
        self.kernel_mode = aa.mode if aa is not None else None
        found = aa.found if aa is not None and aa.filename == "SELinux" else None
        self.tried = found.tried if found is not None else {}
        self.rows: list[Permission] = []

    def add(
        self,
        key: str,
        group: str,
        label: str,
        launcher: str | None,
        kernel: bool = False,
        *,
        note: str = "",
        otherwise: str = N_("Allowed"),
    ) -> None:
        """launcher = the limit the sandbox sets (None: none); kernel = a Blocker deny rule covers it;
        otherwise = what applies without either."""
        by: list[str] = []
        access = otherwise
        notes = [note] if note else []
        if self.launcher and launcher:  # on-demand sandboxes: launch_summary says when these apply
            by.append(LAUNCHER)
            access = launcher
        # Explicit deny rules hold in Complain mode too; a stub (unconfined) or disabled profile enforces nothing
        # (SELinux in log-only mode blocks nothing: its denials have no such exception)
        logs = self.kernel_mode == AppArmorMode.COMPLAIN and self.aa.filename == "SELinux"
        if kernel and self.kernel_mode in (AppArmorMode.ENFORCE, AppArmorMode.COMPLAIN) and not logs:
            by.append(KERNEL)
            access = N_("Blocked")
        if key in self.tried:
            notes.append(tried_note(self.tried[key], only_logs=logs))
        self.rows.append(Permission(group, label, access, tuple(by), "; ".join(notes), key))


def tried_note(tried: Any, *, only_logs: bool) -> str:
    """How often the app ran into a limit that SELinux holds, or would hold (selinux_log.Tried)."""
    from blocker.problems import ago

    text = (
        trn(
            "SELinux would have blocked it {n} time, {when}",
            "SELinux would have blocked it {n} times, last {when}",
            tried.count,
        )
        if only_logs
        else trn("the app tried {n} time, {when}", "the app tried {n} times, last {when}", tried.count)
    )
    return text.format(n=tried.count, when=ago(tried.last_ts))


def _use_note(app: DesktopApp | None, *uses: str) -> str:
    """Whether the app is recording with one of these now, or did before."""
    if app is None:
        return ""
    if any(use in app.records for use in uses):
        return tr("recording now")
    times = [app.recorded[use] for use in uses if use in app.recorded]
    if not times:
        return ""
    last = max(times)
    return (
        tr("last recorded {date}").format(date=time.strftime("%x", time.localtime(last)))
        if last
        else tr("has recorded")
    )


def _screen_note(app: DesktopApp | None, limited: bool) -> str:
    """Saved grants to see the screen, and a desktop that doesn't ask at all."""
    from blocker.backends import screen_grants

    if app is None:
        return ""
    notes = [_use_note(app, "screen")]
    saved = [g for g in app.portal_grants if g.table == "screencast"]
    if saved:
        what = screen_grants.describe(list(dict.fromkeys(s for g in saved for s in g.scope)))
        notes.append(
            tr("may capture {what} again without asking").format(what=what)
            if what
            else tr("may capture the screen again without asking")
        )
    if not limited and app.desktop_powers:
        notes.append(tr("this desktop only asks for apps in a sandbox"))
    return "; ".join(n for n in notes if n)


def permission_rows(
    bw: BwrapProfile, launch: str, aa: AppArmorProfile | None = None, app: DesktopApp | None = None
) -> list[Permission]:
    """The app's permissions, given its Bubblewrap profile, how it launches and its AppArmor profile.

    With `app`, notes say what it uses and what the desktop granted it.

    `aa` is the profile that actually confines the app, or None when AppArmor is not usable or no
    profile matches. The kernel column only counts Blocker's own deny rules; a profile's built-in
    rules may restrict more than shown here.
    """
    ov = aa.managed_overrides if aa is not None else None
    b = _Builder(launch, aa)

    def deny(name: str) -> bool:
        return bool(ov is not None and getattr(ov, name, False))

    # Network
    net = N_("Blocked") if not bw.share_net else N_("Internet only") if bw.network_isolation == "pasta" else None
    net_note = N_("host services on localhost are hidden") if bw.share_net and bw.network_isolation == "pasta" else ""
    b.add(
        "network",
        N_("Network"),
        N_("Network access"),
        net,
        deny("deny_network_ipv4") and deny("deny_network_ipv6"),
        note=net_note,
    )

    # Display
    b.add("wayland", N_("Display"), N_("Wayland"), None if bw.wayland else N_("Blocked"), deny("deny_wayland"))
    x11_note = "" if not bw.x11 else N_("X11 apps can read other X11 windows and keystrokes")
    b.add(
        "x11", N_("Display"), N_("X11 (XWayland)"), None if bw.x11 else N_("Blocked"), deny("deny_x11"), note=x11_note
    )

    control = None if bw.wayland_control else N_("Asks first")
    b.add(
        "screen",
        N_("Display"),
        N_("Screen, other windows and fake input"),
        control if bw.wayland else N_("Blocked"),
        note=_screen_note(app, b.launcher and control is not None),
        otherwise=N_("Asks first") if app is not None and not app.desktop_powers else N_("Allowed"),
    )

    # Audio and video
    b.add(
        "audio",
        N_("Audio and video"),
        N_("Audio playback and microphone"),
        None if bw.audio_pipewire else N_("Blocked"),
        deny("deny_audio"),
        note=_use_note(app, "microphone", "system-sound"),
    )
    b.add(
        "camera",
        N_("Audio and video"),
        N_("Camera"),
        None if bw.camera else N_("Blocked"),
        deny("deny_camera"),
        note=_use_note(app, "camera"),
    )

    # Devices
    b.add("gpu", N_("Devices"), N_("GPU acceleration"), None if bw.gpu_dri else N_("Blocked"))
    b.add("usb", N_("Devices"), N_("USB devices"), None if bw.usb_devices else N_("Blocked"), deny("deny_usb"))

    # Files
    home = {"sandbox": N_("Separate sandbox home"), "tmpfs": N_("Empty, discarded on exit"), "real_ro": N_("Read-only")}
    b.add("home", N_("Files"), N_("Home folder"), home.get(bw.home_mode))
    folder_access = {"none": N_("Hidden"), "ro": N_("Read-only"), "rw": None}
    xdg_access = ov.xdg_access if ov is not None else {}
    for folder in XDG_ORDER:
        mode = bw.xdg_folders.get(folder, "none")
        b.add(f"xdg:{folder}", N_("Files"), folder, folder_access.get(mode), xdg_access.get(folder) == "deny")
    where = ", ".join(str(d) for d in drives.find()) if app is not None else ""
    b.add("drives", N_("Files"), N_("Other drives"), folder_access.get(bw.drives), note=where)
    hidden_home = bw.home_mode in ("sandbox", "tmpfs")
    b.add(
        "keys",
        N_("Files"),
        N_("SSH, GPG and cloud keys"),
        N_("Hidden") if hidden_home or bw.hide_ssh_gpg else None,
        deny("deny_ssh_gpg"),
    )
    private = N_("Hidden") if hidden_home or bw.hide_private else N_("Read-only") if bw.home_mode == "real_ro" else None
    if bw.hide_others and not hidden_home:
        private = N_("Only its own")
    others = N_("Other apps' hidden folders: browsers, mail, wallets, settings")
    b.add("private", N_("Files"), others, private, deny("deny_private_files"))
    startup = (
        N_("Hidden") if hidden_home else N_("Read-only") if bw.protect_startup or bw.home_mode == "real_ro" else None
    )
    b.add("startup", N_("Files"), N_("Start-up files and settings with commands"), startup)
    if bw.extra_binds:
        n = len(bw.extra_binds)
        b.add(
            "extra",
            N_("Files"),
            f"{n} extra folder{'s' if n != 1 else ''}",
            N_("Shared"),
            note=N_("mounted into the sandbox on purpose"),
        )

    # Session bus
    if not bw.dbus_session:
        bus, bus_note = N_("Blocked"), ""
    elif bw.dbus_unfiltered:
        bus, bus_note = None, N_("unfiltered: it can start programs outside the sandbox through systemd")
    else:
        bus, bus_note = N_("Filtered"), f"may talk to {len(bw.dbus_talk)} names (portals, notifications, tray)"
    b.add("session_bus", N_("Session bus"), N_("Session bus"), bus, note=bus_note)
    b.add("system_bus", N_("Session bus"), N_("System bus"), None if bw.dbus_system else N_("Blocked"))

    # Isolation
    b.add("pids", N_("Isolation"), N_("Other apps' processes"), N_("Hidden") if bw.unshare_pid else None)
    b.add(
        "groups", N_("Isolation"), N_("Host groups and file capabilities"), N_("Dropped") if bw.unshare_user else None
    )
    secrets = N_("Cleared") if bw.clear_env else N_("Removed") if bw.scrub_secrets else None
    b.add("secrets", N_("Isolation"), N_("Tokens and agent sockets in the environment"), secrets)
    b.add(
        "syscalls",
        N_("Isolation"),
        N_("Dangerous system calls"),
        N_("Blocked") if bw.seccomp else None,
        note=N_("seccomp filter"),
    )
    return b.rows


def launch_summary(name: str, launch: str, aa: AppArmorProfile | None, outside: int = 0) -> str:
    """One or two plain sentences on what the list below covers (in the user's language)."""
    parts = {
        LAUNCH_WRAPPED: tr("{name} always starts in its sandbox, which holds the limits marked Sandbox."),
        LAUNCH_ON_DEMAND: tr(
            "{name} only starts in this sandbox through Run Sandboxed. From the menu it starts without it, and "
            "the limits marked Sandbox don't hold."
        ),
        LAUNCH_NONE: tr(
            "{name} starts without a sandbox, so it can do all that you can. The list shows what a sandbox would "
            "leave it."
        ),
    }
    out = [parts[launch].format(name=name)]
    if aa is not None and aa.filename == "SELinux":
        if aa.missing:
            out.append(
                tr("⚠ SELinux doesn't hold every limit chosen for this app: {limits}. Apply them again.").format(
                    limits=", ".join(aa.missing)
                )
            )
        elif aa.mode == AppArmorMode.ENFORCE:
            out.append(tr("SELinux holds the kernel limits below, however the app is started."))
        elif aa.mode == AppArmorMode.COMPLAIN:
            only_logs = tr("SELinux only logs what it would block for this app: {limits}.")
            out.append(only_logs.format(limits=", ".join(aa.limits)))
        if aa.found is not None and aa.found.amiss and aa.mode == AppArmorMode.ENFORCE:
            out.append(
                tr(
                    "⚠ SELinux also denied it something that no limit here is about. "
                    "If it doesn't work right, let it only log."
                )
            )
    elif aa is not None:
        sentence = {
            AppArmorMode.ENFORCE: tr("AppArmor profile {profile} enforces its rules."),
            AppArmorMode.COMPLAIN: tr(
                "AppArmor profile {profile} is in Complain mode: Blocker's deny rules still block, "
                "its other rules only log."
            ),
            AppArmorMode.UNCONFINED: tr("AppArmor profile {profile} is a stub that confines nothing."),
            AppArmorMode.DISABLED: tr("AppArmor profile {profile} is disabled."),
        }[aa.mode]
        out.append(sentence.format(profile=aa.filename))
    if outside:
        out.append(
            "⚠ "
            + trn(
                "{n} running instance is outside the sandbox right now.",
                "{n} running instances are outside the sandbox right now.",
                outside,
            ).format(n=outside)
        )
    return " ".join(out)


def as_dicts(rows: list[Permission]) -> list[dict]:
    """For blocker-mcp and blockerctl --json."""
    return [
        {
            "key": r.key,  # stays the same; the words may change
            "restricted": r.restricted,
            "enforced_by": list(r.enforced_by),
            "group": r.group,
            "permission": r.label,
            "access": r.access,
            "note": r.note,
        }
        for r in rows
    ]


@dataclass(frozen=True)
class Protection:
    """One app's protection in plain words, for the app list (label, colour, sentence, sort rank)."""

    label: str
    variant: str
    detail: str
    rank: int

    @property
    def holds(self) -> bool:
        """It limits the app however you normally start it (a sandbox on demand doesn't)."""
        return self.rank >= 4 and self.label != "On demand"


def protection(
    *, launch: str, aa_mode: AppArmorMode | None, outside: bool = False, selinux: bool = False
) -> Protection:
    """What protects an app: its sandbox at launch, the kernel (AppArmor or SELinux), both, or nothing."""
    if outside:
        return Protection(
            N_("⚠ Outside"), "red", N_("Running outside its sandbox right now, so the sandbox protects nothing."), 0
        )
    kernel = aa_mode == AppArmorMode.ENFORCE
    if selinux and kernel and launch != LAUNCH_WRAPPED:
        return Protection(
            N_("Kernel limits"), "blue", N_("SELinux holds the limits you chose, however the app is started."), 4
        )
    if selinux and kernel:
        return Protection(
            N_("Sandbox + kernel"), "green", N_("Sandboxed on every launch, and SELinux holds the limits you chose."), 7
        )
    if selinux:
        aa_mode = None  # a domain that only logs protects nothing
    if launch == LAUNCH_WRAPPED and kernel:
        return Protection(
            N_("Sandbox + kernel"), "green", N_("Sandboxed on every launch, and AppArmor enforces its profile."), 7
        )
    if kernel:
        return Protection(N_("Kernel"), "green", N_("AppArmor enforces its profile however the app is started."), 6)
    if launch == LAUNCH_WRAPPED:
        return Protection(N_("Sandboxed"), "purple", N_("Every launch from its menu entry runs in its sandbox."), 5)
    if launch == LAUNCH_ON_DEMAND:
        return Protection(
            N_("On demand"), "blue", N_("Has a sandbox, but it only starts in it through Run Sandboxed."), 4
        )
    if aa_mode == AppArmorMode.COMPLAIN:
        return Protection(
            N_("Logging"), "amber", N_("AppArmor logs what its profile would block; only explicit deny rules hold."), 3
        )
    if aa_mode == AppArmorMode.UNCONFINED:
        return Protection(N_("None"), "gray", N_("Its AppArmor profile is a stub that allows everything."), 2)
    if aa_mode == AppArmorMode.DISABLED:
        return Protection(N_("None"), "gray", N_("Its AppArmor profile is disabled."), 1)
    return Protection(N_("None"), "gray", N_("Nothing limits this app beyond your user account."), 1)
