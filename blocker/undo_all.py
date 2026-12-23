"""Putting back everything Blocker changed on this system, for whoever stops using it.

Nothing has to be put back for apps to work without Blocker: wrapped entries start the app as before
once the sandbox runner is gone, and what the kernel layers enforce doesn't need Blocker. This takes
those away too. The history has every step, so it can be undone while Blocker is installed.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
from pathlib import Path

from blocker import preferences
from blocker.backends import apparmor, audit_log, launcher_exec, netmon_client
from blocker.helper import selinux_module
from blocker.i18n import tr
from blocker.models import AppArmorManagedOverrides, AppArmorProfile, PrivilegedAction, ProfileOrigin


@dataclass
class UndoAll:
    launchers: dict[Path, str] = field(default_factory=dict)  # wrapped menu entry -> app ID
    autostart: dict[Path, str] = field(default_factory=dict)  # wrapped login entry -> app ID
    profiles: list[str] = field(default_factory=list)  # AppArmor profiles Blocker copied or wrote
    rules: list[str] = field(default_factory=list)  # packaged profiles with rules from Blocker
    selinux: list[str] = field(default_factory=list)  # programs with SELinux limits
    background: bool = False  # Blocker itself starts at login
    monitor: bool = False
    audit_log: bool = False
    actions: list[PrivilegedAction] = field(default_factory=list)  # the part that needs an administrator

    def __bool__(self) -> bool:
        return bool(self.launchers or self.autostart or self.background or self.actions)

    def lines(self) -> list[str]:
        """What it does, a line for each kind of change."""
        out = []
        for text, items in (
            (tr("Start outside a sandbox again: {names}"), [p.stem for p in self.launchers]),
            (tr("Start outside a sandbox at login again: {names}"), [p.stem for p in self.autostart]),
            (tr("Remove the AppArmor profiles Blocker made: {names}"), self.profiles),
            (tr("Remove Blocker's rules from these AppArmor profiles: {names}"), self.rules),
            (tr("Remove SELinux's limits on: {names}"), self.selinux),
        ):
            if items:
                out.append(text.format(names=", ".join(sorted(items, key=str.lower))))
        if self.background:
            out.append(tr("Stop starting Blocker in the system tray at login"))
        if self.monitor:
            out.append(tr("Turn the network monitor off"))
        if self.audit_log:
            out.append(tr("Make auditd's log readable by root only again"))
        return out


def _wrapped(folder: Path) -> dict[Path, str]:
    found = {}
    with contextlib.suppress(OSError):
        for path in sorted(folder.glob("*.desktop")):
            with contextlib.suppress(OSError):
                text = path.read_text(encoding="utf-8", errors="replace")
                if launcher_exec.WRAP_KEY in text and launcher_exec.is_wrapped(text):
                    found[path] = launcher_exec.app_of(launcher_exec.main_keys(text).get("Exec", "")) or path.stem
    return found


def _made_by_blocker(profile: AppArmorProfile) -> bool:
    return profile.origin == ProfileOrigin.BLOCKER or "# Adapted by Blocker for " in profile.raw_content


def _apparmor(undo: UndoAll, profiles: list[AppArmorProfile]) -> None:
    rules: dict[str, PrivilegedAction] = {}  # one for a packaged profile and Blocker's copy of it
    reload: list[PrivilegedAction] = []
    for p in profiles:
        text = ""
        with contextlib.suppress(OSError, TypeError):
            text = Path(p.local_file_path).read_text(encoding="utf-8", errors="replace")
        ruled = apparmor.BEGIN_MARKER in text
        if ruled:
            rest = apparmor.serialize_local_override(p.local_unmanaged_content, AppArmorManagedOverrides())
            rules[p.local_file_path] = PrivilegedAction(
                kind="write_file" if rest else "delete_file",
                description=f"Remove Blocker's rules for {p.profile_name}",
                target_path=p.local_file_path,
                old_content=text,
                new_content=rest,
            )
        if p.copy_of:
            undo.profiles.append(p.filename)
            reload += apparmor.revert_copy_actions(p)
        elif _made_by_blocker(p):
            undo.profiles.append(p.filename)
            reload += [
                PrivilegedAction(kind=kind, description=f"{word} {p.filename}", target_path=p.file_path)
                for kind, word in (("unload_apparmor", "Unload"), ("delete_file", "Remove"))
            ]
        elif ruled:
            undo.rules.append(p.filename)
            if not p.is_disabled:
                reload.append(PrivilegedAction("reload_apparmor", f"Load {p.filename} without them", p.file_path))
    undo.actions += [*rules.values(), *reload]


def _selinux(undo: UndoAll) -> None:
    with contextlib.suppress(OSError):
        for path in sorted(selinux_module.STORE.glob("*.json")):
            if (state := selinux_module.read_state(path)) and state["programs"]:
                target = state["programs"][0]["path"]
                undo.selinux.append(Path(target).name)
                undo.actions.append(
                    PrivilegedAction(
                        kind="selinux_confine",
                        description=f"Remove SELinux's limits on {Path(target).name}",
                        target_path=target,
                        argv=[selinux_module.OFF],
                        old_content=" ".join([state["mode"], *state["limits"]]),
                    )
                )


def find() -> UndoAll:
    """Everything of Blocker's that is in effect for this user and on this system."""
    from blocker.backends import autostart_intel, bwrap

    undo = UndoAll(_wrapped(bwrap.USER_APPS_DIR), _wrapped(autostart_intel.USER_AUTOSTART_DIR))
    _apparmor(undo, apparmor.load_all_profiles())
    _selinux(undo)
    undo.background = preferences.AUTOSTART.is_file()
    if netmon_client.running():
        undo.monitor = True
        undo.actions.append(PrivilegedAction(kind="network_monitor", description="Turn the network monitor off"))
    if audit_log.AUDIT_TMPFILES.exists():
        undo.audit_log = True
        undo.actions.append(audit_log.log_group_action("root", previous=audit_log.audit_log_state().log_group))
    return undo


def what_stays() -> str:
    return tr(
        "AppArmor modes and firewall rules stay as you set them: they work without Blocker. "
        "So do your permissions in ~/.config/blocker, so sandboxes can be put back from them later."
    )


def apply(undo: UndoAll, db=None) -> tuple[bool, str]:
    """Do it: this user's menu and login entries first, then the system's part, all of it or nothing."""
    from blocker.backends import autostart_wrap, bwrap
    from blocker.backends.polkit import ChangeQueue

    for path, app_id in undo.launchers.items():
        bwrap.remove_desktop_override(path.name, app_id=app_id, keep_policy=True, db=db)
    for app_id in dict.fromkeys(undo.autostart.values()):
        autostart_wrap.unwrap_autostart(app_id, db=db)
    if undo.background:
        preferences.find("background").set(False)
    if undo.actions:
        queue = ChangeQueue(db)
        for action in undo.actions:
            queue.stage(action)
        ok, message, _results = queue.apply_via_pkexec()
        if not ok:
            kept = tr(" Your menu and login entries are back.") if undo.launchers or undo.autostart else ""
            return False, tr("The system's part was not changed: {why}").format(why=message) + kept
    return True, tr("Done. Apps that are open keep their sandbox until you close them.")
