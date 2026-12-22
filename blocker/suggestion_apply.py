"""Turn one reviewed AI suggestion into concrete changes and a unified diff (Qt-free).

Each suggestion is accepted on its own, after the user has seen exactly this diff. Bubblewrap
changes are saved as a normal, revertable profile change; AppArmor changes become privileged
actions that go through the transactional root helper (one Polkit prompt).
"""

from __future__ import annotations

import dataclasses
import difflib
import json
from dataclasses import dataclass, field
from pathlib import Path

from blocker.backends.apparmor import (
    AA_INSTALL_FLAGS_FILE,
    APPARMOR_DIR,
    build_profile_copy,
    copy_actions,
    has_aa_install,
    label_profile,
    mode_switch_by_link,
    needs_copy,
    original_file_mode,
    revert_copy_actions,
    serialize_local_override,
    update_blocker_flags_conf_text,
    update_profile_mode_in_text,
    validate_profile_text,
)
from blocker.backends.bwrap import format_bwrap_command_preview
from blocker.models import (
    AppArmorManagedOverrides,
    AppArmorMode,
    AppArmorProfile,
    BwrapProfile,
    DesktopApp,
    PrivilegedAction,
)
from blocker.suggestions import Suggestion


@dataclass
class SuggestionPlan:
    bwrap_before: BwrapProfile | None = None
    bwrap_after: BwrapProfile | None = None
    apparmor_actions: list[PrivilegedAction] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return self.bwrap_after is None and not self.apparmor_actions


def _udiff(before: str, after: str, name: str) -> str:
    lines = difflib.unified_diff(
        before.splitlines(keepends=True), after.splitlines(keepends=True), f"{name} (current)", f"{name} (suggested)"
    )
    return "".join(lines)


def proposed_bwrap(sug: Suggestion, current: BwrapProfile) -> BwrapProfile | None:
    if not sug.bwrap:
        return None
    changes = dict(sug.bwrap)
    if "xdg_folders" in changes:
        changes["xdg_folders"] = {**current.xdg_folders, **changes["xdg_folders"]}
    after = dataclasses.replace(current, **changes)
    return None if after == current else after


def target_profile(profiles: list[AppArmorProfile], app: DesktopApp | None = None) -> AppArmorProfile | None:
    """The profile actually confining the app, out of the profiles its name and binary match.

    Apps often match several profiles: a disabled vendor one next to an apparmor.d one, or one
    for a helper such as a browser's sandbox binary. While the app runs, the kernel's label on
    its processes says which profile applies, so that one wins. Otherwise enforce beats complain,
    then a profile named after the app's binary.
    """
    running = {n for _pid, label in (app.running_pids if app else []) if (n := label_profile(label))}
    binary = app.binary_name.lower() if app else ""
    rank = {AppArmorMode.ENFORCE: 0, AppArmorMode.COMPLAIN: 1}

    def key(item: tuple[int, AppArmorProfile]) -> tuple:
        idx, p = item
        applied = p.profile_name in running and not p.is_disabled
        return (not applied, rank.get(p.mode, 2), p.profile_name.lower() != binary, idx)

    best = min(enumerate(profiles), key=key, default=None)
    if best is None and app is not None and app.selinux is not None:
        return app.selinux  # where SELinux is the kernel layer; it reads like a profile
    return best[1] if best else None


def proposed_apparmor_actions(sug: Suggestion, profile: AppArmorProfile) -> list[PrivilegedAction]:
    """Privileged actions for the AppArmor part, mirroring what the editor would stage."""
    if not sug.apparmor:
        return []
    ov = dataclasses.replace(profile.managed_overrides, xdg_access=dict(profile.managed_overrides.xdg_access))
    for key, val in sug.apparmor.items():
        if key == "xdg_access":
            ov.xdg_access.update(val)
        elif key != "mode":
            setattr(ov, key, val)

    mode = AppArmorMode(sug.apparmor["mode"]) if "mode" in sug.apparmor else profile.mode
    return profile_actions(profile, ov, mode, f"(AI suggestion {sug.id})")


def profile_actions(
    profile: AppArmorProfile, ov: AppArmorManagedOverrides, mode: AppArmorMode, tag: str
) -> list[PrivilegedAction]:
    """The changes that give a profile these deny switches and this mode, however its package and
    distribution want modes changed. ValueError when the result doesn't compile."""
    actions: list[PrivilegedAction] = []
    local_rel = profile.local_include or f"local/{profile.filename}"
    local_abs = Path(profile.local_file_path or str(APPARMOR_DIR / local_rel))
    old_local = local_abs.read_text(encoding="utf-8", errors="replace") if local_abs.exists() else ""
    new_local = serialize_local_override(profile.local_unmanaged_content, ov)

    reverting = bool(profile.copy_of) and mode != profile.mode and mode == original_file_mode(profile)
    if reverting or (mode != profile.mode and needs_copy(profile, mode)):
        # A package-owned profile changes mode through Blocker's copy, never by editing its file
        if not reverting:
            ok, err = validate_profile_text(build_profile_copy(profile, mode), staged_rel_files={local_rel: new_local})
            if not ok:
                raise ValueError(f"The AppArmor policy does not compile: {err.splitlines()[0] if err else ''}")
        if new_local != old_local:
            actions.append(
                PrivilegedAction(
                    kind="write_file",
                    description=f"Update local AppArmor overrides for {profile.profile_name} {tag}",
                    target_path=str(local_abs),
                    old_content=old_local,
                    new_content=new_local,
                )
            )
        return actions + (revert_copy_actions(profile, tag) if reverting else copy_actions(profile, mode, tag))
    link = mode_switch_by_link(profile, mode) if mode != profile.mode else None
    if link is not None or mode == profile.mode:
        new_base = profile.raw_content  # package-owned file stays untouched; a link sets the mode
    else:
        new_base = update_profile_mode_in_text(profile, mode)

    ok, err = validate_profile_text(new_base, staged_rel_files={local_rel: new_local})
    if not ok:
        raise ValueError(f"The AppArmor policy does not compile: {err.splitlines()[0] if err else ''}")

    if link is not None:
        actions.append(
            PrivilegedAction(
                kind="set_force_complain_symlink",
                description=f"Load {profile.filename} in {mode.value} mode by force-complain/ link {tag}",
                target_path=profile.file_path,
                enabled=link,
            )
        )
    if new_base != profile.raw_content:
        actions.append(
            PrivilegedAction(
                kind="write_file",
                description=f"Set AppArmor profile {profile.filename} to {mode.value} {tag}",
                target_path=profile.file_path,
                old_content=profile.raw_content,
                new_content=new_base,
            )
        )
        if has_aa_install():
            flags_old = AA_INSTALL_FLAGS_FILE.read_text(encoding="utf-8") if AA_INSTALL_FLAGS_FILE.exists() else ""
            flags_new = update_blocker_flags_conf_text(flags_old, profile.filename, mode)
            if flags_new != flags_old:
                actions.append(
                    PrivilegedAction(
                        kind="write_file",
                        description=f"Persist {profile.filename} ({mode.value}) in flags.d {tag}",
                        target_path=str(AA_INSTALL_FLAGS_FILE),
                        old_content=flags_old,
                        new_content=flags_new,
                    )
                )
    if new_local != old_local:
        actions.append(
            PrivilegedAction(
                kind="write_file",
                description=f"Update local AppArmor overrides for {profile.profile_name} {tag}",
                target_path=str(local_abs),
                old_content=old_local,
                new_content=new_local,
            )
        )
    if actions:
        actions.append(
            PrivilegedAction(
                kind="reload_apparmor",
                description=f"Reload AppArmor profile {profile.filename} {tag}",
                target_path=profile.file_path,
            )
        )
    return actions


def build_plan(
    sug: Suggestion, bwrap_current: BwrapProfile | None, aa_profile: AppArmorProfile | None
) -> SuggestionPlan:
    plan = SuggestionPlan()
    if sug.bwrap:
        if bwrap_current is None:
            plan.notes.append("Bubblewrap part skipped: no profile could be loaded for this app.")
        else:
            plan.bwrap_before = bwrap_current
            plan.bwrap_after = proposed_bwrap(sug, bwrap_current)
            if plan.bwrap_after is None:
                plan.notes.append("Bubblewrap part already matches the current profile.")
    if sug.apparmor:
        if aa_profile is None:
            plan.notes.append("AppArmor part skipped: this app has no AppArmor profile yet.")
        else:
            plan.apparmor_actions = proposed_apparmor_actions(sug, aa_profile)
            if not plan.apparmor_actions:
                plan.notes.append("AppArmor part already matches the current policy.")
    return plan


def plan_diff(plan: SuggestionPlan) -> str:
    """Unified diff of everything accepting this suggestion would change."""
    blocks: list[str] = []
    if plan.bwrap_before is not None and plan.bwrap_after is not None:
        before = json.dumps(dataclasses.asdict(plan.bwrap_before), indent=2, sort_keys=True) + "\n"
        after = json.dumps(dataclasses.asdict(plan.bwrap_after), indent=2, sort_keys=True) + "\n"
        blocks.append("=== Bubblewrap profile ===\n" + _udiff(before, after, f"{plan.bwrap_after.app_id}.json"))
        blocks.append(
            "=== Resulting bwrap command ===\n"
            + _udiff(
                format_bwrap_command_preview(plan.bwrap_before) + "\n",
                format_bwrap_command_preview(plan.bwrap_after) + "\n",
                "bwrap",
            )
        )
    for act in plan.apparmor_actions:
        if act.kind == "write_file":
            blocks.append(f"=== {act.description} ===\n" + _udiff(act.old_content, act.new_content, act.target_path))
        elif act.kind == "set_force_complain_symlink":
            name = Path(act.target_path).name
            cmd = (
                f"ln -s ../{name} /etc/apparmor.d/force-complain/{name}\napparmor_parser -r -C {act.target_path}"
                if act.enabled
                else f"rm /etc/apparmor.d/force-complain/{name}\napparmor_parser -r {act.target_path}"
            )
            blocks.append(f"=== {act.description} ===\n{cmd}\n")
        elif act.kind == "set_disable_symlink":
            name = Path(act.target_path).name
            if not act.enabled:
                cmd = f"rm /etc/apparmor.d/disable/{name}\napparmor_parser -r {act.target_path}"
            else:
                cmd = f"ln -s ../{name} /etc/apparmor.d/disable/{name}"
                cmd += "" if act.keep_loaded else f"\napparmor_parser -R {act.target_path}"
            blocks.append(f"=== {act.description} ===\n{cmd}\n")
        elif act.kind == "delete_file":
            blocks.append(f"=== {act.description} ===\nrm {act.target_path}\n")
        else:
            blocks.append(f"=== {act.description} ===\napparmor_parser -r {act.target_path}\n")
    if plan.notes:
        blocks.append("".join(f"# {n}\n" for n in plan.notes))
    return "\n".join(blocks).rstrip() + "\n"
