"""Desired state: what the system should look like, the plan that gets it there, and a check after.

Policy files say how each app is sandboxed and which limits the kernel holds. Blocker's own
records say the rest: the AppArmor modes it chose (flags.d/99-blocker.conf, where aa-install
manages modes), the copies it keeps of packaged profiles, and its section of each local/
override. A plan is the list of changes that makes the system match. An empty plan means in
sync; a package update or a hand edit shows up as a plan that is not empty.

Nothing here imports Qt. The CLI (`blockerctl plan/apply/status`) and the GUI share it,
and a future root service can apply the same plans by digest.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from blocker.i18n import N_, count
from blocker.models import AppArmorMode, AppArmorProfile, DesktopApp, PrivilegedAction

if TYPE_CHECKING:
    from blocker.backends.history_db import HistoryDB
    from blocker.backends.polkit import ChangeQueue
    from blocker.backends.privileged_client import HelperResult

PLAN_VERSION = 1
LAYER_ORDER = ("copy", "mode", "kernel", "firewall", "launcher")  # root changes first, in one transaction
LAYER_LABELS = {  # English here and in the CLI; the GUI translates them with tr()
    "copy": N_("Profile copy"),
    "mode": N_("AppArmor mode"),
    "kernel": N_("Kernel rules"),
    "firewall": N_("Firewall"),
    "launcher": N_("Launcher"),
}
KERNEL_MODES = {
    AppArmorMode.ENFORCE: {"enforce", "kill"},
    AppArmorMode.COMPLAIN: {"complain"},
    AppArmorMode.UNCONFINED: {"unconfined"},
}


@dataclass
class PlanItem:
    layer: str  # copy | mode | kernel | launcher
    subject: str  # app ID or profile file name
    change: str  # what applying it does, in one sentence
    reason: str  # why the system differs: the policy line, or what changed
    op: str = ""  # launcher items: install | refresh | remove | record
    actions: list[PrivilegedAction] = field(default_factory=list)  # root items
    detail: str = ""  # what a launcher item writes or deletes, for the preview

    @property
    def needs_root(self) -> bool:
        return bool(self.actions)

    @property
    def key(self) -> tuple[str, str, str]:
        return self.layer, self.subject, self.change

    def to_dict(self) -> dict[str, Any]:
        return {
            "layer": self.layer,
            "subject": self.subject,
            "change": self.change,
            "reason": self.reason,
            "op": self.op,
            "actions": [dataclasses.asdict(a) for a in self.actions],
            "detail": self.detail,
        }


@dataclass
class Plan:
    items: list[PlanItem] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # what the plan cannot do on its own

    @property
    def digest(self) -> str:
        """Identifies exactly these changes against exactly these file contents."""
        canon = json.dumps([i.to_dict() for i in self.items], sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canon.encode()).hexdigest()

    @property
    def root_items(self) -> list[PlanItem]:
        return [i for i in self.items if i.needs_root]

    def by_layer(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for i in self.items:
            out[i.layer] = out.get(i.layer, 0) + 1
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": PLAN_VERSION,
            "digest": self.digest,
            "items": [i.to_dict() for i in self.items],
            "notes": list(self.notes),
        }


def _home(text: str) -> str:
    home = str(Path.home())
    return text.replace(home, "~") if home != "/" else text


# ---------------------------------------------------------------------------
# Launchers: sandbox: every-launch in a policy means Blocker's wrapped launcher
# ---------------------------------------------------------------------------
def _autostart_items(app: DesktopApp, plan: Plan) -> None:
    """A wrapped app whose login autostart still starts it outside the sandbox."""
    from blocker.backends.autostart_wrap import own_program_args, wrappable

    if wrappable(app):
        names = ", ".join(h.name for h in wrappable(app))
        plan.items.append(
            PlanItem(
                "launcher",
                app.app_id,
                f"Sandbox {app.name} when it starts at login ({names})",
                "its launcher is sandboxed, but its login autostart starts it outside the sandbox",
                op="autostart",
            )
        )
    for h in app.background_helpers:
        if (
            h.kind == "autostart"
            and h.enabled
            and not h.bwrap_wrapped
            and own_program_args(app.exec_line, h.exec_line) is None
        ):
            plan.notes.append(
                f"{app.name}: {h.name} starts another program at login, outside the sandbox; "
                "Blocker can only sandbox the app's own program"
            )


def _launcher_detail(app: DesktopApp, op: str) -> str:
    from blocker import policy_render
    from blocker.backends.bwrap import USER_APPS_DIR

    entry = _home(str(USER_APPS_DIR / app.desktop_filename))
    if op in ("install", "refresh"):
        return (
            f"Writes {entry}, whose Exec starts {app.name} through Blocker's sandbox runner with its policy. "
            "The system's own entry is left as it is."
        )
    if op == "remove":
        return f"Deletes Blocker's {entry}, so the system's own launcher starts {app.name} again."
    if op == "autostart":
        names = ", ".join(h.name for h in app.background_helpers if h.kind == "autostart" and not h.bwrap_wrapped)
        return (
            f"Rewrites {names} in ~/.config/autostart so it starts {app.name} through Blocker's sandbox runner, "
            "keeping its own arguments; a system entry gets a user copy of the same name."
        )
    if op == "autostart-remove":
        return f"Puts back the original Exec of {app.name}'s login autostart (or deletes Blocker's copy of it)."
    return f"Writes sandbox: every-launch to {_home(str(policy_render.user_policy_path(app.app_id)))}."


def _launcher_items(apps: list[DesktopApp], bwrap_ok: bool, plan: Plan) -> None:
    from blocker import policy, policy_render

    if not policy_render.policy_enabled():
        return
    start = len(plan.items)
    for app in apps:
        try:
            res = policy_render.resolve(app.app_id, app.binary_name)
        except (policy.PolicyError, OSError) as exc:
            plan.notes.append(f"{app.name}: policy could not be read ({exc})")
            continue
        setting = res.settings.get("sandbox")
        wanted = setting.value if setting is not None else None
        where = _home(setting.origin) if setting is not None else ""
        if app.is_bwrap_overridden:
            if wanted is None:
                plan.items.append(
                    PlanItem(
                        "launcher",
                        app.app_id,
                        f"Record in {app.name}'s policy that it launches sandboxed",
                        "its launcher was wrapped before policy files existed",
                        op="record",
                    )
                )
            elif wanted != "every-launch":
                plan.items.append(
                    PlanItem(
                        "launcher",
                        app.app_id,
                        f"Put back {app.name}'s own launcher (no sandbox at launch)",
                        f"policy says sandbox: {wanted} ({where})",
                        op="remove",
                    )
                )
            elif app.launcher_stale:
                plan.items.append(
                    PlanItem(
                        "launcher",
                        app.app_id,
                        f"Rewrap {app.name}'s launcher around its current command",
                        f"a package update changed the command to {app.launcher_stale}",
                        op="refresh",
                    )
                )
            else:
                _autostart_items(app, plan)
        elif wanted != "every-launch" and any(h.bwrap_wrapped for h in app.background_helpers if h.kind == "autostart"):
            plan.items.append(
                PlanItem(
                    "launcher",
                    app.app_id,
                    f"Put back {app.name}'s own login autostart (no sandbox at login)",
                    f"policy says sandbox: {wanted or 'on-demand'} ({where or 'built-in default'})",
                    op="autostart-remove",
                )
            )
        elif wanted == "every-launch":
            if not bwrap_ok:
                plan.notes.append(f"{app.name}: policy says sandbox: every-launch ({where}), but bwrap is missing")
                continue
            plan.items.append(
                PlanItem(
                    "launcher",
                    app.app_id,
                    f"Wrap {app.name}'s launcher so every launch is sandboxed",
                    f"policy says sandbox: every-launch ({where})",
                    op="install",
                )
            )
    by_id = {a.app_id: a for a in apps}
    for item in plan.items[start:]:
        item.detail = _launcher_detail(by_id[item.subject], item.op)


# ---------------------------------------------------------------------------
# Local overrides: deny rules policies ask the kernel to hold, and Blocker's own section
# ---------------------------------------------------------------------------
def _kernel_asks(res: Any) -> list[str]:
    return [
        f"{key}: {s.value} ({_home(s.origin)})"
        for key, s in sorted(res.settings.items())
        if "kernel" in res.enforce_for(key) and s.value in ("block", "hidden")
    ]


def _section_edited(profile: AppArmorProfile) -> bool:
    """Blocker's section of the local/ override no longer reads as Blocker would write it."""
    from blocker.backends.apparmor import BEGIN_MARKER, serialize_local_override

    path = Path(profile.local_file_path) if profile.local_file_path else None
    if path is None or not path.is_file():
        return False
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    if BEGIN_MARKER not in raw:
        return False
    return serialize_local_override(profile.local_unmanaged_content, profile.managed_overrides) != raw


def _kernel_items(apps: list[DesktopApp], profiles: dict[str, AppArmorProfile], plan: Plan) -> None:
    from blocker import policy, policy_render
    from blocker.permission_edit import local_override_actions
    from blocker.suggestion_apply import target_profile

    wanted: dict[str, Any] = {}  # profile file -> overrides after every app's policy
    asks: dict[str, list[str]] = {}
    names: dict[str, list[str]] = {}
    if policy_render.policy_enabled():
        for app in apps:
            aa = target_profile([p for f in app.matched_apparmor if (p := profiles.get(f))], app)
            if aa is None:
                continue
            try:
                res = policy_render.resolve(app.app_id, app.binary_name)
            except (policy.PolicyError, OSError):
                continue  # already noted by the launcher pass
            app_asks = _kernel_asks(res)
            if not app_asks:
                continue
            base = wanted.get(aa.filename, aa.managed_overrides)
            wanted[aa.filename] = policy_render.kernel_overrides(res, base)
            asks.setdefault(aa.filename, []).extend(app_asks)
            names.setdefault(aa.filename, []).append(app.name)

    for fname, prof in sorted(profiles.items()):
        target = wanted.get(fname, prof.managed_overrides)
        adds = target != prof.managed_overrides
        edited = not adds and _section_edited(prof)
        if not adds and not edited:
            continue
        who = ", ".join(dict.fromkeys(names.get(fname, []))) or prof.profile_name
        try:
            actions = local_override_actions(prof, target, f"(plan for {who})")
        except ValueError as exc:
            plan.notes.append(f"{fname}: {exc}")
            continue
        if not actions:
            continue
        if adds:
            change = f"Add the deny rules {who}'s policy asks for to local/{fname} and reload {fname}"
            reason = "policy asks the kernel to hold " + "; ".join(dict.fromkeys(asks[fname]))
        else:
            change = f"Rewrite Blocker's section of local/{fname} and reload {fname}"
            reason = "Blocker's section of the file was edited outside Blocker"
        plan.items.append(PlanItem("kernel", fname, change, reason, actions=actions))


def _selinux_items(apps: list[DesktopApp], plan: Plan) -> None:
    """The same for SELinux: limits policies ask the kernel to hold, one domain per program."""
    from blocker import policy, policy_render
    from blocker.backends import selinux
    from blocker.permission_edit import kernel_wanted, local_override_actions

    todo: dict[str, tuple[Any, Any, list[str], list[str]]] = {}  # main program -> layer, limits, asks, app names
    for app in apps:
        if app.selinux is None or not policy_render.policy_enabled():
            continue
        try:
            res = policy_render.resolve(app.app_id, app.binary_name)
        except (policy.PolicyError, OSError):
            continue  # already noted by the launcher pass
        if not (asks := _kernel_asks(res)):
            continue
        for ask in asks:
            row = policy_render.POLICY_TO_ROW.get(ask.split(":", 1)[0], "")
            if row not in selinux.ROWS:
                plan.notes.append(f"{app.name}: SELinux can't hold {ask}; its sandbox does")
        key = app.selinux.programs[0]
        layer, base, had, names = todo.get(key, (app.selinux, app.selinux.managed_overrides, [], []))
        todo[key] = (layer, kernel_wanted(layer, res, base), [*had, *asks], [*names, app.name])
    for key, (layer, wanted, asks, names) in sorted(todo.items()):
        who = ", ".join(dict.fromkeys(names))
        if actions := local_override_actions(layer, wanted, f"(plan for {who})"):
            reason = "policy asks the kernel to hold " + "; ".join(dict.fromkeys(asks))
            change = f"Have SELinux hold the limits {who}'s policy asks for"
            plan.items.append(PlanItem("kernel", key, change, reason, actions=actions))


# ---------------------------------------------------------------------------
# AppArmor modes Blocker recorded for aa-install, and copies of packaged profiles
# ---------------------------------------------------------------------------
def recorded_entries() -> dict[str, AppArmorMode]:
    """Entries of flags.d/99-blocker.conf as written, which Blocker keeps where aa-install manages modes."""
    from blocker.backends.apparmor import AA_INSTALL_FLAGS_FILE, has_aa_install

    if not has_aa_install():
        return {}
    try:
        text = AA_INSTALL_FLAGS_FILE.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    out: dict[str, AppArmorMode] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and not parts[0].startswith("#"):
            try:
                out[parts[0]] = AppArmorMode(parts[1])
            except ValueError:
                continue
    return out


def recorded_modes() -> dict[str, AppArmorMode]:
    """Recorded modes by aa-install's profile name."""
    from blocker.backends.apparmor import flags_key

    return {flags_key(k): v for k, v in recorded_entries().items()}


def _recorded_profile(key: str, profiles: dict[str, AppArmorProfile]) -> AppArmorProfile | None:
    """The profile aa-install means by `key`: its own `<key>.apparmor.d` before another package's `<key>`."""
    from blocker.backends.apparmor import AA_D_SUFFIX, flags_key

    return profiles.get(flags_key(key) + AA_D_SUFFIX) or profiles.get(key)


def _flags_name_item(entries: dict[str, AppArmorMode], plan: Plan) -> None:
    from blocker.backends.apparmor import AA_D_SUFFIX, AA_INSTALL_FLAGS_FILE, update_blocker_flags_conf_text

    wrong = sorted(k for k in entries if k.endswith(AA_D_SUFFIX))
    if not wrong:
        return
    old = AA_INSTALL_FLAGS_FILE.read_text(encoding="utf-8", errors="replace")
    new = update_blocker_flags_conf_text(old, "", AppArmorMode.DISABLED)  # rewrites every key by name
    plan.items.append(
        PlanItem(
            "mode",
            AA_INSTALL_FLAGS_FILE.name,
            f"Rename {', '.join(wrong)} in {AA_INSTALL_FLAGS_FILE.name} to the names aa-install uses",
            "aa-install ignores entries named after the installed file, so package updates reset those modes",
            actions=[
                PrivilegedAction(
                    kind="write_file",
                    description=f"Use aa-install's profile names in {AA_INSTALL_FLAGS_FILE.name} (plan)",
                    target_path=str(AA_INSTALL_FLAGS_FILE),
                    old_content=old,
                    new_content=new,
                )
            ],
        )
    )


def _mode_items(profiles: dict[str, AppArmorProfile], plan: Plan) -> None:
    from blocker.backends.apparmor import update_profile_mode_in_text

    entries = recorded_entries()
    _flags_name_item(entries, plan)
    stale: list[str] = []
    for key, want in sorted(entries.items()):
        prof = _recorded_profile(key, profiles)
        if prof is None:
            stale.append(key)
            continue
        fname = prof.filename
        if prof.is_disabled:
            plan.notes.append(f"99-blocker.conf sets {key} to {want.value}, but the profile is disabled")
            continue
        if prof.mode == want or not prof.readable:
            continue
        actions = [
            PrivilegedAction(
                kind="write_file",
                description=f"Set AppArmor profile {fname} to {want.value} (plan)",
                target_path=prof.file_path,
                old_content=prof.raw_content,
                new_content=update_profile_mode_in_text(prof, want),
            ),
            PrivilegedAction(kind="reload_apparmor", description=f"Reload {fname} (plan)", target_path=prof.file_path),
        ]
        plan.items.append(
            PlanItem(
                "mode",
                fname,
                f"Set {fname} to {want.value}",
                f"you chose {want.value} in Blocker; the profile is in {prof.mode.value} mode now "
                "(changed outside Blocker, or reset by an update)",
                actions=actions,
            )
        )
    if stale:
        _stale_entries_item(stale, plan)


def _stale_entries_item(stale: list[str], plan: Plan) -> None:
    """Forget recorded modes of profiles that aren't installed (removed, or renamed by an update).
    Folded into the rename item when there is one: both rewrite the same file."""
    from blocker.backends.apparmor import AA_INSTALL_FLAGS_FILE, update_blocker_flags_conf_text

    names = ", ".join(stale)
    rename = next((i for i in plan.items if i.layer == "mode" and i.subject == AA_INSTALL_FLAGS_FILE.name), None)
    if rename is not None:
        act = rename.actions[0]
        text = act.new_content
    else:
        act = None
        text = AA_INSTALL_FLAGS_FILE.read_text(encoding="utf-8", errors="replace")
    new = text
    for key in stale:
        new = update_blocker_flags_conf_text(new, key, AppArmorMode.DISABLED)
    if act is not None:
        act.new_content = new
        rename.change += f", and forget the modes of {names}"
        rename.reason += f"; no profile named {names} is installed"
        return
    plan.items.append(
        PlanItem(
            "mode",
            AA_INSTALL_FLAGS_FILE.name,
            f"Forget the modes of {names} in {AA_INSTALL_FLAGS_FILE.name}",
            f"no profile named {names} is installed (removed, or renamed by an update); "
            "if one comes back it starts in its packaged mode",
            actions=[
                PrivilegedAction(
                    kind="write_file",
                    description=f"Forget the modes of {names} in {AA_INSTALL_FLAGS_FILE.name} (plan)",
                    target_path=str(AA_INSTALL_FLAGS_FILE),
                    old_content=text,
                    new_content=new,
                )
            ],
        )
    )


def _copy_items(profiles: dict[str, AppArmorProfile], plan: Plan) -> None:
    from blocker.backends.apparmor import refresh_copy_actions

    for fname, prof in sorted(profiles.items()):
        if not (prof.copy_of and prof.copy_stale):
            continue
        if not Path(prof.copy_of).is_file():
            plan.notes.append(f"{fname}: the packaged {prof.copy_of} is gone; Blocker's copy still loads")
            continue
        plan.items.append(
            PlanItem(
                "copy",
                fname,
                f"Refresh Blocker's copy {fname} from the packaged profile, keeping {prof.file_mode.value} mode",
                f"a package update changed {prof.copy_of}",
                actions=refresh_copy_actions(prof),
            )
        )


# ---------------------------------------------------------------------------
# Firewall: incoming ports a policy allows
# ---------------------------------------------------------------------------
def _inbound_actions(view: Any, app: DesktopApp, entry: dict) -> list[PrivilegedAction]:
    from blocker.backends.firewalld import build_firewalld_argv
    from blocker.backends.ufw import build_ufw_add_argv

    port, src = str(entry["port"]), entry["from"]
    protos = ("tcp", "udp") if entry["proto"] == "both" else (entry["proto"],)
    actions = []
    for proto in protos:
        spec = f"{port}/{proto}"
        if view.backend == "firewalld":
            argv = build_firewalld_argv("add", view.firewalld.default_zone, port=port, proto=proto)
            kind = "firewalld_cmd"
        else:
            argv = build_ufw_add_argv(
                "allow",
                "in",
                protocol=proto,
                port=port.replace("-", ":"),
                peer_addr=src,
                comment=f"blocker {app.app_id}",
            )
            kind = "ufw_cmd"
        actions.append(
            PrivilegedAction(kind=kind, description=f"Allow incoming {spec} for {app.name} (plan)", argv=argv)
        )
    return actions


def _firewall_items(apps: list[DesktopApp], view: Any, plan: Plan) -> None:
    from blocker import policy, policy_render
    from blocker.backends.inbound import firewall_verdict

    if not policy_render.policy_enabled():
        return
    for app in apps:
        try:
            res = policy_render.resolve(app.app_id, app.binary_name)
        except (policy.PolicyError, OSError):
            continue
        setting = res.settings.get("inbound")
        if setting is None or not setting.value:
            continue
        where = _home(setting.origin)
        for entry in setting.value:
            port, src = str(entry["port"]), entry["from"]
            protos = ("tcp", "udp") if entry["proto"] == "both" else (entry["proto"],)
            spec = f"{port}/{entry['proto'].replace('both', 'tcp+udp')}" + ("" if src == "any" else f" from {src}")
            first = int(port.split("-")[0])
            verdicts = {firewall_verdict(view, first, p)[0] for p in protos}
            if verdicts <= {"allowed"}:
                continue
            if view.backend not in ("ufw", "firewalld"):
                why = (
                    "no firewall runs, so it is reachable already"
                    if view.backend == "none"
                    else (f"Blocker can't change {view.backend} rules")
                )
                plan.notes.append(f"{app.name}: policy allows incoming {spec}; {why}")
                continue
            if "open" in verdicts:
                plan.notes.append(f"{app.name}: the firewall is off, so incoming {spec} is reachable already")
                continue
            if view.backend == "firewalld" and src != "any":
                plan.notes.append(f"{app.name}: firewalld ports can't be limited to {src}; add a rich rule by hand")
                continue
            plan.items.append(
                PlanItem(
                    "firewall",
                    app.app_id,
                    f"Allow incoming {spec} for {app.name}",
                    f"policy allows incoming {spec} ({where}); the firewall blocks it",
                    actions=_inbound_actions(view, app, entry),
                )
            )


def build_plan(
    apps: list[DesktopApp],
    profiles: dict[str, AppArmorProfile],
    *,
    bwrap_ok: bool = True,
    bwrap_blocked: bool = False,
    firewall: Any = None,
) -> Plan:
    """Changes that make the system match policy files and Blocker's records. Empty = in sync.

    `bwrap_blocked`: this system keeps Bubblewrap from making sandboxes (backends.userns.blocked).

    `firewall` is a backends.inbound.FirewallView; without one, incoming ports are not planned.
    """
    plan = Plan()
    if bwrap_blocked and any(a.is_bwrap_overridden or a.policy_sandbox == "every-launch" for a in apps):
        from blocker.backends import userns

        plan.items.append(PlanItem("kernel", "bwrap", userns.CHANGE, userns.REASON, actions=userns.fix_actions()))
    if profiles:  # only where AppArmor is available and working
        _copy_items(profiles, plan)
        _mode_items(profiles, plan)
        _kernel_items(apps, profiles, plan)
    _selinux_items(apps, plan)
    if firewall is not None:
        _firewall_items(apps, firewall, plan)
    _launcher_items(apps, bwrap_ok, plan)
    plan.items.sort(key=lambda i: (LAYER_ORDER.index(i.layer), i.subject.lower()))
    return plan


# ---------------------------------------------------------------------------
# Apply and verify
# ---------------------------------------------------------------------------
@dataclass
class ApplyResult:
    ok: bool
    message: str
    applied: list[PlanItem] = field(default_factory=list)
    failed: list[tuple[PlanItem, str]] = field(default_factory=list)
    txid: str = ""
    verify: list[str] = field(default_factory=list)  # loaded-mode mismatches
    notes: list[str] = field(default_factory=list)  # what the user still has to do


def apply_root(items: list[PlanItem], queue: ChangeQueue) -> tuple[bool, str, list[dict], list]:
    """Run every root change of `items` as one helper transaction (asks for the password once).

    Safe to call from a worker thread; record it with `finish_apply` on the caller's thread.
    """
    actions = [a for i in items for a in i.actions]
    if not actions:
        return True, "", [], []
    return queue.execute_pkexec_actions(actions)


def _apply_launcher(item: PlanItem, apps: dict[str, DesktopApp]) -> None:
    from blocker import policy, policy_render
    from blocker.backends.bwrap import install_desktop_override, load_bwrap_profile, remove_desktop_override

    app = apps.get(item.subject)
    if app is None:
        raise ValueError("the app is no longer installed")
    if item.op in ("install", "refresh"):
        install_desktop_override(app, load_bwrap_profile(app))
    elif item.op == "remove":
        remove_desktop_override(app.desktop_filename, app_id=app.app_id)
    elif item.op == "autostart":
        from blocker.backends.autostart_wrap import wrap_autostart

        wrap_autostart(app)
    elif item.op == "autostart-remove":
        from blocker.backends.autostart_wrap import unwrap_autostart

        unwrap_autostart(app.app_id)
    elif item.op == "record":
        load_bwrap_profile(app)  # moves a saved JSON sandbox into a policy first
        if policy_render.user_policy_path(app.app_id).exists():
            policy_render.set_user_sandbox(app.app_id, "every-launch")
        else:
            policy.write_user_policy(app.app_id, {}, sandbox="every-launch")
    else:
        raise ValueError(f"unknown launcher change {item.op!r}")


def verify_loaded(helper: HelperResult | None) -> list[str]:
    """Profiles the transaction reloaded whose kernel mode differs from what their files say."""
    from blocker.backends.apparmor import parse_profile_file

    if helper is None or helper.apparmor_inactive or not helper.loaded:
        return []
    problems: list[str] = []
    for path, modes in sorted(helper.loaded.items()):
        p = Path(path)
        if not p.is_file():
            continue
        prof = parse_profile_file(p)
        expected = KERNEL_MODES.get(prof.mode)
        if expected is None:  # disabled: unloading is checked by the helper itself
            continue
        got = modes.get(prof.profile_name)
        if got is None:
            continue  # a name the helper could not read from the file (variables)
        if got not in expected:
            problems.append(f"{prof.profile_name} is loaded in {got} mode; {p.name} says {prof.mode.value}")
    return problems


def finish_apply(
    items: list[PlanItem],
    apps: list[DesktopApp],
    queue: ChangeQueue,
    root: tuple[bool, str, list[dict], list],
) -> ApplyResult:
    """Record the root transaction, then make the user-level changes and check the result."""
    ok, msg, _results, paired = root
    root_items = [i for i in items if i.needs_root]
    if not ok:
        return ApplyResult(False, msg, failed=[(i, msg) for i in root_items])
    helper = queue.last_result
    queue.commit_applied_batch(paired)
    result = ApplyResult(True, "", applied=list(root_items), txid=(helper.txid or "") if helper else "")
    by_id = {a.app_id: a for a in apps}
    for item in items:
        if item.needs_root:
            continue
        try:
            _apply_launcher(item, by_id)
            result.applied.append(item)
        except (OSError, ValueError) as exc:
            result.failed.append((item, str(exc)))
    result.verify = verify_loaded(helper)
    result.notes = [
        f"{app.name} is running outside its new sandbox; quit and start it again to use it."
        for item in result.applied
        if item.op in ("install", "refresh") and (app := by_id.get(item.subject)) is not None and app.running_pids
    ]
    result.ok = not result.failed
    done, bad = len(result.applied), len(result.failed)
    result.message = f"Applied {count(done, 'change')}" + (f"; {bad} failed" if bad else "") + "."
    if helper is not None and helper.apparmor_inactive:
        result.message += " AppArmor is off in this kernel, so its rules load at the next boot with it."
    return result


def apply_plan(plan: Plan, apps: list[DesktopApp], *, db: HistoryDB | None = None) -> ApplyResult:
    """Apply every item of `plan`: root changes as one transaction, then launchers."""
    from blocker.backends.polkit import ChangeQueue

    queue = ChangeQueue(db=db)
    return finish_apply(plan.items, apps, queue, apply_root(plan.items, queue))


def still_planned(before: list[PlanItem], after: Plan) -> list[PlanItem]:
    """Items that a fresh plan still wants after they were applied."""
    left = {i.key for i in after.items}
    return [i for i in before if i.key in left]
