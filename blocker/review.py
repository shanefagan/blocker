"""What is worth doing next, as cards to decide on one at a time.

Blocker finds things in many places: sandboxes other people already tuned for your apps, AppArmor
profiles that are ready to enforce, apps nobody opens, suggestions from an AI assistant, changes
that drifted. A card is one decision about one of them. Nothing happens while you decide; `apply`
does everything you accepted, the system's part as one transaction.

The protection level is worked out from what really holds each app back, never from what was
clicked: it is what `level` returns before and after. Nothing here imports Qt.
"""

from __future__ import annotations

import contextlib
import dataclasses
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from blocker import permission_edit, policy, policy_render, problems, recommend, settings, suggestion_apply, suggestions
from blocker import plan as planning
from blocker.backends import apparmor_lost, drives, selinux, selinux_log, userns
from blocker.backends import risk as risk_rating
from blocker.backends.apparmor import AA_INSTALL_FLAGS_FILE, update_blocker_flags_conf_text
from blocker.backends.enforce_advisor import assess_promotion
from blocker.i18n import N_, tr, trn
from blocker.models import AppArmorMode, AppArmorProfile, BwrapProfile, DesktopApp, PrivilegedAction
from blocker.permissions import LAUNCH_WRAPPED, XDG_ORDER, permission_rows

if TYPE_CHECKING:
    from blocker.backends.enforce_advisor import ComplaintActivity
    from blocker.backends.gone import Gone
    from blocker.backends.history_db import HistoryDB
    from blocker.backends.polkit import ChangeQueue
    from blocker.backends.unused_apps import UnusedGroup, UnusedReport

ROUND = 10  # cards in one sitting
LOST_SHOWN = 12  # apps on the card about AppArmor being off
IDLE_DAYS = 90
WATCHED_DAYS = 30  # before "never opened" means something
LATER_DAYS = 7
TRIAL_DAYS = selinux_log.DAYS  # SELinux's limits only log for this long before the question is whether to hold them
NEVER_KEY, LATER_KEY = "review_never", "review_later"
# How much of what an app could do each protection label holds back
HELD = {
    "Logging": 0.2,
    "On demand": 0.2,
    "Kernel limits": 0.5,
    "Sandboxed": 0.8,
    "Kernel": 0.8,
    "Sandbox + kernel": 1.0,
}
RANKS = ((80, N_("Fortress")), (60, N_("Strong")), (40, N_("Solid")), (20, N_("Guarded")), (0, N_("Open")))


@dataclass
class Facts:
    """What one refresh of the system found."""

    apps: list[DesktopApp]
    profiles: dict[str, AppArmorProfile]
    labels: dict[str, str]  # app ID -> protection label (permissions.protection)
    risks: dict[str, risk_rating.Risk]
    report: UnusedReport
    plan: planning.Plan | None = None
    activity: ComplaintActivity | dict = field(default_factory=dict)
    observed_runs: dict[str, float] = field(default_factory=dict)
    denials: dict[str, list] = field(default_factory=dict)  # AppArmor profile -> what it denied or complained about
    bwrap_ok: bool = True
    problems: list[problems.Problem] = field(default_factory=list)  # what went wrong after a change
    bwrap_blocked: bool = False  # the system keeps Bubblewrap from making sandboxes (backends.userns)
    lost: apparmor_lost.Lost | None = None  # AppArmor worked before, and doesn't any more
    gone: list[Gone] = field(default_factory=list)  # apps that were removed, and what is left of them


@dataclass
class Item:
    """One of several things on a card, with its own tick box."""

    title: str
    detail: str
    on: bool
    data: Any


@dataclass
class Level:
    """How tight a sandbox card's sandbox is; the card shows the one that is picked."""

    name: str
    detail: str
    strict: bool
    profile: BwrapProfile
    changes: list[tuple[str, str]]
    diff: str


@dataclass
class Card:
    kind: str  # lost | problem | plan | fix | news | kept | ai | sandbox | hold | enforce | remove | cleanup | gone
    key: str  # the same thing has the same key next time
    title: str
    lead: str  # one sentence: what accepting does
    why: list[str] = field(default_factory=list)
    reason: str = ""  # what is behind it, when that leads to
    steps: list[str] = field(default_factory=list)  # ... what you can do yourself, one after the other
    changes: list[tuple[str, str]] = field(default_factory=list)  # (keeps | limits | loosens, text)
    diff: str = ""
    icon: str = ""
    items: list[Item] = field(default_factory=list)
    levels: list[Level] = field(default_factory=list)  # to pick from, when there is a choice
    level: int = 0
    app_id: str = ""
    confines: dict[str, str] = field(default_factory=dict)  # app ID -> its protection label afterwards
    unblock: bool = False  # Bubblewrap has to be allowed on this system first
    data: Any = None

    def pick(self, at: int) -> None:
        self.level = at
        self.changes, self.diff = self.levels[at].changes, self.levels[at].diff

    @property
    def chosen(self) -> list[Item]:
        return [i for i in self.items if i.on]

    @property
    def ready(self) -> bool:
        """Something to do is ticked. (Limits can also be held without an exception)"""
        return bool(self.chosen) or not self.items or self.kind == "hold"

    @property
    def summary(self) -> str:
        """The card in the list at the end: its title, or what was ticked on it."""
        names = ", ".join(i.title for i in self.chosen)
        if self.kind in ("fix", "kept", "news") and self.items:
            return tr("Let {app} have {names}").format(app=self.data[0].name, names=names)
        if self.kind == "kept":
            return tr("Let SELinux only log for {app}").format(app=self.data[0].name)
        if self.kind == "hold":
            text = (
                tr("Hold SELinux's limits on {app}, but let it have {names}")
                if names
                else tr("Hold SELinux's limits on {app}")
            )
            return text.format(app=self.data[0].name, names=names)
        if self.kind == "remove":
            return tr("Get the command to remove {names}").format(names=names)
        if self.kind == "cleanup":
            return tr("Get the command to clean up {names}").format(names=names)
        if self.kind == "gone":
            return tr("Take away what is left of {names}").format(names=names)
        if self.kind == "enforce":
            return tr("Enforce the AppArmor profiles of {names}").format(names=names)
        if self.level and self.levels:
            return f"{self.title} ({self.levels[self.level].name})"
        return names if self.kind == "plan" else self.title

    @property
    def needs_password(self) -> bool:
        if self.unblock or self.kind in ("kept", "hold"):
            return True
        if self.kind == "plan":
            return any(i.data.needs_root for i in self.chosen)
        if self.kind == "fix":
            return any(i.data.kernel for i in self.chosen)
        if self.kind == "gone":
            return any(i.data.actions for i in self.chosen)
        return (
            bool(self.chosen) if self.kind == "enforce" else self.kind == "ai" and bool(self.data[1].apparmor_actions)
        )


# ---------------------------------------------------------------------------
# The level
# ---------------------------------------------------------------------------
def level(facts: Facts, accepted: Iterable[Card] = ()) -> int:
    """0 to 100: how much of what your apps could do is held back. Riskier apps count more, and those
    you don't use count less."""
    labels, gone = dict(facts.labels), set()
    for card in accepted:
        for app_id, label in card.confines.items():
            if not card.items or any(app_id in _apps_of(i) for i in card.chosen):
                labels[app_id] = label
        if card.kind == "remove":
            gone |= {app_id for i in card.chosen for app_id in _apps_of(i)}
    used, now = _last_used(facts), time.time()
    total = held = 0.0
    for app in facts.apps:
        if app.app_id in gone:
            continue
        weight = 1.0 + _exposure(facts.risks.get(app.app_id), facts.labels.get(app.app_id, ""))
        if not _in_use(app, used, now):
            weight /= 4
        total += weight
        held += weight * HELD.get(labels.get(app.app_id, ""), 0.0)
    return round(100 * held / total) if total else 0


def _exposure(risk: risk_rating.Risk | None, label: str) -> int:
    """What the app could do, without what its protection adds or takes away in the rating."""
    if risk is None:
        return 0
    return max(0, sum(r.points for r in risk.parts) - risk_rating.PROTECTION_POINTS.get(label, 2))


def rank(points: int) -> str:
    return tr(next(name for floor, name in RANKS if points >= floor))


def _apps_of(item: Item) -> set[str]:
    if isinstance(item.data, tuple):  # (profile, the apps it confines)
        return set(item.data[1])
    return {a.app_id for a in getattr(item.data, "apps", [])}


# ---------------------------------------------------------------------------
# Cards
# ---------------------------------------------------------------------------
def _last_used(facts: Facts) -> dict[str, float]:
    return {a.app_id: g.last_seen for g in facts.report.groups for a in g.apps}


def _in_use(app: DesktopApp, used: dict[str, float], now: float) -> bool:
    return bool(app.running_pids or app.background_helpers) or now - used.get(app.app_id, 0.0) < IDLE_DAYS * 86400


def _ago(days: float) -> str:
    if days >= 700:
        return tr("{n} years").format(n=round(days / 365))
    if days >= 60:
        return tr("{n} months").format(n=round(days / 30.4))
    return trn("{n} day", "{n} days", round(days)).format(n=round(days))


def _plan_card(facts: Facts) -> Card | None:
    items = facts.plan.items if facts.plan is not None else []
    if not items:
        return None
    return Card(
        "plan",
        "plan",
        trn("{n} thing isn't the way you set it", "{n} things aren't the way you set them", len(items)).format(
            n=len(items)
        ),
        tr("Puts back what you chose in Blocker before."),
        why=[tr("An update or a change outside Blocker did this.")],
        items=[Item(i.change, i.reason, True, i) for i in items],
        icon="view-refresh",
    )


def _lost_card(facts: Facts) -> Card | None:
    """AppArmor is off, though it worked before. Only you can turn it on again: it's the boot loader's."""
    lost = facts.lost
    if lost is None:
        return None
    now = {a.app_id: facts.labels.get(a.app_id, "") for a in facts.apps}
    apps = [(now[app_id] == "Sandboxed", name) for app_id, name in lost.note.apps.items() if app_id in now]
    apps.sort(key=lambda a: (a[0], a[1].lower()))
    if lost.how == apparmor_lost.NO_TOOLS:
        rows = []
    else:
        rows = [
            (
                "loosens",
                (tr("{app}: only its sandbox now") if boxed else tr("{app}: nothing limits it now")).format(app=name),
            )
            for boxed, name in apps[:LOST_SHOWN]
        ]
        if len(apps) > LOST_SHOWN:
            rows.append(("loosens", tr("and {n} more").format(n=len(apps) - LOST_SHOWN)))
    return Card(
        "lost",
        lost.key,
        lost.title,
        lost.since(len(apps)),
        why=[
            tr(
                "If it's meant to be off, choose Never. You then hear of it again only if AppArmor returns and "
                "goes off again."
            )
        ],
        reason=lost.reason,
        steps=lost.steps,
        changes=rows,
        icon="security-low",
        data=lost,
    )


def _problem_cards(facts: Facts) -> list[Card]:
    """An app that closed right after it started in its sandbox, or a profile that can't be loaded."""
    lead = {
        problems.CLOSED: tr("Blocker can find out which limit is the reason, so that only that one goes."),
        problems.BROKEN: tr("Correct it, or go back to how it was."),
    }
    return [
        Card(
            "problem",
            f"problem:{p.change.id}",
            p.title,
            lead[p.source],
            why=[p.detail],
            icon=p.app.icon_name if p.app is not None else "",
            app_id=p.app.app_id if p.app is not None else "",
            data=p,
        )
        for p in facts.problems
        if p.source in lead
    ]


def _fix_cards(facts: Facts) -> list[Card]:
    """Apps that looked for files of yours that their sandbox or AppArmor keeps from them."""
    from blocker.backends import missing_files
    from blocker.backends.bwrap import load_bwrap_profile

    by_id = {a.app_id: a for a in facts.apps}
    missing_files.note_denials(facts.apps, lambda app: _profile_of(app, facts), facts.denials)
    cards = []
    for app_id in missing_files.apps():
        if (app := by_id.get(app_id)) is None:
            continue
        profile, aa = load_bwrap_profile(app), _profile_of(app, facts)
        grants = [
            g
            for g in missing_files.load(app_id)
            if (aa is not None if g.kernel else missing_files.allow(profile, [g]) != profile)
        ]
        if not any(not g.quiet for g in grants):
            continue
        items = []
        for g in grants:
            what = [tr("Read and change") if g.write else tr("Only read")]
            if g.names:
                what.append(tr("it looked for {names}").format(names=", ".join(g.names)))
            if g.kernel:
                what.append(tr("AppArmor denied it"))
            if g.quiet:
                what.append(tr("another app's folder, so it probably doesn't need it"))
            items.append(Item(missing_files.short(g.path), " · ".join(what), not g.quiet, g))
        elsewhere = [g for g in grants if not g.kernel and not g.quiet and drives.holding(Path(g.path))]
        if elsewhere and profile.drives == "none":
            everything = missing_files.Grant("", any(g.write for g in elsewhere), folder=missing_files.ALL_DRIVES)
            where = ", ".join(map(str, drives.find()))
            text = tr("Everything on them but hidden folders and game libraries")
            items.append(Item(tr("All other drives ({where})").format(where=where), text, False, everything))
        cards.append(
            Card(
                "fix",
                f"{missing_files.CARD}{app_id}",
                tr("{name} can't open some of your files").format(name=app.name),
                tr("What you tick, it gets the next time it starts.")
                if not any(g.kernel for g in grants)
                else tr("What you tick, it may open from then on."),
                why=[tr("They were there, but the app wasn't allowed to open or change them.")],
                items=items,
                icon=app.icon_name,
                app_id=app_id,
                data=(app, aa),
            )
        )
    return cards


# What an app did when it ran into one of SELinux's limits
_TRIED = {
    "network": N_("{name} tried to go online"),
    "camera": N_("{name} tried to use a camera"),
    "usb": N_("{name} tried to use a USB device directly"),
    "keys": N_("{name} tried to read your SSH or GPG keys"),
}
_LIMIT_NAMES = {
    "network": N_("Network access"),
    "camera": N_("Camera"),
    "usb": N_("USB devices"),
    "keys": N_("SSH and GPG keys"),
}


def _selinux_cards(facts: Facts, now: float) -> list[Card]:
    """What SELinux's log says about the limits it holds for an app, or only logs so far. One card for each
    program: they change the same thing."""
    from blocker.backends.polkit import format_actions_diff

    out: dict[str, Card] = {}
    drifted = {i.subject for i in facts.plan.items} if facts.plan is not None else set()
    for app in facts.apps:
        layer = app.selinux
        found = layer.found if layer is not None else None
        if found is None or found.unreadable or layer.missing or {layer.programs[0]} & {*out, *drifted}:
            continue
        card = _trial_card(app, layer, facts, now) if layer.log_only else _kept_card(app, layer)
        if card is not None:
            card.icon, card.app_id = app.icon_name, app.app_id
            if not card.items:
                with contextlib.suppress(ValueError):  # the program went away meanwhile
                    card.diff = format_actions_diff([_selinux_action(card)])
            out[layer.programs[0]] = card
    return list(out.values())


def _limit_items(app: DesktopApp, layer: selinux.SelinuxConfinement) -> list[Item]:
    """The limits it ran into, except those an administrator's policy asks for."""
    locked: dict[str, str] = {}
    with contextlib.suppress(policy.PolicyError, OSError):
        locked = policy_render.locked_rows(policy_render.resolve(app.app_id, app.binary_name))
    return [
        Item(
            tr(_LIMIT_NAMES[limit]),
            trn("it tried {n} time, {when}", "it tried {n} times, last {when}", hit.count).format(
                n=hit.count, when=problems.ago(hit.last_ts)
            ),
            layer.log_only,
            limit,
        )
        for limit, hit in sorted(layer.found.tried.items())
        if limit not in locked
    ]


def _kept_card(app: DesktopApp, layer: selinux.SelinuxConfinement) -> Card | None:
    """SELinux denied it something: a limit you chose, or something none of them is about."""
    if layer.found.amiss:
        return Card(
            "kept",
            f"selinux-amiss:{app.app_id}",
            tr("SELinux denies {name} more than you chose").format(name=app.name),
            tr("Lets SELinux only log for {name}, until a newer Blocker corrects this.").format(name=app.name),
            why=[
                tr(
                    "Other apps may do this, so Blocker's rules for {name} miss something. A report helps correct it."
                ).format(name=app.name),
                *(f"{d.permissions} {d.kind} {d.target_type}" for d in layer.found.amiss[:5]),
            ],
            data=(app, layer, True),
        )
    items = _limit_items(app, layer)
    if not items:
        return None
    what = _TRIED[items[0].data] if len(items) == 1 else N_("{name} tried to use what SELinux keeps from it")
    return Card(
        "kept",
        f"selinux:{app.app_id}:{','.join(i.data for i in items)}",
        tr(what).format(name=app.name),
        tr("SELinux didn't let it, as you chose. Tick what it may do after all."),
        why=[tr("If everything in it works, leave this as it is.")],
        items=items,
        data=(app, layer, False),
    )


def _trial_card(app: DesktopApp, layer: selinux.SelinuxConfinement, facts: Facts, now: float) -> Card | None:
    """Its limits only log, and did for a week in which it was used: hold them?"""
    since = layer.found.since
    used = bool(app.running_pids) or _last_used(facts).get(app.app_id, 0.0) > since + 86400
    if not since or now - since < TRIAL_DAYS * 86400 or not used or layer.found.amiss:
        return None
    items = _limit_items(app, layer)
    why = [
        tr("It would have blocked these in the last week. What stays ticked, the app may go on using.")
        if items
        else tr("The app ran into none of them in the last week.")
    ]
    if "keys" in layer.limits and "keys" not in layer.found.tried:
        why.append(tr("SELinux usually doesn't log when keys are read, so Blocker can't tell about those."))
    names = ", ".join(tr(_LIMIT_NAMES[x]) for x in layer.limits)
    return Card(
        "hold",
        f"selinux-hold:{app.app_id}",
        tr("SELinux's limits on {name} are ready").format(name=app.name),
        tr("So far it only logs these: {limits}. If you accept, it blocks them.").format(limits=names)
        if not items
        else tr("So far it only logs these: {limits}. If you accept, it blocks those not ticked below.").format(
            limits=names
        ),
        why=why,
        items=items,
        confines={} if items else {app.app_id: "Sandbox + kernel" if app.is_bwrap_overridden else "Kernel limits"},
        data=(app, layer, False),
    )


def _selinux_action(card: Card) -> PrivilegedAction:
    _app, layer, log_only = card.data
    lifted = {i.data for i in card.chosen}
    return selinux.confine_action(
        layer, [x for x in layer.limits if x not in lifted], log_only=log_only, tag="(review)"
    )


def _ai_cards(facts: Facts) -> list[Card]:
    from blocker.backends.bwrap import load_bwrap_profile

    if not suggestions.mcp_enabled():
        return []
    by_id = {a.app_id: a for a in facts.apps}
    cards: dict[str, Card] = {}  # one for each app at a time: two could change the same file
    for sug in suggestions.list_suggestions():
        app = by_id.get(sug.app_id)
        if app is None or sug.status != "pending" or app.app_id in cards:
            continue
        if not facts.profiles:
            sug = dataclasses.replace(sug, apparmor={})
        current = load_bwrap_profile(app)
        try:
            todo = suggestion_apply.build_plan(sug, current, _profile_of(app, facts))
        except ValueError:
            continue  # its rules don't compile: the app's page says why
        if todo.empty:
            continue
        lines = suggestions.describe_changes(sug, dataclasses.asdict(current))
        confines = {}
        if sug.apparmor.get("mode") == AppArmorMode.ENFORCE.value and todo.apparmor_actions:
            confines[app.app_id] = "Sandbox + kernel" if app.is_bwrap_overridden else "Kernel"
        cards[app.app_id] = Card(
            "ai",
            f"ai:{sug.id}",
            tr("An AI assistant suggests changes to {name}").format(name=app.name),
            tr("Applies only this suggestion."),
            why=[tr("{who} wrote: {text}").format(who=sug.client or sug.source, text=sug.rationale)],
            changes=[("loosens" if loosens else "limits", text) for text, loosens in lines],
            diff=suggestion_apply.plan_diff(todo),
            icon=app.icon_name,
            app_id=app.app_id,
            confines=confines,
            data=(sug, todo),
        )
    return list(cards.values())


def _profile_of(app: DesktopApp, facts: Facts) -> AppArmorProfile | None:
    return suggestion_apply.target_profile(
        [facts.profiles[f] for f in app.matched_apparmor if f in facts.profiles], app
    )


# What a sandbox card says about each permission row; the rest is behind "Show exactly"
_TELLING = ("network", "camera", "audio", "usb", "screen", "x11", "session_bus")


def _file_lines(profile: BwrapProfile) -> tuple[list[str], list[str]]:
    """(what it can open, what it can't), in words. Reading is access too."""
    folders: dict[str, list[str]] = {}
    for name in XDG_ORDER:
        folders.setdefault(profile.xdg_folders.get(name, "none"), []).append(tr(name))
    change, read, hidden = (", ".join(folders.get(a, [])) for a in ("rw", "ro", "none"))
    keeps, limits = [], []
    if profile.home_mode in ("real_ro", "real_rw"):
        writable = profile.home_mode == "real_rw"
        keeps.append(tr("All your files") if writable else tr("All your files, but only to read them"))
        if change and not writable:
            keeps.append(tr("Can change: {folders}").format(folders=change))
        if read and writable:
            keeps.append(tr("Only to read: {folders}").format(folders=read))
        limits += [hidden] if hidden else []
        if profile.hide_others:
            limits.append(tr("Other apps' hidden folders: browsers, mail, wallets, settings, games"))
        elif profile.hide_private:
            limits.append(tr("Browser profiles, mail and wallets"))
        limits += [tr("SSH, GPG and cloud keys")] if profile.hide_ssh_gpg else []
    else:
        keeps += [change] if change else []
        keeps += [tr("Only to read: {folders}").format(folders=read)] if read else []
        keeps.append(tr("Files you open with it, wherever they are"))
        limits.append(tr("Everything else in your home folder"))
    where = ", ".join(map(str, drives.find()))
    if profile.drives == "none":
        limits += [tr("Other drives ({where})").format(where=where)] if where else []
    elif where:
        text = tr("Other drives ({where})") if profile.drives == "rw" else tr("Other drives, only to read ({where})")
        keeps.append(text.format(where=where))
    keeps += [e.host_path for e in profile.extra_binds if e.mode != "tmpfs"]
    return keeps, limits


def _access_lines(profile: BwrapProfile, app: DesktopApp) -> list[tuple[str, str]]:
    keeps, limits = _file_lines(profile)
    for row in permission_rows(profile, LAUNCH_WRAPPED, None, app):
        if row.key in _TELLING:
            plain = row.access in ("Allowed", "Blocked", "Hidden")  # the column's title says it
            text = tr(row.label) if plain else f"{tr(row.label)}: {tr(row.access)}"
            (limits if row.restricted else keeps).append(text)
    return [("keeps", x) for x in keeps] + [("limits", x) for x in limits]


def levels(app: DesktopApp, profile: BwrapProfile, rec: recommend.Recommendation | None) -> list[Level]:
    from blocker.backends.bwrap import format_bwrap_command_preview

    def level_of(name: str, detail: str, prof: BwrapProfile, *, strict: bool) -> Level:
        return Level(name, detail, strict, prof, _access_lines(prof, app), format_bwrap_command_preview(prof) + "\n")

    if rec is None or rec.in_use:
        return [level_of("", "", profile, strict=False)]
    relaxed = recommend.with_recommendation(profile, rec.preset, strict=False)
    out = [level_of(tr("Relaxed"), tr("Opens your files wherever they are, on every drive."), relaxed, strict=False)]
    if rec.has_strict:
        tight = recommend.with_recommendation(profile, rec.preset, strict=True)
        detail = tr("Only the usual folders. It gets a home of its own, with a copy of its settings.")
        out.append(level_of(tr("Strict"), detail, tight, strict=True))
    return out


def _followed(apps: list[DesktopApp]) -> set[str]:
    """Apps that came through tagalong, from their maintainer and not from the distribution."""
    from blocker.backends import package_files
    from blocker.backends.unused_apps import lookup_packages_for_apps

    names = package_files.from_tagalong()
    if not names:
        return set()
    return {aid for aid, meta in lookup_packages_for_apps(apps).items() if meta.name in names}


# What was found in a package, in the words of the permission list
_FOUND = {
    "network": N_("network"),
    "audio": N_("sound"),
    "camera": N_("camera"),
    "usb": N_("USB devices"),
    "x11-only": N_("X11"),
}


def where_from(rec: recommend.Recommendation | None, app: DesktopApp) -> list[str]:
    if rec is None:
        return [tr("You set this sandbox up before, but only starts from Blocker use it.")]
    if rec.source == "flathub":
        return [tr("Based on the permissions the same app has on Flathub, where many people use it.")]
    if rec.source == "admin":
        return [tr("An administrator of this computer recommends it.")]
    stays = tr("An update of {name} doesn't change this sandbox. If a new version wants more, you are asked.").format(
        name=app.name
    )
    if rec.source == "package":
        return [
            tr("Its package comes with it: the maintainer says that {name} needs this.").format(name=app.name),
            stays,
        ]
    out = [tr("Blocker made it from what the package contains, without starting it. It can miss something.")]
    if rec.needs is not None:
        found = [
            tr("{what} ({sign})").format(what=tr(_FOUND[need]), sign=sign)
            for need, sign in rec.needs.found.items()
            if need in _FOUND
        ]
        out.append(
            tr("What points to its needs: {found}.").format(found=", ".join(found))
            if found
            else tr("Nothing in it points to the network, sound, a camera or USB devices.")
        )
        if rec.needs.has("passwords"):
            out.append(
                tr("It can save passwords in your keyring. The sandbox keeps it out: the keyring holds them all.")
            )
        if rec.needs.has("gamepad"):
            out.append(tr("Game controllers don't reach a sandbox."))
    return [*out, stays]


def _sandbox_cards(facts: Facts, now: float) -> list[Card]:
    from blocker.backends.bwrap import load_bwrap_profile

    if not facts.bwrap_ok:
        return []
    used, followed = _last_used(facts), _followed(facts.apps)
    cards = []
    for app in facts.apps:
        if app.is_bwrap_overridden:
            continue
        last = used.get(app.app_id, 0.0)
        if last and now - last > IDLE_DAYS * 86400:
            continue  # better removed than sandboxed
        rec = recommend.for_app(app, make=app.app_id in followed)
        if rec is None and not app.has_saved_bwrap:
            continue
        choices = levels(app, load_bwrap_profile(app), rec)
        aa = _profile_of(app, facts)
        kernel = aa is not None and aa.mode == AppArmorMode.ENFORCE
        reasons = [r.text(tr) for r in facts.risks[app.app_id].parts] if app.app_id in facts.risks else []
        why = [tr("Now: {reasons}.").format(reasons=", ".join(reasons))] if reasons else []
        if last:
            days = (now - last) / 86400
            why.append(
                tr("You used it today.") if days < 1 else tr("You last used it {time} ago.").format(time=_ago(days))
            )
        why += where_from(rec, app)
        if facts.bwrap_blocked:
            why.append(tr("This system stops sandboxes until an AppArmor profile allows them, so this adds it too."))
        cards.append(
            Card(
                "sandbox",
                f"sandbox:{app.app_id}",
                tr("Give {name} a sandbox").format(name=app.name),
                tr("Every start from the menu then runs in it, at login too."),
                why=why,
                changes=choices[0].changes,
                diff=choices[0].diff,
                levels=choices,
                icon=app.icon_name,
                app_id=app.app_id,
                confines={app.app_id: "Sandbox + kernel" if kernel else "Sandboxed"},
                data=(app, rec),
                unblock=facts.bwrap_blocked,
            )
        )
    return cards


_KEY_ROWS = {  # policy key -> its words
    "network": N_("Network access"),
    "display.wayland": N_("Wayland"),
    "display.x11": N_("X11 (XWayland)"),
    "display.control": N_("Screen, other windows and fake input"),
    "audio": N_("Audio playback and microphone"),
    "camera": N_("Camera"),
    "gpu": N_("GPU acceleration"),
    "usb": N_("USB devices"),
    "system-bus": N_("System bus"),
    "files.home": N_("Home folder"),
    "files.downloads": N_("Downloads"),
    "files.documents": N_("Documents"),
    "files.pictures": N_("Pictures"),
    "files.music": N_("Music"),
    "files.videos": N_("Videos"),
    "files.desktop": N_("Desktop"),
    "files.drives": N_("Other drives"),
    "files.keys": N_("SSH, GPG and cloud keys"),
    "files.private": N_("Other apps' hidden folders: browsers, mail, wallets, settings"),
    "files.startup": N_("Start-up files and settings with commands"),
}


def _news_cards(facts: Facts) -> list[Card]:
    """A new version of an app wants more than the sandbox you accepted lets it."""
    out = []
    for app in facts.apps:
        new = recommend.news(app) if app.has_saved_bwrap or app.is_bwrap_overridden else None
        if new is None:
            continue
        items = []
        for key, value in sorted(new.more.items()):
            detail = ", ".join(map(str, value)) if isinstance(value, list) else new.reasons.get(key, "")
            items.append(Item(tr(_KEY_ROWS.get(key, key)), detail, False, key))
        out.append(
            Card(
                "news",
                f"news:{app.app_id}:{new.version}",
                tr("{name} {version} wants more than before").format(name=app.name, version=new.version),
                tr("Its sandbox is as you accepted it, so it doesn't have these. Tick what it may have."),
                why=[
                    tr("Its maintainer asks for them.")
                    if new.by == "maintainer"
                    else tr("Blocker found signs of them in the new package."),
                    tr("If everything in it works, leave this as it is."),
                ],
                items=items,
                icon=app.icon_name,
                app_id=app.app_id,
                data=(app, new),
            )
        )
    return out


def _enforce_card(facts: Facts, busy: set[str]) -> Card | None:
    items, confines, diffs = [], {}, []
    for prof in facts.profiles.values():
        if prof.mode != AppArmorMode.COMPLAIN or prof.filename in busy:
            continue
        ready = assess_promotion(prof, facts.activity, observed_runs=facts.observed_runs)
        if not ready.ready:
            continue
        try:
            actions = _enforce_actions(prof)
        except ValueError:
            continue
        apps = [a for a in facts.apps if _profile_of(a, facts) is prof]
        items.append(
            Item(
                prof.profile_name,
                tr("{time} of use without a complaint").format(time=_ago(ready.age_days)),
                True,
                (prof, [a.app_id for a in apps]),
            )
        )
        confines |= {a.app_id: "Sandbox + kernel" if a.is_bwrap_overridden else "Kernel" for a in apps}
        diffs += actions
    if not items:
        return None
    from blocker.backends.polkit import format_actions_diff

    return Card(
        "enforce",
        "enforce:" + ",".join(sorted(i.title for i in items)),
        trn(
            "{n} AppArmor profile is ready to enforce", "{n} AppArmor profiles are ready to enforce", len(items)
        ).format(n=len(items)),
        tr("The kernel then blocks what they don't allow, instead of only logging it."),
        why=[tr("They only log for now, and logged nothing in at least a week of real use.")],
        items=items,
        diff=format_actions_diff(diffs),
        icon="security-high",
        confines=confines,
    )


def _enforce_actions(prof: AppArmorProfile) -> list[PrivilegedAction]:
    return suggestion_apply.profile_actions(prof, prof.managed_overrides, AppArmorMode.ENFORCE, "(review)")


def _remove_card(facts: Facts, now: float) -> Card | None:
    watched = facts.report.watched_since is not None and now - facts.report.watched_since > WATCHED_DAYS * 86400
    groups = [
        g
        for g in facts.report.unused(IDLE_DAYS, now)
        if g.removable and g.uninstall_cmd and not g.is_distro_default and (g.last_seen or watched)
    ][:12]
    if not groups:
        return None
    from blocker.backends.unused_apps import format_size

    items = []
    for g in groups:
        idle = g.idle_days(now)
        when = tr("not opened since Blocker watches") if idle is None else tr("not opened for {t}").format(t=_ago(idle))
        items.append(Item(g.title, f"{when} · {format_size(g.size_bytes)}", False, g))
    return Card(
        "remove",
        "remove",
        trn("You don't seem to use {n} app", "You don't seem to use {n} apps", len(items)).format(n=len(items)),
        tr("Tick what can go. You get the command for it at the end; Blocker removes nothing by itself."),
        why=[tr("An app that isn't there can't be attacked, and needs no updates.")],
        items=items,
        icon="user-trash",
    )


def _cleanup_card(facts: Facts) -> Card | None:
    from blocker.backends.unused_apps import format_size

    groups = [g for g in facts.report.cleanup() if g.uninstall_cmd][:12]
    if not groups:
        return None
    return Card(
        "cleanup",
        "cleanup",
        trn("{n} leftover to clean up", "{n} leftovers to clean up", len(groups)).format(n=len(groups)),
        tr("Old runtimes, apps installed twice and old versions. You get the command for what you tick."),
        why=[tr("Those past their end of life no longer get security fixes.")],
        items=[
            Item(g.title, " · ".join(filter(None, [g.note, format_size(g.size_bytes)])), g.kind == "end-of-life", g)
            for g in groups
        ],
        icon="edit-clear-all",
    )


def _gone_card(facts: Facts) -> Card | None:
    """Only for what still has an effect. The rest does no harm, and `blockerctl gone` lists it."""
    gone = [g for g in facts.gone if g.matters]
    if not gone:
        return None
    why = []
    if any(g.ports for g in gone):
        why.append(tr("A port that was opened for an app stays open, for whatever listens there next."))
    if any(g.profile is not None for g in gone):
        why.append(tr("An AppArmor profile goes by where the program was, so it would hold another one there, too."))
    return Card(
        "gone",
        "gone:" + ",".join(sorted(g.app_id for g in gone)),
        trn(
            "{n} removed app left something behind",
            "{n} removed apps left something behind",
            len(gone),
        ).format(n=len(gone)),
        tr("Takes it away, with the permissions. If you install the app again, it starts without its sandbox."),
        why=why,
        items=[Item(g.name, " · ".join(g.parts), True, g) for g in gone],
        icon="edit-clear-all",
    )


def cards(facts: Facts, now: float | None = None) -> list[Card]:
    """Everything there is to decide on, the most useful first, without what you put away."""
    now = time.time() if now is None else now
    ai = _ai_cards(facts)
    busy = {p.filename for c in ai if (p := _profile_of(next(a for a in facts.apps if a.app_id == c.app_id), facts))}
    if facts.plan is not None:
        busy |= {i.subject for i in facts.plan.items if i.layer in ("copy", "mode")}
    denied = _selinux_cards(facts, now)
    first = [_lost_card(facts), *_problem_cards(facts), *_fix_cards(facts), *_news_cards(facts), _plan_card(facts), *ai]
    first = [c for c in first if c is not None]
    first += [c for c in denied if c.kind == "kept"]
    before = level(facts)
    rest = [*_sandbox_cards(facts, now), _enforce_card(facts, busy), *(c for c in denied if c.kind == "hold")]
    confining = sorted(
        (c for c in rest if c is not None),
        # Those other people run every day come before a sandbox you made and haven't switched on
        key=lambda c: (c.kind == "sandbox" and c.data[1] is None, before - level(facts, [c]), c.title.lower()),
    )
    grouped = [c for c in (_gone_card(facts), _remove_card(facts, now), _cleanup_card(facts)) if c is not None]
    # Something different after every few sandboxes, and the clean-up within the first round
    out = [*first, *confining[:4], *grouped, *confining[4:]]
    return [c for c in out if not is_put_away(c.key, now)]


# ---------------------------------------------------------------------------
# Putting a card away
# ---------------------------------------------------------------------------
def _later() -> dict[str, float]:
    raw = settings.get(LATER_KEY, {})
    return {str(k): float(v) for k, v in raw.items()} if isinstance(raw, dict) else {}


def skip(card: Card, now: float | None = None) -> None:
    """Not now: ask again in a week."""
    now = time.time() if now is None else now
    kept = {k: t for k, t in _later().items() if t > now - LATER_DAYS * 86400}
    settings.put(LATER_KEY, {**kept, card.key: now})


def never(card: Card) -> None:
    """Don't ask again. What has its own list of ignored things goes there, where it can be undone."""
    if card.kind == "ai":
        suggestions.set_status(card.data[0].id, "dismissed")
    elif card.kind == "problem":  # if it happens again, that is news
        from blocker.backends.history_db import HistoryDB

        HistoryDB().settle(change_id=card.data.change.id)
    elif card.kind in ("remove", "cleanup"):
        from blocker.backends.unused_apps import set_group_ignored

        for item in card.items:
            set_group_ignored(item.data.key, True)
    else:
        settings.put(NEVER_KEY, sorted({*settings.get(NEVER_KEY, []), card.key}))


def is_put_away(key: str, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    return key in settings.get(NEVER_KEY, []) or _later().get(key, 0) >= now - LATER_DAYS * 86400


def put_away() -> bool:
    """Whether there is anything to bring back."""
    return bool(settings.get(NEVER_KEY, []) or settings.get(LATER_KEY, {}))


def bring_back() -> None:
    """Forget what was put away, for the cards kept here."""
    settings.put(NEVER_KEY, [])
    settings.put(LATER_KEY, {})


# ---------------------------------------------------------------------------
# Doing it
# ---------------------------------------------------------------------------
@dataclass
class Outcome:
    ok: bool
    done: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)  # to remove apps, for a terminal
    changes: list[int] = field(default_factory=list)  # history IDs, newest first, to undo all of it


def root_actions(accepted: list[Card]) -> list[PrivilegedAction]:
    """Every system change of the accepted cards, for one transaction."""
    actions = userns.fix_actions() if any(c.unblock for c in accepted) else []
    modes: list[tuple[str, AppArmorMode]] = []
    for card in accepted:
        if card.kind == "plan":
            actions += [a for i in card.chosen for a in i.data.actions if a not in actions]
        elif card.kind == "fix" and (grants := [i.data for i in card.chosen if i.data.kernel]):
            from blocker.backends.missing_files import allow_in_apparmor

            prof = card.data[1]
            rules = allow_in_apparmor(prof.managed_overrides, grants)
            actions += suggestion_apply.profile_actions(prof, rules, prof.mode, "(review)")
        elif card.kind in ("kept", "hold"):
            actions.append(_selinux_action(card))
        elif card.kind == "ai":
            sug, todo = card.data
            actions += todo.apparmor_actions
            if "mode" in sug.apparmor:
                name = next(
                    (Path(a.target_path).name for a in todo.apparmor_actions if a.kind == "reload_apparmor"), ""
                )
                modes.append((name, AppArmorMode(sug.apparmor["mode"])))
        elif card.kind == "gone":
            actions += [a for item in card.chosen for a in item.data.actions]
        elif card.kind == "enforce":
            for item in card.chosen:
                actions += _enforce_actions(item.data[0])
                modes.append((item.data[0].filename, AppArmorMode.ENFORCE))
    return _one_flags_file(actions, modes)


def _one_flags_file(actions: list[PrivilegedAction], modes: list[tuple[str, AppArmorMode]]) -> list[PrivilegedAction]:
    """Each mode change writes Blocker's list of modes from the file as it is now, so together they
    would undo each other: write it once, with all of them."""
    writes = [a for a in actions if a.target_path == str(AA_INSTALL_FLAGS_FILE) and a.kind == "write_file"]
    if len(writes) < 2:
        return actions
    text = writes[0].old_content
    for name, mode in modes:
        if name:
            text = update_blocker_flags_conf_text(text, name, mode)
    one = dataclasses.replace(writes[0], description="Keep these modes when AppArmor is updated", new_content=text)
    return [a for a in actions if a not in writes] + [one]


def commands(accepted: list[Card]) -> list[str]:
    """What removes the ticked apps, one command for each package manager."""
    groups: list[UnusedGroup] = [i.data for c in accepted if c.kind in ("remove", "cleanup") for i in c.chosen]
    joined: dict[str, list[str]] = {}
    for g in groups:
        name = g.package.name if g.package is not None else ""
        cmd = g.uninstall_cmd
        if name and cmd.endswith(f" {name}") and re.match(r"(sudo )?(pacman|apt|apt-get|dnf|zypper|flatpak) ", cmd):
            joined.setdefault(cmd.removesuffix(f" {name}"), []).append(name)
        else:
            joined.setdefault(cmd, [])
    return [" ".join([prefix, *names]) for prefix, names in joined.items()]


def _do(card: Card, facts: Facts, db: HistoryDB | None) -> None:
    """The part of a card that needs no administrator."""
    from blocker.backends import seed_home
    from blocker.backends.bwrap import install_desktop_override, load_bwrap_profile, save_bwrap_profile

    if card.kind == "sandbox":
        app, rec = card.data
        if rec is not None and not rec.in_use:
            recommend.use(app, rec, strict=card.levels[card.level].strict, db=db)
        if seed_home.offer(app, load_bwrap_profile(app).home_mode):  # it goes on with the settings it had
            with contextlib.suppress(OSError):
                seed_home.copy_settings(app)
        install_desktop_override(app, load_bwrap_profile(app), db=db)
    elif card.kind == "news":
        app, new = card.data
        recommend.accept_news(app, new, [i.data for i in card.chosen])
        save_bwrap_profile(load_bwrap_profile(app), title=card.summary, db=db)
    elif card.kind == "fix":
        from blocker.backends import missing_files

        app = card.data[0]
        if grants := [i.data for i in card.chosen if not i.data.kernel]:
            profile = missing_files.allow(load_bwrap_profile(app), grants)
            save_bwrap_profile(profile, title=card.summary, db=db)
        missing_files.forget(app.app_id)
    elif card.kind in ("kept", "hold"):
        permission_edit.allow(card.data[0], [i.data for i in card.chosen], db)
    elif card.kind == "gone":
        from blocker.backends import gone

        for item in card.chosen:
            gone.forget(item.data, db)
    elif card.kind == "ai":
        sug, todo = card.data
        if todo.bwrap_after is not None:
            save_bwrap_profile(todo.bwrap_after, title=f"Accepted AI suggestion for {sug.app_id}", db=db)
        suggestions.set_status(sug.id, "applied")
    elif card.kind == "plan":
        by_id = {a.app_id: a for a in facts.apps}
        for item in card.chosen:
            if not item.data.needs_root:
                planning._apply_launcher(item.data, by_id)


def apply(accepted: list[Card], facts: Facts, queue: ChangeQueue) -> Outcome:
    """Do everything you accepted: the system's part first, all of it or nothing, then your own files."""
    out = Outcome(True, commands=commands(accepted))
    known = {r.id for r in queue.db.list_changes(limit=500)}
    actions = root_actions(accepted)
    stopped = ""
    if actions:
        ok, message, _results, paired = queue.execute_pkexec_actions(actions)
        if ok:
            queue.db.record_privileged_batch(paired)
            out.notes += planning.verify_loaded(queue.last_result)
        else:
            stopped = message
    for card in accepted:
        if card.kind in ("remove", "cleanup"):
            continue
        if stopped and card.needs_password:  # never half a card
            out.failed.append(f"{card.summary}: {stopped}")
            continue
        try:
            _do(card, facts, queue.db)
        except (OSError, ValueError) as exc:
            out.failed.append(f"{card.summary}: {exc}")
        else:
            out.done.append(card.summary)
    running = [
        c.data[0].name
        for c in accepted
        if c.kind in ("sandbox", "fix", "news", "kept", "hold") and c.data[0].running_pids and c.summary in out.done
    ]
    if running:
        out.notes.append(tr("Close and start again, so the change applies: {names}").format(names=", ".join(running)))
    out.notes += [i.data.note for c in accepted if c.kind == "gone" for i in c.chosen if i.data.note]
    out.ok = not out.failed
    with contextlib.suppress(OSError):
        out.changes = [r.id for r in queue.db.list_changes(limit=500) if r.id not in known]
    return out
