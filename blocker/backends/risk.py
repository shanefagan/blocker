"""A low, medium or high risk rating per app, with the reasons behind it.

The rating adds up what an app could do if it were compromised or malicious (run as root, take
connections from other machines, reach the network, read other windows' input) and subtracts
what holds it back (a sandbox, an enforced AppArmor profile). It is a guide for where to tighten
first, not a verdict on the app. Facts shared by every app (your user's groups, the firewall's
default) belong to the machine's posture, not to any one app's score.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from blocker.i18n import N_
from blocker.models import PrivilegeTier

if TYPE_CHECKING:
    from blocker.backends.inbound import FirewallView, InboundPort, InboundReport
    from blocker.models import AppArmorProfile, DesktopApp

LEVELS = ("low", "medium", "high")
LEVEL_LABELS = {"low": N_("Low"), "medium": N_("Medium"), "high": N_("High")}
LEVEL_TONES = {"low": "green", "medium": "amber", "high": "red"}
MEDIUM_FROM = 3
HIGH_FROM = 6
# How much each protection label (blocker.permissions.protection) holds the app back
PROTECTION_POINTS = {
    "None": 2,
    "Logging": 1,
    "On demand": 1,
    "Kernel limits": 1,
    "Sandboxed": 0,
    "Kernel": 0,
    "Sandbox + kernel": -1,
    "⚠ Outside": 3,
}


@dataclass(frozen=True)
class Reason:
    points: int
    template: str  # N_() text with {placeholders}
    params: tuple[tuple[str, str], ...] = ()

    def text(self, translate: Callable[[str], str] = str) -> str:
        return translate(self.template).format(**dict(self.params))


@dataclass
class Risk:
    level: str = "low"
    score: int = 0
    parts: list[Reason] = field(default_factory=list)  # biggest contributions first

    @property
    def label(self) -> str:
        return LEVEL_LABELS[self.level]

    @property
    def tone(self) -> str:
        return LEVEL_TONES[self.level]

    @property
    def reasons(self) -> list[str]:
        """The reasons in English (CLI and JSON); the GUI translates each Reason itself."""
        return [r.text() for r in self.parts]

    def as_dict(self) -> dict:
        return {"level": self.level, "score": self.score, "reasons": self.reasons}


_PROTECTION_REASONS = {
    "None": N_("nothing confines it"),
    "Logging": N_("its AppArmor profile only logs"),
    "On demand": N_("sandboxed only when started from Blocker"),
    "Kernel limits": N_("only the limits SELinux holds confine it"),
    "⚠ Outside": N_("a copy is running outside its sandbox"),
}


def assess(app: DesktopApp, protection_label: str, inbound: InboundReport | None = None) -> Risk:
    """Score an app from its privilege, network, display, portal and protection facts."""
    parts: list[Reason] = []

    def add(points: int, template: str, **params: str) -> None:
        parts.append(Reason(points, template, tuple(params.items())))

    pr = app.priv_report
    if pr.tier == PrivilegeTier.ROOT:
        add(4, N_("runs as root"))
    elif pr.tier == PrivilegeTier.ELEVATED:
        add(2, N_("has extra privileges (file capabilities, setgid or a Polkit helper)"))

    if inbound is not None:
        parts += _inbound_reasons(inbound)
    nr = app.net_report
    if nr.uses_network and not nr.is_blocked:
        add(1, N_("uses the network"))

    points = PROTECTION_POINTS.get(protection_label, 2)
    if points > 0:
        add(points, _PROTECTION_REASONS.get(protection_label, _PROTECTION_REASONS["None"]))
    elif points < 0:
        add(points, N_("sandboxed, and the kernel holds limits too"))

    if app.display_session in ("xwayland", "x11"):
        add(1, N_("uses X11, where apps can read other windows' input"))
    granted = sorted({g.table_label or g.table for g in app.portal_grants if g.sensitive})
    if granted:
        add(1, N_("has saved portal permissions: {portals}"), portals=", ".join(granted))
    if app.background_helpers:
        add(1, N_("starts with your session"))

    score = max(0, sum(r.points for r in parts))
    level = "high" if score >= HIGH_FROM else "medium" if score >= MEDIUM_FROM else "low"
    return Risk(level=level, score=score, parts=sorted(parts, key=lambda r: -abs(r.points)))


def _inbound_reasons(inbound: InboundReport) -> list[Reason]:
    services = inbound.services
    exposed = [p for p in services if p.exposed]
    if exposed:
        out = [Reason(3, N_("other machines can connect to it ({ports})"), (("ports", _ports(exposed)),))]
    elif services:
        # only a network you trust (your home or office, one that doesn't move) can reach these
        params = (("network", services[0].trusted), ("ports", _ports(services)))
        out = [Reason(1, N_("machines on your trusted network {network} can connect to it ({ports})"), params)]
    else:
        out = []
    odd = next((p for p in services if p.expected is False and p.service is not None), None)
    if odd is not None:
        params = (("port", _ports([odd])), ("service", odd.service.name))
        out.append(Reason(1, N_("listens on {port}, usually {service}"), params))
    if out:
        return out
    if any(p.exposed for p in inbound.reachable):
        names = ", ".join(sorted({p.service.name for p in inbound.reachable if p.service}))
        return [Reason(1, N_("listens for local network discovery ({services})"), (("services", names),))]
    return []


def _ports(ports: list[InboundPort]) -> str:
    names = list(dict.fromkeys(f"{p.port}/{p.proto}" for p in ports))  # one port on two addresses is one port
    return ", ".join(names[:3]) + ("…" if len(names) > 3 else "")


def protection_label(app: DesktopApp, profiles: dict[str, AppArmorProfile], *, apparmor: bool = True) -> str:
    """The app's protection label (blocker.permissions.protection), from what discovery found."""
    from blocker.permissions import launch_mode, protection
    from blocker.suggestion_apply import target_profile

    aa = target_profile([p for f in app.matched_apparmor if (p := profiles.get(f))] if apparmor else [], app)
    return protection(
        launch=launch_mode(wrapped=app.is_bwrap_overridden, saved=app.has_saved_bwrap),
        aa_mode=aa.mode if aa is not None else None,
        outside=bool(app.outside_sandbox),
        selinux=app.selinux is not None,
    ).label


def app_risk(
    app: DesktopApp, profiles: dict[str, AppArmorProfile], view: FirewallView, *, apparmor: bool = True
) -> tuple[Risk, InboundReport]:
    """The app's risk and its incoming-port report, from what discovery found."""
    from blocker.backends.inbound import inbound_report

    inbound = inbound_report(app, view)
    return assess(app, protection_label(app, profiles, apparmor=apparmor), inbound), inbound
