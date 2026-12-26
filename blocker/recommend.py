"""Recommended sandboxes: from Flathub, from the app's own maintainer, or made from what its package contains.

Those from Flathub ship as presets in `data/apps/`; admins can add theirs in `/etc/blocker/apps`. A recommendation
does nothing until you use it: your policy for the app then `extends:` it, so improvements in a new Blocker reach
the app and anything you set yourself still wins.

One that a package brings (`/usr/share/blocker/apps`) or that Blocker made from a package is different: whoever
updates the package could widen the app's own sandbox. It is copied when you accept it (`_keep`), and an update
that wants more is a question (`news`).
"""

from __future__ import annotations

import contextlib
import dataclasses
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from blocker import app_needs, policy, policy_render, scan_cache
from blocker.backends.apparmor import APPARMOR_DIR
from blocker.models import BwrapProfile, DesktopApp

STRICT = "strict-files"  # the preset on top of a recommendation that makes it strict
PACKAGED = Path("/usr/share/blocker/apps")


@dataclass(frozen=True)
class Recommendation:
    """Relaxed, as it ships: an app for files sees all of them, on every drive, but not the hidden
    folders of other apps. Strict: only the usual folders, and what you open from elsewhere."""

    preset: str
    description: str
    in_use: bool
    strict: bool = False  # in use with only the usual folders
    source: str = "flathub"  # flathub | admin | package | made
    package: str = ""  # for the last two
    needs: app_needs.Needs | None = field(default=None, compare=False)  # made: what was found, and where

    @property
    def has_strict(self) -> bool:
        """An app that opens no files of its own accord has nothing to be stricter about."""
        res = policy_render.preset_settings(self.preset)
        return res.value("files.home") in ("read-only", "allow") or res.value("files.drives") != "hidden"


# apparmor.d's GTK profiles start image loaders in a profile of their own. The kernel refuses that
# inside a sandbox (no new privileges), and GIMP, for one, then aborts at start-up
_IMAGE_LOADERS = re.compile(r"<abstractions/(glycin|desktop|gtk|gnome[^>]*)>")


def _uses_gtk(app: DesktopApp) -> bool:
    """Its program is linked against GTK (mpv and KDE apps have such profiles too, and start fine)."""
    try:
        return b"libgtk-" in Path(app.binary_path).read_bytes()
    except OSError:
        return False


def _clashes(app: DesktopApp) -> bool:
    if not _uses_gtk(app):
        return False
    for path in app.matched_apparmor:
        with contextlib.suppress(OSError):
            text = (Path(APPARMOR_DIR) / path).read_text(encoding="utf-8", errors="replace")
            if _IMAGE_LOADERS.search(text):
                return True
    return False


def _source(pf: policy.PolicyFile) -> str:
    origin = pf.doc.get(policy.MADE_FROM)
    if isinstance(origin, dict) or pf.layer == policy_render.OFFERED:
        return "package" if (origin or {}).get("by") == "maintainer" else "made"
    if pf.layer == "vendor":
        return "package" if PACKAGED in pf.path.parents else "flathub"
    return "admin"


_ORDER = {"admin": 0, "package": 1, "flathub": 2, "made": 3}  # whose word counts most


def _open(preset: str) -> bool:
    """It leaves a way out of the sandbox, which no app gets from its own package."""
    from blocker.backends.bwrap import lint_bwrap_profile

    res = policy_render.preset_settings(preset)
    profile = policy_render.apply_to_bwrap(res, BwrapProfile(app_id="x"))
    return any(level == "danger" for level, _ in lint_bwrap_profile(profile))


def for_app(app: DesktopApp, *, make: bool = False) -> Recommendation | None:
    """The recommendation for an app by desktop ID, else by program name. None when it would clash with
    the app's AppArmor profile: a working app matters more than one more layer.

    With `make`, one is made from its package if there is none, which takes a moment the first time."""
    if not policy_render.policy_enabled():
        return None
    store = policy_render.get_store()
    user = policy_render._user_file(app.app_id)
    extends = policy._as_list(user.doc.get("extends", [])) if user is not None else []
    for name in filter(None, (app.app_id.lower(), app.binary_name.lower())):
        found = [
            (preset not in extends, _ORDER[_source(pf)], preset, pf)
            for preset, pf in store.presets.items()
            if name in (str(n).lower() for n in policy._as_list(pf.doc.get("for", [])))
        ]
        for unused, _order, preset, pf in sorted(found, key=lambda x: x[:3]):
            source = _source(pf)
            if unused and _clashes(app):
                return None
            if unused and source == "package" and _open(preset):
                continue
            return Recommendation(
                preset,
                str(pf.doc.get("description", "")),
                not unused,
                not unused and STRICT in extends,
                source,
                str(pf.doc.get(policy.MADE_FROM, {}).get("package", "")),
                _made.get(app.app_id) if source == "made" and unused else None,
            )
    if make and needs(app).against == "" and _offer(app):
        return for_app(app)
    return None


# ---------------------------------------------------------------------------
# Made from a package
# ---------------------------------------------------------------------------
def needs(app: DesktopApp) -> app_needs.Needs:
    """What the app's package says it needs. Kept until the package changes."""
    from blocker.backends import package_files

    pkg = package_files.package_of(app)
    if pkg is None:
        return app_needs.Needs(against=app_needs.FOREIGN)

    def ask() -> dict:
        return dataclasses.asdict(app_needs.read(app, pkg.files, pkg.name, pkg.version))

    kept = scan_cache.remember("needs", app.app_id, f"{pkg.name} {pkg.version} {app.exec_line}", ask)
    return app_needs.Needs(**{k: tuple(v) if isinstance(v, list) else v for k, v in kept.items()})


def draft(app: DesktopApp) -> dict[str, Any]:
    """The recommendation that follows from what the package contains."""
    found = needs(app)
    doc = app_needs.policy_of(app, found)
    perms = doc["permissions"]
    net = "Network" if "network" in perms else "No network"
    files = "your files, not other apps' hidden folders" if "files" in perms else "its own home"
    return {**doc, "description": f"{net}, {files}"}


_made: dict[str, app_needs.Needs] = {}  # what the offers in this run came from


def _offer(app: DesktopApp) -> bool:
    found = _made[app.app_id] = needs(app)
    origin = {"package": found.package, "version": found.version, "by": "blocker"}
    try:
        policy_render.offer_preset(app.app_id, {**draft(app), policy.MADE_FROM: origin})
    except policy.PolicyError:
        return False
    return True


def _keep(app: DesktopApp, preset: str) -> None:
    """Copy a recommendation that a package could change, so that it stays as you accepted it."""
    from blocker.backends import package_files

    pf = policy_render.get_store().presets.get(preset)
    if pf is None or pf.layer == "user" or _source(pf) not in ("package", "made"):
        return
    doc = dict(pf.doc)
    if policy.MADE_FROM not in doc:
        pkg = package_files.package_of(app)
        origin = {"package": pkg.name, "version": pkg.version} if pkg is not None else {}
        doc[policy.MADE_FROM] = {**origin, "by": "maintainer"}
    policy.write_recommendation(preset, doc, _HEADER)


_HEADER = "The sandbox you accepted for this app. An update of its package doesn't change it; Blocker asks you first."


@dataclass(frozen=True)
class News:
    """A new version of a package that wants more than you accepted."""

    preset: str
    package: str
    version: str
    more: dict[str, Any]  # policy key -> what it would become
    reasons: dict[str, str]  # policy key -> what points to it
    by: str


def _kept(app: DesktopApp) -> tuple[str, policy.PolicyFile] | None:
    user = policy_render._user_file(app.app_id)
    store = policy_render.get_store()
    for name in policy._as_list(user.doc.get("extends", [])) if user is not None else []:
        pf = store.presets.get(name)
        if pf is not None and pf.layer == "user" and policy.MADE_FROM in pf.doc:
            return name, pf
    return None


def news(app: DesktopApp) -> News | None:
    """What the installed version wants beyond what you accepted. None if it wants no more, or can't say."""
    from blocker.backends import package_files

    if (kept := _kept(app)) is None or (pkg := package_files.package_of(app)) is None:
        return None
    name, pf = kept
    origin = pf.doc[policy.MADE_FROM]
    if origin.get("version") == pkg.version:
        return None
    reasons: dict[str, str] = {}
    try:
        if origin.get("by") == "maintainer":
            new = policy.parse_file(PACKAGED / f"{name}.yaml", "vendor", is_preset=True)
        else:
            if needs(app).against:
                return None
            reasons = needs(app).found
            new = policy.PolicyFile(pf.path, "vendor", policy._Map(draft(app)), is_preset=True)
        store = policy_render.get_store()
        before, _ = store._contribution(pf, policy.host_facts(), (name,))
        after, _ = store._contribution(new, policy.host_facts(), (name,))
    except policy.PolicyError:
        return None
    user = policy_render._user_file(app.app_id)
    mine = policy_render._user_flat(user) if user is not None else {}
    more = {
        key: setting.value
        for key, setting in after.items()
        if key not in mine
        and (key not in before or not policy.stricter_or_equal(key, setting.value, before[key].value))
    }
    if not more:
        return None
    return News(name, pkg.name, pkg.version, more, {k: reasons[k] for k in more if k in reasons}, origin.get("by", ""))


def accept_news(app: DesktopApp, new: News, keys: list[str]) -> None:
    """Let the new version have these. What you leave out stays blocked, and isn't asked again for this version."""
    kept = _kept(app)
    if kept is None:
        return
    name, pf = kept
    flat = {k: v for k, (v, _enforce) in policy.flatten_permissions(pf.doc.get("permissions", {}), pf).items()}
    flat |= {k: new.more[k] for k in keys if k in new.more}
    doc = dict(pf.doc)
    doc["permissions"] = policy.nest(flat)["permissions"]
    doc[policy.MADE_FROM] = {**pf.doc[policy.MADE_FROM], "version": new.version}
    policy.write_recommendation(name, doc, _HEADER)


# ---------------------------------------------------------------------------
# Using one
# ---------------------------------------------------------------------------
def with_recommendation(profile: BwrapProfile, preset: str, *, strict: bool) -> BwrapProfile:
    from blocker.backends.bwrap import apply_bwrap_preset

    out = apply_bwrap_preset(profile, preset)
    return apply_bwrap_preset(out, STRICT) if strict else out


def proposed(app: DesktopApp) -> tuple[BwrapProfile, Recommendation | None]:
    """The app's sandbox, or the one to offer an app that has none: its recommendation if there is one
    (returned too, for `extend` when the sandbox is saved), else Blocker's defaults."""
    from blocker.backends.bwrap import load_bwrap_profile

    profile = load_bwrap_profile(app)
    rec = None if app.has_saved_bwrap or app.is_bwrap_overridden else for_app(app)
    return (with_recommendation(profile, rec.preset, strict=False) if rec is not None else profile), rec


def extend(app: DesktopApp, preset: str, *, strict: bool) -> None:
    """Build the app's policy on its recommendation."""
    _keep(app, preset)
    if strict:
        policy_render.extend_user_policy(app.app_id, preset, STRICT)
    else:
        policy_render.extend_user_policy(app.app_id, preset, without=(STRICT,))


def use(app: DesktopApp, rec: Recommendation, *, strict: bool = False, db=None) -> None:
    """Base the app's sandbox on its recommendation. The launcher isn't wrapped: try it first."""
    from blocker.backends.bwrap import load_bwrap_profile, save_bwrap_profile

    profile = with_recommendation(load_bwrap_profile(app), rec.preset, strict=strict)
    extend(app, rec.preset, strict=strict)
    how = "strict " if strict else ""
    save_bwrap_profile(profile, title=f"Use the {how}recommended sandbox for {app.name}", db=db)
