"""Recommended sandboxes for well-known apps, learned from how Flathub confines the same apps.

They ship as presets in `data/apps/` (admins and distributions can add their own in
`/etc/blocker/apps` and `/usr/share/blocker/apps`). A recommendation does nothing until you use it:
your policy for the app then `extends:` it, so improvements in a new Blocker reach the app and
anything you set yourself still wins.
"""

from __future__ import annotations

import contextlib
import re
from dataclasses import dataclass
from pathlib import Path

from blocker import policy, policy_render
from blocker.backends.apparmor import APPARMOR_DIR
from blocker.models import DesktopApp


@dataclass(frozen=True)
class Recommendation:
    preset: str
    description: str
    source: str
    in_use: bool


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


def for_app(app: DesktopApp) -> Recommendation | None:
    """The recommendation for an app by desktop ID, else by program name. None when it would clash with
    the app's AppArmor profile: a working app matters more than one more layer."""
    if not policy_render.policy_enabled():
        return None
    store = policy_render.get_store()
    names = [app.app_id.lower(), app.binary_name.lower()]
    for name in filter(None, names):
        for preset, pf in store.presets.items():
            if name in (str(n).lower() for n in policy._as_list(pf.doc.get("for", []))):
                user = policy_render._user_file(app.app_id)
                used = user is not None and preset in policy._as_list(user.doc.get("extends", []))
                if not used and _clashes(app):
                    return None
                return Recommendation(preset, str(pf.doc.get("description", "")), str(pf.doc.get("source", "")), used)
    return None


def use(app: DesktopApp, rec: Recommendation, *, db=None) -> None:
    """Base the app's sandbox on its recommendation. The launcher isn't wrapped: try it first."""
    from blocker.backends.bwrap import apply_bwrap_preset, load_bwrap_profile, save_bwrap_profile

    profile = apply_bwrap_preset(load_bwrap_profile(app), rec.preset)
    policy_render.extend_user_policy(app.app_id, rec.preset)
    save_bwrap_profile(profile, title=f"Use the recommended sandbox for {app.name}", db=db)
