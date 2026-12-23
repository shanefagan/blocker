"""Cutting an app off from the network, and letting it back on, for every page with a button for it.

A sandbox without network only helps if the app really starts in it, so cutting an app off also makes
the sandbox its normal way to start.
"""

from __future__ import annotations

from PySide6.QtWidgets import QMessageBox, QWidget

from blocker import recommend
from blocker.backends.bwrap import install_desktop_override, save_bwrap_profile
from blocker.i18n import tr
from blocker.models import BwrapProfile, DesktopApp, PrivilegeTier
from blocker.ui.widgets import notice


def is_cut(app: DesktopApp) -> bool:
    return app.is_bwrap_overridden and not app.bwrap_shares_net


def sandbox_for(app: DesktopApp) -> BwrapProfile:
    """The sandbox to cut the network in. An app that has none yet gets one that leaves it the rest: the
    recommended one, else one with its files as they are."""
    profile, rec = recommend.proposed(app)
    if rec is not None:
        recommend.extend(app.app_id, rec.preset, strict=False)
    elif not (app.has_saved_bwrap or app.is_bwrap_overridden):
        profile.home_mode, profile.drives, profile.x11 = "real_rw", "rw", True
    return profile


def set_cut(app: DesktopApp, cut: bool, db=None) -> None:
    """Save it and make it count. ValueError or OSError when it can't be."""
    profile = sandbox_for(app)
    profile.share_net = not cut
    how = "Cut {} off from the network" if cut else "Let {} use the network again"
    save_bwrap_profile(profile, title=how.format(app.name), db=db)
    app.has_saved_bwrap = True
    app.bwrap_shares_net = profile.share_net
    if cut or app.is_bwrap_overridden:
        install_desktop_override(app, profile)
        app.is_bwrap_overridden = True


def toggle(parent: QWidget, app: DesktopApp, db=None) -> bool:
    """Ask if it changes how the app starts, then do it. True if something changed."""
    cut = not is_cut(app)
    if cut and app.priv_report.tier == PrivilegeTier.ROOT:
        text = tr("{name} becomes root, and root can't be held in a sandbox.").format(name=app.name)
        QMessageBox.information(parent, tr("Can't Be Cut Off This Way"), text)
        return False
    if cut and not app.is_bwrap_overridden:
        text = tr(
            "From now on {name} always starts in a sandbox without network, from the menu and at login. "
            "It keeps its files and settings."
        ).format(name=app.name)
        if app.running_pids:
            text += "\n\n" + tr("Close it first: the one that is open keeps its connection.")
        box = QMessageBox(QMessageBox.Icon.Question, tr("Cut {name} Off?").format(name=app.name), text, parent=parent)
        yes = box.addButton(tr("Cut Network"), QMessageBox.ButtonRole.AcceptRole)
        box.addButton(QMessageBox.StandardButton.Cancel)
        box.exec()
        if box.clickedButton() is not yes:
            return False
    try:
        set_cut(app, cut, db)
    except (OSError, ValueError) as exc:
        QMessageBox.warning(parent, tr("Nothing Changed"), str(exc))
        return False
    text = tr("{name} has no network any more") if cut else tr("{name} may use the network again")
    notice(parent, text.format(name=app.name))
    return True
