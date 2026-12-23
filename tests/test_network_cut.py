"""Cut Network: an app that is cut off has to be cut off however it is normally started."""

from __future__ import annotations

import pytest

pytest.importorskip("PySide6")

from blocker.backends import bwrap
from blocker.models import AppPrivilegeReport, DesktopApp, PrivilegeTier
from blocker.ui import network_cut


@pytest.fixture
def app(tmp_path, monkeypatch):
    apps = tmp_path / "usr/share/applications"
    apps.mkdir(parents=True)
    entry = apps / "org.example.Tool.desktop"
    entry.write_text("[Desktop Entry]\nType=Application\nName=Tool\nExec=/usr/bin/env tool %U\n")
    return DesktopApp(
        app_id="org.example.Tool", desktop_filename=entry.name, desktop_path=str(entry), name="Tool",
        binary_path="/usr/bin/env", binary_name="env", exec_line="/usr/bin/env tool %U",
    )  # fmt: skip


class Box:
    """A question that gets a prepared answer."""

    Icon = network_cut.QMessageBox.Icon
    ButtonRole = network_cut.QMessageBox.ButtonRole
    StandardButton = network_cut.QMessageBox.StandardButton
    agrees = True
    asked: list = []  # noqa: RUF012
    told: list = []  # noqa: RUF012

    def __init__(self, _icon, title, text, parent=None):
        self.asked.append((title, text))
        self.buttons = []

    def addButton(self, *args):
        self.buttons.append(args)
        return args

    def exec(self):
        pass

    def clickedButton(self):
        return self.buttons[0 if self.agrees else 1]

    @classmethod
    def information(cls, _parent, title, text):
        cls.told.append(text)


@pytest.fixture
def box(monkeypatch):
    monkeypatch.setattr(Box, "asked", [])
    monkeypatch.setattr(Box, "told", [])
    monkeypatch.setattr(network_cut, "QMessageBox", Box)
    monkeypatch.setattr(network_cut, "notice", lambda _w, text: Box.told.append(text))
    return Box


def test_it_counts_for_every_start(app, box):
    assert network_cut.toggle(None, app)
    entry = (bwrap.USER_APPS_DIR / app.desktop_filename).read_text()
    assert "blocker-bwrap-exec" in entry or "bwrap_runner" in entry
    profile = bwrap.load_bwrap_profile(app)
    assert not profile.share_net and network_cut.is_cut(app)
    assert profile.home_mode == "real_rw" and profile.hide_ssh_gpg  # the rest stays as it was, but for the keys
    assert "always starts in a sandbox" in box.asked[0][1]
    # And back: it stays in the sandbox it has now, with the network
    assert network_cut.toggle(None, app) and len(box.asked) == 1
    assert bwrap.load_bwrap_profile(app).share_net and not network_cut.is_cut(app)


def test_a_sandbox_it_has_is_kept(app, box):
    profile = bwrap.load_bwrap_profile(app)
    profile.camera, profile.home_mode = True, "sandbox"
    bwrap.save_bwrap_profile(profile)
    app.has_saved_bwrap = True
    assert not network_cut.is_cut(app)
    assert network_cut.toggle(None, app)
    kept = bwrap.load_bwrap_profile(app)
    assert kept.camera and kept.home_mode == "sandbox" and not kept.share_net


def test_no_means_no(app, box, monkeypatch):
    monkeypatch.setattr(Box, "agrees", False)
    app.running_pids = [(5, "unconfined")]
    assert not network_cut.toggle(None, app)
    assert "keeps its connection" in box.asked[0][1] and not app.has_saved_bwrap
    assert not (bwrap.USER_APPS_DIR / app.desktop_filename).exists()


def test_what_becomes_root_is_said_to_be_out_of_reach(app, box):
    app.priv_report = AppPrivilegeReport(tier=PrivilegeTier.ROOT)
    assert not network_cut.toggle(None, app) and "root" in box.told[0] and not box.asked


def test_a_sandbox_on_demand_holds_nothing_and_the_permissions_tab_says_so(app, monkeypatch, tmp_path):
    """Changing a permission of an app without a sandbox used to look like it counted."""
    from PySide6.QtWidgets import QApplication

    from blocker.backends.history_db import HistoryDB
    from blocker.backends.polkit import ChangeQueue
    from blocker.models import UfwState
    from blocker.ui import app_page

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    _ = QApplication.instance() or QApplication([])
    said = []
    monkeypatch.setattr(app_page, "notice", lambda _w, text: said.append(text))
    monkeypatch.setattr(app_page.ApplicationsPage, "_offer_settings_copy", lambda self, prof: None)
    db = HistoryDB(tmp_path / "h.db")
    page = app_page.ApplicationsPage(queue=ChangeQueue(db=db), db=db)
    page.set_data([app], [], UfwState())
    assert page.perm_launch_banner.isVisibleTo(page) and "without a sandbox" in page.perm_launch_banner.label.text()
    assert not page._is_confined(app) and page.prot_badge.text() == "Not protected"
    page._perm_pending["camera"] = page._perm_choices["camera"][0]
    page.perm_apply_btn.setEnabled(True)
    page.perm_apply_btn.click()
    assert app.has_saved_bwrap and not app.is_bwrap_overridden and "still starts without it" in said[-1]
    assert not page._is_confined(app)
    page.perm_always_btn.click()
    assert app.is_bwrap_overridden and "always starts" in said[-1] and page._is_confined(app)
    assert (bwrap.USER_APPS_DIR / app.desktop_filename).exists()
    page._refresh_permissions(app)
    assert not page.perm_launch_banner.isVisibleTo(page)
    page.deleteLater()
