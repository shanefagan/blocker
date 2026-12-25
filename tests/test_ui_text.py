"""Names with characters that mean something in HTML are shown as they are, in plain text and in markup."""

import re

import pytest

pytest.importorskip("PySide6.QtWidgets")

from tests_review_facts import app_and_facts

from blocker.backends import bwrap
from blocker.backends.history_db import HistoryDB
from blocker.backends.polkit import ChangeQueue
from blocker.models import AppArmorProfile, BwrapProfile, DesktopApp, SandboxGap, UfwState

NAME = "Tom & Jerry's <b>x</b> <file>"
APP = "org.example.Tom"


def _shown(label) -> str:
    """The text somebody sees."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import Qt as QtText
    from PySide6.QtGui import QTextDocumentFragment

    text, kind = label.text(), label.textFormat()
    if kind == Qt.TextFormat.PlainText or (kind == Qt.TextFormat.AutoText and not QtText.mightBeRichText(text)):
        return text
    return QTextDocumentFragment.fromHtml(text).toPlainText()


def _check(page) -> int:
    from PySide6.QtWidgets import QLabel

    texts = [_shown(x) for x in page.findChildren(QLabel) if "Jerry" in x.text()]
    for text in texts:
        assert NAME in text, text
    return len(texts)


def _app(**kw) -> DesktopApp:
    app = DesktopApp(APP, f"{APP}.desktop", "", NAME, binary_name="tom", binary_path="/usr/bin/tom", **kw)
    app.comment = NAME
    return app


@pytest.fixture
def page(qt, tmp_path):
    from blocker.ui.app_page import ApplicationsPage

    db = HistoryDB(tmp_path / "h.db")
    page = ApplicationsPage(queue=ChangeQueue(db=db), db=db, parent=None)
    page.set_apparmor_available(True)
    yield page
    page.deleteLater()


def _show(page, app: DesktopApp, profiles=()) -> int:
    page.set_data([app], list(profiles), UfwState())
    page.select_app_by_id(app.app_id)
    return _check(page)


@pytest.mark.parametrize("name", [NAME, "Alacritty"])
def test_the_page_of_an_app_that_only_logs(page, name):
    """What was shown as "Blocker&#x27;s deny rules still block"."""
    prof = AppArmorProfile("tom", "/etc/apparmor.d/tom", "tom", "/usr/bin/tom", flags=["complain"])
    app = _app(matched_apparmor=["tom"])
    app.name = app.comment = name
    assert _show(page, app, [prof]) >= (3 if name == NAME else 0)
    assert "Blocker's deny rules still block" in _shown(page.perm_launch_banner.label)


def test_the_page_of_an_app_in_trouble(page, monkeypatch, tmp_path):
    monkeypatch.setattr(bwrap, "load_bwrap_profile", lambda app: BwrapProfile(app_id=app.app_id))
    page.db.record_bwrap_change(
        app_id=APP, title="x", profile_file=tmp_path / "x", existed_before=False,
        before_profile_json="", after_profile_json="{}",
    )  # fmt: skip
    page.db.record_incident("bwrap_exit", APP, "exited in 0.17s with status 134", mark_problematic=True)
    app = _app(is_bwrap_overridden=True, has_saved_bwrap=True, launcher_stale="tom --it's & <new>")
    app.outside_sandbox = [SandboxGap(7, "a terminal (Tom's & <b>)")]
    assert _show(page, app) >= 5
    assert "tom --it's & <new>" in _shown(page.stale_banner.label)
    assert "a terminal (Tom's & <b>)" in _shown(page.coverage_banner.label)


def test_a_policy_with_a_warning(page):
    from blocker import policy, policy_render

    folder = policy.user_policy_dir()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "x.yaml").write_text("blocker: 1\napp: org.example.other\nextends: [it's-not-there]\n")
    policy_render._cache.update(sig=None, store=None)
    _show(page, _app())
    assert not re.search(r"&\w+;|&#", _shown(page.perm_policy_lbl))


def test_other_pages(qt):
    from blocker.ui.radar_page import NetworkRadarPage

    radar = NetworkRadarPage()
    app = _app(running_pids=[(1, "tom")])
    app.net_report.signals = ["socket"]
    radar.set_data([app], [])
    radar.table.selectRow(0)
    _check(radar)


def test_a_failed_review_says_why_in_words(qt, tmp_path):
    from blocker import review
    from blocker.ui.review_page import ReviewPage
    from blocker.ui.widgets import BannerBox

    page = ReviewPage(ChangeQueue())
    page.set_cards(app_and_facts(APP, tmp_path)[1], [])
    why = ["Kate: it can't be changed", "Give Kate a sandbox: it's <locked> & can't be changed"]
    page._outcome = review.Outcome(False, failed=why)
    page._show_done()
    assert [_shown(b.label) for b in page.findChildren(BannerBox)] == why
