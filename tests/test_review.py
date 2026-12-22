"""The Review flow: what is worth deciding on, the protection level, and doing what was accepted."""

import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from blocker import plan as planning
from blocker import policy, review, settings, suggestions
from blocker.backends import apparmor, bwrap, desktop_apps
from blocker.backends import launcher_exec as le
from blocker.backends.history_db import HistoryDB
from blocker.backends.polkit import ChangeQueue
from blocker.backends.privileged_client import HelperResult
from blocker.backends.risk import assess
from blocker.backends.unused_apps import PackageMeta, UnusedGroup, UnusedReport
from blocker.models import DesktopApp, PrivilegedAction

NOW = time.time()
DAY = 86400


def _app(app_id: str, tmp_path, **kw) -> DesktopApp:
    name = app_id.rsplit(".", 1)[-1]
    path = tmp_path / "system" / f"{app_id}.desktop"
    path.parent.mkdir(exist_ok=True)
    path.write_text(f"[Desktop Entry]\nType=Application\nName={name.title()}\nExec={name} %U\n")
    kw.setdefault("exec_line", f"{name} %U")
    return DesktopApp(
        app_id, path.name, str(path), name.title(), binary_name=name, binary_path=f"/usr/bin/{name}", **kw
    )


def _group(app: DesktopApp, days: float | None, size: int = 0, manager: str = "pacman") -> UnusedGroup:
    command = f"flatpak uninstall {app.binary_name}" if manager == "flatpak" else ""
    pkg = PackageMeta(app.binary_name, manager, installed_size_bytes=size, uninstall_override=command)
    seen = 0.0 if days is None else NOW - days * DAY
    return UnusedGroup(app.app_id, app.name, [app], pkg, assess(app, "None"), last_seen=seen)


def _facts(apps, groups=(), labels=None, **kw) -> review.Facts:
    labels = labels or {a.app_id: "None" for a in apps}
    return review.Facts(
        apps=apps,
        profiles=kw.pop("profiles", {}),
        labels=labels,
        risks={a.app_id: assess(a, labels[a.app_id]) for a in apps},
        report=UnusedReport(groups=list(groups), watched_since=NOW - 60 * DAY),
        **kw,
    )


@pytest.fixture
def menu(tmp_path, monkeypatch):
    monkeypatch.setattr(desktop_apps, "SYSTEM_APPS_DIRS", (tmp_path / "system",))
    monkeypatch.setattr(bwrap, "_refresh_desktop_db", lambda: None)
    return bwrap.USER_APPS_DIR


def _kinds(cards):
    return [c.kind for c in cards]


def test_each_thing_gets_the_card_that_helps_most(tmp_path):
    kate, old, plain = (_app(i, tmp_path) for i in ("org.kde.kate", "org.kde.okular", "org.example.plain"))
    facts = _facts([kate, old, plain], [_group(kate, 1), _group(old, 200, 5 << 20), _group(plain, 2)])
    cards = {c.kind: c for c in review.cards(facts, NOW)}
    assert set(cards) == {"sandbox", "remove"}
    sandbox = cards["sandbox"]
    assert sandbox.app_id == "org.kde.kate"  # the one nobody opens is better removed than sandboxed
    assert any(tone == "limits" and "Camera" in text for tone, text in sandbox.changes)
    assert "bwrap" in sandbox.diff
    assert [i.title for i in cards["remove"].items] == ["Okular"]
    assert not cards["remove"].chosen  # nothing is ever ticked for removal in advance


def test_relaxed_or_strict(tmp_path, menu, helper, monkeypatch):
    from blocker.backends import drives, seed_home

    monkeypatch.setattr(drives, "find", lambda: [Path("/media"), Path("/mnt")])
    mpv, kcalc = _app("mpv", tmp_path), _app("org.kde.kcalc", tmp_path)
    facts = _facts([mpv, kcalc], [_group(mpv, 1), _group(kcalc, 1)])
    cards = {c.app_id: c for c in review.cards(facts, NOW)}
    assert [lvl.name for lvl in cards["org.kde.kcalc"].levels] == ["Relaxed"]  # it opens no files: no choice
    card = cards["mpv"]
    keeps = [text for tone, text in card.changes if tone == "keeps"]
    limits = [text for tone, text in card.changes if tone == "limits"]
    # Reading is access: it stands with what the app can use, drives included
    assert "All your files, but only to read them" in keeps and "Other drives, only to read (/media, /mnt)" in keeps
    assert any("hidden folders" in x for x in limits) and not any("home" in x.lower() for x in limits)

    card.pick(1)
    assert ("limits", "Other drives (/media, /mnt)") in card.changes
    assert ("limits", "Everything else in your home folder") in card.changes and card.summary.endswith("(Strict)")
    settings_dir = Path.home() / ".config/mpv"
    settings_dir.mkdir(parents=True, exist_ok=True)
    (settings_dir / "mpv.conf").write_text("volume=50\n")
    assert review.apply([card], facts, ChangeQueue(HistoryDB())).ok
    assert "strict-files" in (policy.user_policy_dir() / "mpv.yaml").read_text()
    assert (seed_home.sandbox_home("mpv") / ".config/mpv/mpv.conf").read_text() == "volume=50\n"


def test_never_opened_means_nothing_until_blocker_watched_a_while(tmp_path):
    app = _app("org.example.new", tmp_path)
    facts = _facts([app], [_group(app, None)])
    assert _kinds(review.cards(facts, NOW)) == ["remove"]
    facts.report.watched_since = NOW - 3 * DAY
    assert review.cards(facts, NOW) == []


def test_the_level_is_what_holds_and_goes_up_with_what_you_accept(tmp_path):
    a, b = _app("org.kde.kate", tmp_path), _app("org.example.b", tmp_path)
    used = [_group(a, 1), _group(b, 1)]
    assert review.level(_facts([a, b], used)) == 0
    assert review.level(_facts([a, b], used, {a.app_id: "Sandboxed", b.app_id: "Sandbox + kernel"})) == 90
    assert review.level(_facts([a, b], used, {a.app_id: "⚠ Outside", b.app_id: "None"})) == 0

    facts = _facts([a, b], used)
    (card,) = review.cards(facts, NOW)
    assert review.level(facts, [card]) == 40
    assert review.level(facts) == 0  # looking ahead changes nothing
    assert (review.rank(0), review.rank(40), review.rank(100)) == ("Open", "Solid", "Fortress")

    a.is_bwrap_overridden = True
    facts = _facts([a, b], [_group(a, 1), _group(b, 200)], {a.app_id: "Sandboxed", b.app_id: "None"})
    before = review.level(facts)
    (card,) = review.cards(facts, NOW)
    assert review.level(facts, [card]) == before  # nothing ticked yet
    card.items[0].on = True
    assert review.level(facts, [card]) == 80 > before


def test_putting_a_card_away(tmp_path):
    app, old = _app("org.kde.kate", tmp_path), _app("org.example.old", tmp_path)
    facts = _facts([app, old], [_group(app, 1), _group(old, 200)])
    sandbox, remove = review.cards(facts, NOW)
    review.skip(sandbox, NOW)
    assert _kinds(review.cards(facts, NOW)) == ["remove"]
    assert _kinds(review.cards(facts, NOW + 8 * DAY)) == ["sandbox", "remove"]  # asks again in a week
    review.never(sandbox)
    assert _kinds(review.cards(facts, NOW + 8 * DAY)) == ["remove"]
    review.never(remove)
    assert settings.get("unused_ignored_keys", None) or any("old" in str(v) for v in settings.load().values())
    review.bring_back()
    assert "sandbox" in _kinds(review.cards(facts, NOW))


@pytest.fixture
def helper(monkeypatch):
    from blocker.backends import polkit

    asked, answers = [], []

    def run(payload, *, timeout=180):
        asked.append(payload["actions"])
        return answers.pop(0) if answers else HelperResult(True, "ok", txid="t1")

    monkeypatch.setattr(polkit, "run_helper", run)
    return asked, answers


def test_accepting_a_sandbox_does_it_and_can_be_undone(tmp_path, menu, helper):
    app = _app("org.kde.kate", tmp_path)
    facts = _facts([app], [_group(app, 1)])
    (card,) = review.cards(facts, NOW)
    db = HistoryDB()
    out = review.apply([card], facts, ChangeQueue(db))
    assert out.ok and out.done == ["Give Kate a sandbox"]
    entry = menu / "org.kde.kate.desktop"
    assert le.is_wrapped(entry.read_text())
    text = (policy.user_policy_dir() / "org.kde.kate.yaml").read_text()
    assert "every-launch" in text and "extends" in text
    assert not helper[0]  # no password for your own files

    for change in out.changes:
        ok, message = db.revert_change(change)
        assert ok, message
    assert not entry.exists()


def _enforce(name: str) -> review.Card:
    prof = SimpleNamespace(filename=name, profile_name=name, managed_overrides=None)
    return review.Card("enforce", f"enforce:{name}", name, "", items=[review.Item(name, "", True, (prof, []))])


def test_one_password_and_one_list_of_modes(tmp_path, monkeypatch, menu, helper):
    """Two profiles change mode together: neither may drop the other from Blocker's list of modes."""
    flags = tmp_path / "99-blocker.conf"
    monkeypatch.setattr(review, "AA_INSTALL_FLAGS_FILE", flags)

    def actions(prof, _ov, mode, _tag):
        new = apparmor.update_blocker_flags_conf_text("", prof.filename, mode)
        return [
            PrivilegedAction("write_file", f"set {prof.filename}", f"/etc/apparmor.d/{prof.filename}", new_content="x"),
            PrivilegedAction("write_file", "flags", str(flags), new_content=new),
            PrivilegedAction("reload_apparmor", "load", f"/etc/apparmor.d/{prof.filename}"),
        ]

    monkeypatch.setattr(review.suggestion_apply, "profile_actions", actions)
    cards = [_enforce("foo"), _enforce("bar")]
    assert all(c.needs_password for c in cards)
    out = review.apply(cards, _facts([_app("org.example.a", tmp_path)]), ChangeQueue(HistoryDB()))
    assert out.ok
    (sent,) = helper[0]
    (written,) = [a for a in sent if a["target_path"] == str(flags)]
    assert "foo" in written["new_content"] and "bar" in written["new_content"]


def test_a_cancelled_password_stops_only_what_needed_it(tmp_path, monkeypatch, menu, helper):
    app = _app("org.kde.kate", tmp_path)
    facts = _facts([app], [_group(app, 1)])
    (sandbox,) = review.cards(facts, NOW)
    action = PrivilegedAction("reload_apparmor", "load foo", "/etc/apparmor.d/foo")
    monkeypatch.setattr(review.suggestion_apply, "profile_actions", lambda *a: [action])
    helper[1].append(HelperResult(False, "Authentication was dismissed.", cancelled=True))
    out = review.apply([_enforce("foo"), sandbox], facts, ChangeQueue(HistoryDB()))
    assert not out.ok and out.done == ["Give Kate a sandbox"]
    assert len(out.failed) == 1 and "dismissed" in out.failed[0]


def test_things_that_drifted_come_first_and_go_back(tmp_path, menu, helper):
    app = _app("org.kde.kate", tmp_path)
    item = planning.PlanItem("launcher", app.app_id, "Sandbox Kate's launcher", "its policy says so", op="install")
    facts = _facts([app], [_group(app, 1)], plan=planning.Plan(items=[item]))
    card = review.cards(facts, NOW)[0]
    assert card.kind == "plan" and card.chosen
    assert review.apply([card], facts, ChangeQueue(HistoryDB())).ok
    assert le.is_wrapped((menu / "org.kde.kate.desktop").read_text())


def test_an_ai_suggestion_is_a_card_of_its_own_with_its_diff(tmp_path, menu):
    app, other = _app("org.example.a", tmp_path), _app("org.example.b", tmp_path)
    facts = _facts([app, other], [_group(app, 1), _group(other, 1)])
    for target in (app, app, other):
        sug = suggestions.create_suggestion(
            target.app_id, "It never uses the camera", bwrap={"share_net": False, "x11": True}
        )
        suggestions.save_suggestion(sug)
    assert review.cards(facts, NOW) == []  # MCP is off: suggestions stay out of sight
    suggestions.set_mcp_enabled(True)
    cards = review.cards(facts, NOW)
    assert _kinds(cards) == ["ai", "ai"]  # one for each app at a time
    card = next(c for c in cards if c.app_id == app.app_id)
    assert card.diff and any(tone == "loosens" for tone, _ in card.changes)
    review.never(card)
    status = {s.id: s.status for s in suggestions.list_suggestions()}
    assert status[card.data[0].id] == "dismissed"


def test_removal_is_one_command_for_each_package_manager(tmp_path):
    apps = [_app(f"org.example.a{i}", tmp_path) for i in range(3)]
    groups = [_group(apps[0], 200), _group(apps[1], 200), _group(apps[2], 200, manager="flatpak")]
    card = review.Card("remove", "remove", "", "", items=[review.Item(g.title, "", True, g) for g in groups])
    pacman, flatpak = review.commands([card])
    assert pacman.endswith(" a0 a1") and "pacman" in pacman
    assert flatpak.startswith("flatpak uninstall") and flatpak.endswith("a2")
    card.items[1].on = False
    assert "a1" not in " ".join(review.commands([card]))


def test_trying_a_sandbox_saves_nothing(tmp_path, monkeypatch):
    from blocker import bwrap_runner
    from blocker.models import BwrapProfile

    ran = []
    monkeypatch.setattr(bwrap_runner, "run_sandboxed", lambda profile, extra: (ran.append((profile, extra)), 3)[1])
    monkeypatch.setattr(bwrap_runner, "HistoryDB", lambda: pytest.fail("a try is not an incident"))
    seen = {}

    class Popen:
        def __init__(self, cmd, **_kw):
            seen["cmd"] = cmd

    monkeypatch.setattr(bwrap.subprocess, "Popen", Popen)
    bwrap.launch_in_bwrap(BwrapProfile("org.example.a", exec_cmd="a", camera=False), once=True)
    args = seen["cmd"][seen["cmd"].index("--once") :]
    path = args[1]
    assert os.stat(path).st_mode & 0o077 == 0 and json.loads(Path(path).read_text())["app_id"] == "org.example.a"
    assert bwrap_runner.main(args) == 3
    assert ran[0][0].exec_cmd == "a" and not ran[0][0].camera
    assert not os.path.exists(path) and not bwrap.CONFIG_DIR.exists()


# --- the page ---


@pytest.fixture
def page(tmp_path, menu, helper):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from blocker.ui.review_page import ReviewPage

    widgets.QApplication.instance() or widgets.QApplication([])
    view = ReviewPage(ChangeQueue(HistoryDB()))
    kate, old = _app("org.kde.kate", tmp_path), _app("org.example.old", tmp_path)
    view.facts = _facts([kate, old], [_group(kate, 1), _group(old, 200)])
    view.set_cards(view.facts, review.cards(view.facts, NOW))
    yield view
    view.deleteLater()


def test_a_round_from_start_to_undo(page, menu):
    entry = menu / "org.kde.kate.desktop"
    assert page.stack.currentIndex() == page.INTRO and "Welcome" in page.intro_title.text()
    page.start_btn.click()
    assert page.stack.currentIndex() == page.CARD and page.view.title.text() == "Give Kate a sandbox"
    page.accept_btn.click()
    assert page.view.card.kind == "remove" and not page.accept_btn.isEnabled()  # nothing ticked yet
    page.view.card.items[0].on = True
    page.view.itemsChanged.emit()
    page.accept_btn.click()
    assert page.stack.currentIndex() == page.LIST and page.apply_btn.text() == "Apply 1 Change"
    assert not entry.exists()  # nothing happened so far

    asked = []
    page.refreshRequested.connect(lambda: asked.append(1))
    page.apply_btn.click()
    assert le.is_wrapped(entry.read_text()) and asked == [1]
    assert page.stack.currentIndex() == page.DONE and not page.again_btn.isEnabled()  # until the system was read again
    page.facts.labels["org.kde.kate"] = "Sandboxed"
    page.set_cards(page.facts, [])
    assert "Protection level 0 →" in page.done_title.text()
    assert page.again_btn.text() == "Close"

    page.undo_btn.click()
    assert not entry.exists() and not page.undo_btn.isVisibleTo(page)


def test_picking_a_level_changes_the_card(page, tmp_path):
    from PySide6.QtWidgets import QApplication, QRadioButton

    page.start_btn.click()
    card = page.view.card
    relaxed, strict = page.view.findChildren(QRadioButton)
    assert relaxed.isChecked() and not card.levels[card.level].strict
    strict.click()
    QApplication.processEvents()
    assert card.level == 1 and page.view.card.changes == card.levels[1].changes
    page.accept_btn.click()
    page.later_btn.click()
    page.apply_btn.click()
    assert "strict-files" in (policy.user_policy_dir() / "org.kde.kate.yaml").read_text()


def test_a_refresh_never_pulls_the_card_away(page):
    page.start_btn.click()
    page.set_cards(page.facts, [])
    assert page.view.title.text() == "Give Kate a sandbox"
    page.later_btn.click()
    page.never_btn.click()
    assert page.list_title.text() == "Nothing accepted this time" and page.apply_btn.text() == "Finish"
    page._back()
    assert page.view.card.kind == "remove"


def test_removing_happens_in_a_terminal_outside_blockers_confinement(monkeypatch):
    pytest.importorskip("PySide6.QtWidgets")
    from blocker.ui import review_page

    monkeypatch.setattr(
        review_page.shutil, "which", lambda n: f"/usr/bin/{n}" if n in ("konsole", "systemd-run") else None
    )
    argv = review_page.terminal_argv(["sudo pacman -Rns foo", "flatpak uninstall bar"])
    assert argv[:2] == ["systemd-run", "--user"] and "konsole" in argv
    assert "sudo pacman -Rns foo && flatpak uninstall bar; " in argv[-1]
    monkeypatch.setattr(review_page.shutil, "which", lambda n: None)
    assert review_page.terminal_argv(["x"]) == []
