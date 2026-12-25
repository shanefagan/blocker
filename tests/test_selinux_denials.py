"""What SELinux's log says about the limits of an app, and what comes of it: words, cards, changes."""

import os
import re
import time

import pytest

from blocker import cli, exits, policy, policy_render, review
from blocker.backends import bwrap, selinux, selinux_log
from blocker.backends.history_db import HistoryDB
from blocker.helper import selinux_module as sm
from blocker.models import BwrapProfile, DesktopApp
from blocker.permission_edit import allow
from blocker.permissions import LAUNCH_NONE, launch_summary, permission_rows

APP, KATE = "org.kde.kate", "/usr/bin/kate"
NAME = sm.module_name(KATE)
DOMAIN = f"{NAME}_t"
DAY = 86400.0


def _line(kind, target, perms="open", *, ago=60.0, permissive=0, source=DOMAIN, by="audit[7]: AVC "):
    return (
        f"{time.time() - ago:.6f} host {by}avc:  denied  {{ {perms} }} for  pid=7 comm=\"kate\" "
        f"scontext=unconfined_u:unconfined_r:{source}:s0-s0:c0.c1023 tcontext=u:object_r:{target}:s0 "
        f"tclass={kind} permissive={permissive}"
    )  # fmt: skip


CAMERA = _line("chr_file", "v4l_device_t", "read write")
ONLINE = _line("tcp_socket", DOMAIN, "create")
GAP = _line("dbus", "system_dbusd_t", "send_msg")


@pytest.fixture
def log(tmp_path, monkeypatch):
    """The lines in the journal, and what the kernel denies: (source type, target type, class)."""
    monkeypatch.setattr(sm, "STORE", tmp_path / "selinux")
    monkeypatch.setattr(sm, "program_problem", lambda path: "")
    sm.STORE.mkdir()
    state = sm.STORE / f"{NAME}.json"
    state.write_text("{}")
    os.utime(state, (time.time() - 30 * DAY,) * 2)
    denied = {(DOMAIN, "system_dbusd_t", "dbus"), *((x, "shadow_t", "file") for x in (DOMAIN, "unconfined_t"))}
    monkeypatch.setattr(selinux, "own_context", lambda: ["u", "r", "unconfined_t", "s0"])
    monkeypatch.setattr(selinux, "domain", lambda name: f"u:r:{name}_t:s0")
    monkeypatch.setattr(
        selinux,
        "allowed",
        lambda src, dst, cls, perm: ((src.split(":")[2], dst.split(":")[2], cls) not in denied, False),
    )
    lines: list[str] = []
    monkeypatch.setattr(selinux_log, "_read", lambda domain, days: [x for x in lines if re.search(f":{domain}:", x)])
    return lines


def _app(limits=("camera", "network"), **kw):
    layer = selinux.SelinuxConfinement([KATE], limits=list(limits), log_only=kw.pop("log_only", False))
    kw.setdefault("running_pids", [(1, "kate")])
    return DesktopApp(APP, "k.desktop", "", "Kate", binary_name="kate", binary_path=KATE, selinux=layer, **kw)


def _look(app):
    selinux_log.look([app])
    return app.selinux.found


# --- reading ------------------------------------------------------------------
def test_every_rule_belongs_to_the_limit_it_is_from():
    """What the domain's rules deny is what the log's denials are sorted by: neither may drift."""
    for limit, rules in sm.LIMITS.items():
        for rule in rules:
            target, kind, perms = re.fullmatch(r"(\w+) \((\w+) \(([\w ]+)\)\)", rule).groups()
            hit = selinux_log.Denial(perms, kind, DOMAIN if target == "self" else target, "", False)
            assert selinux_log.limit_of(hit, DOMAIN) == limit, rule


def test_denials_are_limits_at_work_or_a_gap_or_nothing_new(log):
    log += [CAMERA, CAMERA, ONLINE, GAP]
    log.append(_line("file", "shadow_t"))  # nobody may
    log.append(_line("process", "unconfined_t", "ptrace"))  # never meant to
    log.append(_line("chr_file", "usb_device_t"))  # not a limit of this app
    log.append(_line("chr_file", "v4l_device_t", ago=31 * DAY))  # before its limits were as they are
    log.append(_line("chr_file", "v4l_device_t", source="blocker_other_12345678_t"))
    found = _look(_app())
    assert {k: v.count for k, v in found.tried.items()} == {"camera": 2, "network": 1}
    assert [(d.kind, d.target_type) for d in found.amiss] == [("dbus", "system_dbusd_t")]


def test_the_log_is_only_read_where_there_are_limits(monkeypatch):
    monkeypatch.setattr(selinux_log, "_read", lambda *a: pytest.fail("read"))
    none = _app(limits=())
    selinux_log.look([none, DesktopApp("x", "", "", "X")])
    assert none.selinux.found is None


def test_a_log_that_cannot_be_read(monkeypatch):
    def refuse(*_a):
        raise PermissionError("only an administrator's account can read the system's journal")

    monkeypatch.setattr(selinux_log, "_read", refuse)
    app = _app()
    assert "administrator" in _look(app).unreadable
    assert "can't be said: only an administrator's" in cli._selinux_found(app)[1]


def test_the_same_denial_in_two_places_counts_once(monkeypatch, tmp_path):
    """auditd's message and the kernel's own can both be in the journal."""
    kernel = _line("chr_file", "v4l_device_t", by="kernel: audit: type=1400 audit(1.0:5): ")
    calls = []

    def run(argv, **_kw):
        calls.append(argv)
        return type("Done", (), {"stdout": "\n".join(out)})()

    monkeypatch.setattr(selinux_log.shutil, "which", lambda *a: "/usr/bin/journalctl")
    monkeypatch.setattr(selinux_log, "_readable", lambda: True)
    monkeypatch.setattr(selinux_log.subprocess, "run", run)
    out = [CAMERA, kernel]
    assert selinux_log.denials(DOMAIN)[0].count == 1
    out = [kernel]
    assert selinux_log.denials(DOMAIN)[0].count == 1
    assert calls[0][-3:] == ["_AUDIT_TYPE=1400", "+", "_TRANSPORT=kernel"]


# --- words --------------------------------------------------------------------
def test_a_permission_says_that_it_was_tried(log):
    log += [CAMERA, CAMERA, GAP]
    app = _app()
    _look(app)
    rows = {r.key: r for r in permission_rows(BwrapProfile(app_id=APP), LAUNCH_NONE, app.selinux, app)}
    assert re.fullmatch(r"the app tried 2 times, last (today at \d\d:\d\d|yesterday)", rows["camera"].note)
    assert "tried" not in rows["network"].note
    assert "no limit here is about" in launch_summary("Kate", LAUNCH_NONE, app.selinux)
    app.selinux.log_only = True
    rows = {r.key: r for r in permission_rows(BwrapProfile(app_id=APP), LAUNCH_NONE, app.selinux, app)}
    assert rows["camera"].note.startswith("SELinux would have blocked it 2 times")
    assert "no limit here" not in launch_summary("Kate", LAUNCH_NONE, app.selinux)


def test_the_command_says_what_to_do(log, monkeypatch, capsys):
    app = _app(limits=("camera", "keys", "network"))
    monkeypatch.setattr(selinux, "usable", lambda: True)
    monkeypatch.setattr(selinux, "enforcing", lambda: True)
    monkeypatch.setattr(cli, "_discover", lambda: ([app], {}))
    assert cli.main(["selinux", APP]) == exits.OK
    out = capsys.readouterr().out
    assert "It tried nothing that these limits block" in out and "doesn't log when keys are read" in out
    log += [CAMERA, GAP]
    assert cli.main(["selinux", APP]) == exits.OK
    out = capsys.readouterr().out
    assert re.search(r"^  camera +1 time, last ", out, re.M)
    assert f"  blockerctl selinux {APP} enforce keys network\n" in out
    assert "send_msg dbus system_dbusd_t" in out and f"only log: blockerctl selinux {APP} log" in out
    assert cli.main(["selinux"]) == exits.OK
    assert "it tried to use: camera" in capsys.readouterr().out
    app.selinux.limits = ["camera"]
    assert cli.main(["selinux", APP]) == exits.OK
    assert f"To let it:\n  blockerctl selinux {APP} off\n" in capsys.readouterr().out


# --- cards --------------------------------------------------------------------
def _cards(app, **kw):
    selinux_log.look([app])
    report = type(
        "Report", (), {"groups": [], "watched_since": None, "unused": lambda *a: [], "cleanup": lambda *a: []}
    )()
    facts = review.Facts([app], {}, {APP: "Kernel limits"}, {}, report, bwrap_ok=False, **kw)  # type: ignore[arg-type]
    return review.cards(facts), facts


def test_a_limit_that_was_hit_can_be_lifted_alone(log):
    log += [CAMERA, ONLINE]
    app = _app()
    (card,), _ = _cards(app)
    assert (card.kind, card.title) == ("kept", "Kate tried to use what SELinux keeps from it")
    assert not card.ready and [i.data for i in card.items] == ["camera", "network"]  # the user ticks, nobody else
    card.items[0].on = True
    assert card.ready and card.needs_password and card.summary == "Let Kate have Camera"
    (act,) = review.root_actions([card])
    assert (act.kind, act.target_path, act.argv) == ("selinux_confine", KATE, ["enforce", "network"])
    card.items[1].on = True
    assert review.root_actions([card])[0].argv == ["off"]
    review.never(card)
    assert _cards(app)[0] == []
    log.append(_line("chr_file", "usb_device_t"))
    app.selinux.limits.append("usb")
    assert len(_cards(app)[0]) == 1  # another limit is another question


def test_one_limit_is_said_in_its_own_words(log):
    log.append(ONLINE)
    assert _cards(_app())[0][0].title == "Kate tried to go online"


def test_a_gap_in_the_domain_comes_first(log):
    log += [CAMERA, GAP]
    (card,), _ = _cards(_app())
    assert card.title == "SELinux denies Kate more than you chose" and card.ready
    assert "send_msg dbus system_dbusd_t" in card.why and "typepermissive" in card.diff
    assert review.root_actions([card])[0].argv == ["log", "camera", "network"]
    assert card.summary == "Let SELinux only log for Kate"


def test_limits_that_only_log_are_held_after_a_quiet_week(log):
    app = _app(log_only=True)
    (card,), _ = _cards(app)
    assert (card.kind, card.items) == ("hold", []) and "none of them in the last week" in card.why[0]
    assert card.confines == {APP: "Kernel limits"}
    assert review.root_actions([card])[0].argv == ["enforce", "camera", "network"]
    log.append(_line("chr_file", "v4l_device_t", permissive=1))
    (card,), _ = _cards(app)
    assert [(i.data, i.on) for i in card.items] == [("camera", True)]  # what it uses, it may keep
    assert card.summary == "Hold SELinux's limits on Kate, but let it have Camera"
    assert review.root_actions([card])[0].argv == ["enforce", "network"]
    card.items[0].on = False
    assert card.ready and review.root_actions([card])[0].argv == ["enforce", "camera", "network"]
    log.append(GAP)
    assert _cards(app)[0] == []  # something would break
    log.pop()
    app.running_pids = []
    assert _cards(app)[0] == []  # nobody used it: that says nothing
    app.running_pids = [(1, "kate")]
    os.utime(sm.STORE / f"{NAME}.json")
    assert _cards(app)[0] == []  # a week, first


def test_what_an_administrator_wants_is_not_offered(log, monkeypatch):
    log += [CAMERA, ONLINE]
    monkeypatch.setattr(policy_render, "locked_rows", lambda res: {"camera": "/etc/blocker/policy.d/x.yaml:3"})
    (card,), _ = _cards(_app())
    assert [i.data for i in card.items] == ["network"]


def test_the_plan_goes_first(log):
    log.append(CAMERA)
    from blocker.plan import Plan, PlanItem

    cards, _ = _cards(_app(), plan=Plan([PlanItem("kernel", KATE, "x", "y")]))
    assert [c.kind for c in cards] == ["plan"]


# --- doing it -----------------------------------------------------------------
def test_allowed_means_everywhere(monkeypatch):
    """Otherwise its sandbox would still block it, and the next plan would bring the kernel's limit back."""
    monkeypatch.delenv("BLOCKER_NO_POLICY", raising=False)
    folder = policy.user_policy_dir()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{APP}.yaml").write_text(
        f"blocker: 1\napp: {APP}\nsandbox: every-launch\npermissions: {{network: block, camera: block}}\n"
        "enforce: [launcher, kernel]\n"
    )
    policy_render._cache.update(sig=None, store=None)
    app = _app(has_saved_bwrap=True, is_bwrap_overridden=True)
    db = HistoryDB()
    allow(app, ["camera"], db)
    profile = bwrap.load_bwrap_profile(app)
    assert profile.camera and not profile.share_net
    res = policy_render.resolve(APP, "kate")
    assert (res.settings["camera"].value, res.settings["network"].value) == ("allow", "block")
    from blocker.plan import _kernel_asks

    assert [x.split(":")[0] for x in _kernel_asks(res)] == ["network"]
    assert db.list_changes()[0].title == "Changed permissions of Kate"


def test_an_app_without_a_sandbox_does_not_get_one():
    allow(_app(), ["camera"])
    assert not bwrap.profile_path_for(APP).exists()


def test_a_review_changes_the_kernel_and_the_policy(log, monkeypatch):
    log.append(ONLINE)
    app = _app()
    (card,), facts = _cards(app)
    card.items[0].on = True
    asked, allowed = [], []

    class Queue:
        db = HistoryDB()
        last_result = None

        def execute_pkexec_actions(self, actions):
            asked.extend(actions)
            return True, "", [], []

    monkeypatch.setattr(review.permission_edit, "allow", lambda app, rows, db: allowed.append((app.app_id, rows)))
    out = review.apply([card], facts, Queue())  # type: ignore[arg-type]
    assert out.ok and [a.argv for a in asked] == [["enforce", "camera"]] and allowed == [(APP, ["network"])]
    assert "Kate" in out.notes[-1]  # it runs: the change counts from its next start


# --- the page -----------------------------------------------------------------
def test_the_page_shows_and_accepts_it(log, qt, monkeypatch):
    from blocker.backends.polkit import ChangeQueue
    from blocker.ui.review_page import ReviewPage

    log.append(_line("chr_file", "v4l_device_t", permissive=1))
    cards, facts = _cards(_app(log_only=True))
    page = ReviewPage(ChangeQueue())
    page.set_cards(facts, cards)
    page.start_btn.click()
    assert page.accept_btn.text() == "Hold Them (A)" and page.accept_btn.isEnabled()
    cards[0].items[0].on = False
    page._items_changed()
    assert page.accept_btn.isEnabled()
