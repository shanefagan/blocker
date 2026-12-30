"""Blocker's rollup of AppArmor's log: incremental reads, rotation, loss, and what it answers."""

from __future__ import annotations

import os
import time

import pytest

from blocker import settings
from blocker.backends import audit_log, enforce_advisor, log_digest, log_tuner, polkit

NOW = time.time()


def _avc(ts: float, serial: int, verdict: str, profile: str, name: str, mask: str = "r") -> str:
    return (
        f'type=AVC msg=audit({ts:.3f}:{serial}): apparmor="{verdict}" operation="open" class="file" '
        f'profile="{profile}" name="{name}" pid=4242 comm="x" requested_mask="{mask}" denied_mask="{mask}" '
        'fsuid=1000 ouid=0\x1d FSUID="shane" OUID="root"'
    )


def _start(ts: float, serial: int) -> str:
    return f"type=DAEMON_START msg=audit({ts:.3f}:{serial}): op=start ver=4.2.2 format=enriched res=success"


@pytest.fixture
def audit_dir(tmp_path, monkeypatch):
    d = tmp_path / "var-log-audit"  # where conftest points audit_log.AUDIT_DIR
    d.mkdir()
    monkeypatch.setattr(audit_log, "auditd_running", lambda: True)
    return d


def _update():
    log_digest._cache.clear()
    audit_log._cache.clear()
    return log_digest.update(force=True)


def _rotate(d, content: str) -> None:
    """auditd's rotation: shift numbered files up, current -> .1, new current file."""
    for n in sorted((int(p.name.rsplit(".", 1)[1]) for p in d.glob("audit.log.*")), reverse=True):
        (d / f"audit.log.{n}").rename(d / f"audit.log.{n + 1}")
    (d / "audit.log").rename(d / "audit.log.1")
    (d / "audit.log").write_text(content)


def test_reads_only_whats_new_and_follows_rotation(audit_dir, monkeypatch):
    # Pin clock to local noon so -3600..-100 never straddle midnight.
    lt = time.localtime(NOW)
    mid = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 12, 0, 0, 0, 0, lt.tm_isdst))
    monkeypatch.setattr(log_digest.time, "time", lambda: mid)

    log = audit_dir / "audit.log"
    log.write_text(_start(mid - 3600, 1) + "\n" + _avc(mid - 3000, 2, "ALLOWED", "ghostty", "/etc/a") + "\n")
    d = _update()
    assert d.days[log_digest._day(mid - 3000)]["ghostty"]["allowed"] == 1
    assert d.watched_since(mid) == pytest.approx(mid - 3600, abs=1)

    reads: list[int] = []
    real_open = type(log).open

    def counting_open(self, *a, **k):
        if self.name.startswith("audit.log"):
            reads.append(1)
        return real_open(self, *a, **k)

    monkeypatch.setattr(type(log), "open", counting_open)
    with log.open("a") as fh:
        fh.write(_avc(mid - 2000, 3, "DENIED", "ghostty", "/etc/b") + "\n")
        fh.write('type=AVC msg=audit(1.0:4): apparmor="DENIED" profile="half')  # mid-write: no newline yet
    d = _update()
    rec = d.days[log_digest._day(mid - 2000)]["ghostty"]
    assert (rec["allowed"], rec["denied"]) == (1, 1)

    _rotate(audit_dir, _avc(mid - 100, 5, "ALLOWED", "brave", "/etc/os-release") + "\n")
    d = _update()
    assert d.days[log_digest._day(mid - 100)]["brave"]["allowed"] == 1
    assert d.days[log_digest._day(mid - 2000)]["ghostty"]["denied"] == 1  # the renamed file wasn't re-read
    assert d.recent_loss(mid - 86400) is None


def test_log_deleted_before_it_was_read_is_a_loss(audit_dir):
    now = time.time()  # not NOW: a slow run could get here after the first new line's time
    (audit_dir / "audit.log").write_text(_start(now - 7200, 1) + "\n")
    _update()
    # auditd rotates past everything Blocker had read: the oldest file left starts after the last read
    for f in audit_dir.iterdir():
        f.unlink()
    (audit_dir / "audit.log.1").write_text(_avc(now + 10, 9, "ALLOWED", "ghostty", "/etc/c") + "\n")
    (audit_dir / "audit.log").write_text(_avc(now + 20, 10, "ALLOWED", "ghostty", "/etc/d") + "\n")
    d = _update()
    loss = d.recent_loss(now - 86400)
    assert loss is not None and loss[1] == pytest.approx(now + 10, abs=1)
    assert d.watched_since(now + 30) == pytest.approx(now + 10, abs=1)  # the watch restarts after the gap


def test_blind_log_is_never_counted_as_watched(audit_dir):
    (audit_dir / "audit.log").write_text(_avc(NOW - 60, 1, "ALLOWED", "ghostty", "/etc/a") + "\n")
    (audit_dir / "audit.log").chmod(0)
    if os.geteuid() == 0:
        pytest.skip("root reads everything")
    d = _update()
    assert d.watched_since() is None and not d.days


def test_journal_only_systems_and_duplicates(monkeypatch, audit_dir):
    monkeypatch.setattr(audit_log, "auditd_running", lambda: False)
    line = f'{NOW - 60:.6f} host kernel: audit: type=1400 audit({NOW - 60:.3f}:7): apparmor="DENIED" profile="mpv" name="/etc/x" requested_mask="r" denied_mask="r"'
    monkeypatch.setattr(log_digest, "_read_journal", lambda digest, days: [line, line])
    d = _update()
    assert d.days[log_digest._day(NOW - 60)]["mpv"]["denied"] == 1
    assert d.watched_since() is not None  # the journal keeps everything
    d = _update()  # the same message again (e.g. cursor lost) is not counted twice
    assert d.days[log_digest._day(NOW - 60)]["mpv"]["denied"] == 1


def test_complaints_and_suggestions_come_from_the_summary(audit_dir):
    (audit_dir / "audit.log").write_text(
        "\n".join(
            [
                _start(NOW - 3 * 86400, 1),
                _avc(NOW - 2 * 86400, 2, "ALLOWED", "ghostty", "/usr/share/cachyos/a"),
                _avc(NOW - 86400, 3, "DENIED", "dolphin", "/home/x/tmp/arch-src/", "r"),
                _avc(NOW - 3600, 4, "DENIED", "dolphin", "/home/x/tmp/arch-src/", "r"),
            ]
        )
        + "\n"
    )
    act = enforce_advisor.scan_complain_activity(7)
    assert act["ghostty"].complaint_count == 1 and "open" in act["ghostty"].samples[0]
    assert act.watched_since == pytest.approx(NOW - 3 * 86400, abs=1)
    sug = log_tuner.scan_apparmor_log_suggestions(7)
    (dolphin,) = sug["dolphin"]
    assert dolphin.event_type == "DENIED" and dolphin.count == 2
    # The log rotates away, the summary keeps it
    for f in audit_dir.iterdir():
        f.write_text("")
    log_digest._cache.clear()
    assert log_tuner.scan_apparmor_log_suggestions(7)["dolphin"][0].count == 2


def test_home_paths_owned_by_someone_else_are_not_owner_rules():
    home = str(os.path.expanduser("~"))
    _, rule, _ = log_tuner.suggest_rule_from_kv(
        {"name": f"{home}/tmp/arch-src/", "requested_mask": "r", "fsuid": "1000", "ouid": "0"}
    )
    assert rule == "@{HOME}/tmp/arch-src/ r,"
    _, mine, _ = log_tuner.suggest_rule_from_kv({"name": f"{home}/notes.txt", "requested_mask": "r"})
    assert mine.startswith("owner ")


def test_old_days_are_pruned(audit_dir):
    d = log_digest.Digest({"version": 1})
    log_digest._add_event(d, NOW - 40 * 86400, "ALLOWED", 'profile="old" operation="open" name="/etc/a"')
    log_digest._add_event(d, NOW, "ALLOWED", 'profile="new" operation="open" name="/etc/a"')
    log_digest._prune(d, NOW)
    assert [p for day in d.days.values() for p in day] == ["new"]


def test_cli_digest(audit_dir, capsys):
    from blocker import cli

    (audit_dir / "audit.log").write_text(_start(NOW - 7200, 1) + "\n")
    assert cli.main(["--digest"]) == 0
    assert "without a gap for the last 2 hours" in capsys.readouterr().out


def test_background_units(monkeypatch):
    calls = []
    monkeypatch.setattr(log_digest.shutil, "which", lambda name: "/usr/bin/systemctl")

    class Done:
        returncode = 0
        stdout = stderr = ""

    monkeypatch.setattr(log_digest.subprocess, "run", lambda argv, **k: calls.append(argv) or Done())
    assert log_digest.set_background(True) == (True, "on")
    assert calls[-1] == ["systemctl", "--user", "enable", "--now", *log_digest.BACKGROUND_UNITS]
    log_digest.set_background(False)
    assert calls[-1][2:4] == ["disable", "--now"]
    units = os.path.join(os.path.dirname(__file__), "..", "packaging", "systemd")
    if not os.path.isdir(units):
        return  # package builds (pybuild) test a copy of tests/ without packaging/
    for unit in (*log_digest.BACKGROUND_UNITS, "blocker-log-digest.service"):
        assert os.path.isfile(os.path.join(units, unit)), unit
    with open(os.path.join(units, "blocker-log-digest.service")) as fh:
        assert "ExecStart=/usr/bin/blockerctl digest" in fh.read()


# --- the AppArmor page -------------------------------------------------------------------------
def test_apparmor_page_banner_and_settings(monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from blocker.ui import apparmor_page, audit_log_dialog

    app = QApplication.instance() or QApplication([])
    page = apparmor_page.AppArmorPage(polkit.ChangeQueue())
    monkeypatch.setattr(apparmor_page, "admin_group", lambda: "wheel")
    page.editor.reviewRequested.connect(lambda: None)
    LogInfo = audit_log_dialog.LogInfo

    page.set_log_info(LogInfo(state=audit_log.AuditLogState(running=True, readable=False)))
    assert not page.audit_banner.isHidden() and "Let wheel Read It" in page.audit_fix_btn.text()
    page.audit_fix_btn.click()
    assert [a.kind for a in page.queue.actions] == ["audit_log_group"]
    page.queue.clear()

    ok = audit_log.AuditLogState(running=True, readable=True, log_group="wheel", files=5)
    page.set_log_info(LogInfo(state=ok))
    assert page.audit_banner.isHidden()  # nothing lost, nothing to say

    lost = LogInfo(state=ok, loss=(NOW - 7200, NOW - 3600))
    calls = []
    monkeypatch.setattr(apparmor_page, "run_off_gui_thread", lambda fn, *a: calls.append(a) or (True, "on"))
    page.set_log_info(lost)
    assert "Summarise in Background" in page.audit_fix_btn.text() and not page.audit_dismiss_btn.isHidden()
    page.audit_fix_btn.click()
    assert calls == [(True,)] and lost.background and page.audit_fix_btn.isHidden()
    page.audit_dismiss_btn.click()
    assert page.audit_banner.isHidden() and settings.get("log_loss_dismissed") == NOW - 3600
    page.set_log_info(lost)
    assert page.audit_banner.isHidden()  # dismissed until log is lost again

    # The settings dialog: sizes that fit the disk, current one marked, staging a change
    info = LogInfo(state=ok, growth_mb_day=40.0, free_mb=4000.0)
    dlg = audit_log_dialog.AuditLogDialog(page.queue, info)
    combo = dlg.size_combo
    labels = [combo.itemText(i) for i in range(combo.count())]
    assert "(current)" in labels[0] and "auditd's default" in labels[0] and "about 24 hours" in labels[0]
    enabled = [combo.model().item(i).isEnabled() for i in range(combo.count())]
    assert enabled == [True, True, True, False, False]  # 640 and 1280 MB are over a tenth of 4 GB
    assert not dlg.size_btn.isEnabled()
    combo.setCurrentIndex(2)
    dlg.size_btn.click()
    (act,) = page.queue.actions
    assert act.kind == "audit_retention" and act.argv == ["32", "10"] and act.old_content == "8 5"
    _ = app


def test_loud_profiles_are_the_ones_filling_the_log():
    now = time.mktime(time.strptime("2026-12-22 10:00", "%Y-%m-%d %H:%M"))
    today, yesterday = log_digest._day(now), log_digest._day(now - 86400)
    digest = log_digest.Digest()
    digest.days[yesterday] = {
        "ghostty": {"allowed": 140_000, "denied": 0},
        "discord": {"allowed": 0, "denied": 80},
    }
    digest.days[today] = {"ghostty": {"allowed": 7_000, "denied": 0}, "makepkg": {"allowed": 30_000, "denied": 0}}
    loud = log_digest.loud_profiles(digest, now)
    assert [p for p, _, _ in loud] == ["ghostty"]
    _, per_day, share = loud[0]
    assert per_day == 73_500 and 0.82 < share < 0.84
    assert log_digest.loud_profiles(log_digest.Digest(), now) == []


def test_one_call_can_have_several_messages(audit_dir):
    """A rename asks for the old name and the new one under the same number: both are needed to allow it."""

    def rename(which: str, name: str) -> str:
        return _avc(NOW - 60, 7, "ALLOWED", "git", name, "w").replace('operation="open"', f'operation="rename_{which}"')

    lines = [rename("src", "/srv/a/config.lock"), rename("dest", "/srv/a/config")]
    (audit_dir / "audit.log").write_text("\n".join([*lines, *lines]) + "\n")
    rec = _update().days[log_digest._day(NOW - 60)]["git"]
    assert rec["allowed"] == 2  # the repeated lines are the same two
    assert set(rec["rules"]) == {"/srv/a/config.lock w,", "/srv/a/config w,"}


def test_the_journal_repeats_what_auditd_wrote(audit_dir, monkeypatch):
    line = _avc(NOW - 60, 7, "DENIED", "git", "/srv/a/config")
    journal = f"{NOW - 60:.6f} host kernel: audit: type=1400 " + line.partition("msg=")[2].partition("\x1d")[0]
    monkeypatch.setattr(log_digest, "_read_journal", lambda digest, days: [journal])
    (audit_dir / "audit.log").write_text(line + "\n")
    assert _update().days[log_digest._day(NOW - 60)]["git"]["denied"] == 1


def test_a_full_day_is_sorted_once(monkeypatch):
    """A profile that touches everything filled its day, and then every message sorted all of it again."""
    monkeypatch.setattr(log_digest, "MAX_RULES", 5)
    folds = []
    monkeypatch.setattr(log_digest, "_compact", lambda rules: folds.append(len(rules)))
    digest = log_digest.Digest()
    lines = [_avc(1_000_000.0 + i, i, "ALLOWED", "git", f"/srv/{i}/x/y/config") for i in range(50)]
    assert log_digest._ingest(digest, lines) == 50
    rec = next(iter(digest.days.values()))["git"]
    assert (rec["allowed"], len(rec["rules"]), folds) == (50, 5, [5])
    # what it has a rule for is still counted
    log_digest._ingest(digest, [_avc(1_000_100.0, 99, "DENIED", "git", "/srv/3/x/y/config")])
    assert rec["rules"]["/srv/3/x/y/config r,"][3] == 2
