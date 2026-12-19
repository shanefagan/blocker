"""AppArmor's log under auditd: reading it, noticing when Blocker can't, and the log_group change."""

from __future__ import annotations

import os
import time

import pytest

from blocker.backends import audit_log, enforce_advisor, log_tuner, polkit
from blocker.helper import privileged_apply as pa
from blocker.models import AppArmorProfile

NOW = time.time()


def _avc(ts: float, serial: int, verdict: str, profile: str, name: str, enriched: bool = True) -> str:
    tail = ' FSUID="shane" OUID="root"' if enriched else ""
    sep = "\x1d" if enriched else ""
    return (
        f'type=AVC msg=audit({ts:.3f}:{serial}): apparmor="{verdict}" operation="exec" class="file" '
        f'profile="{profile}" name="{name}" pid=4242 comm="ghostty" requested_mask="x" denied_mask="x" '
        f"fsuid=1000 ouid=0{sep}{tail}"
    )


@pytest.fixture
def audit_dir(tmp_path, monkeypatch):
    d = tmp_path / "var-log-audit"  # the path conftest points audit_log.AUDIT_DIR at
    d.mkdir()
    monkeypatch.setattr(audit_log, "_journal_lines", lambda kinds, days: [])
    monkeypatch.setattr(audit_log, "auditd_running", lambda: True)
    return d


def test_audit_lines_become_journal_shaped_and_respect_the_window(audit_dir):
    (audit_dir / "audit.log").write_text(
        "\n".join(
            [
                'type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=59 success=yes comm="ls"',
                _avc(NOW - 10 * 86400, 2, "ALLOWED", "ghostty", "/usr/bin/old"),
                _avc(NOW - 60, 3, "ALLOWED", "ghostty", "/usr/bin/arch-update"),
                _avc(NOW - 30, 4, "DENIED", "brave", "/etc/shadow", enriched=False),
            ]
        )
        + "\n"
    )
    lines = audit_log.apparmor_log_lines(7)
    assert len(lines) == 2 and lines[0].split()[1] == "audit:" and "\x1d" not in lines[0]
    assert float(lines[0].split()[0]) == pytest.approx(NOW - 60, abs=0.01)
    assert audit_log.apparmor_log_lines(7, ("ALLOWED",)) != lines  # cached per kinds


def test_rotated_logs_are_read_newest_first_and_old_files_skipped(audit_dir):
    (audit_dir / "audit.log").write_text(_avc(NOW - 5, 30, "ALLOWED", "ghostty", "/usr/bin/a") + "\n")
    (audit_dir / "audit.log.1").write_text(_avc(NOW - 3600, 20, "ALLOWED", "ghostty", "/usr/bin/b") + "\n")
    old = audit_dir / "audit.log.2"
    old.write_text(_avc(NOW - 3700, 10, "ALLOWED", "ghostty", "/usr/bin/c") + "\n")
    stale = NOW - 30 * 86400
    os.utime(old, (stale, stale))  # whole file older than the window: never opened
    lines = audit_log.apparmor_log_lines(7, ("ALLOWED",))
    assert [line.split('name="')[1].split('"')[0] for line in lines] == ["/usr/bin/b", "/usr/bin/a"]


def test_events_in_both_journal_and_audit_log_count_once(audit_dir, monkeypatch):
    (audit_dir / "audit.log").write_text(_avc(NOW - 60, 7, "ALLOWED", "ghostty", "/usr/bin/x") + "\n")
    journal = (
        f'{NOW - 60:.6f} host kernel: audit: type=1400 audit({NOW - 60:.3f}:7): apparmor="ALLOWED" profile="ghostty"'
    )
    monkeypatch.setattr(audit_log, "_journal_lines", lambda kinds, days: [journal])
    assert audit_log.apparmor_log_lines(7, ("ALLOWED",)) == [journal]


def test_complain_scan_and_suggestions_read_the_audit_log(audit_dir):
    (audit_dir / "audit.log").write_text(
        _avc(NOW - 60, 1, "ALLOWED", "ghostty", "/usr/bin/arch-update")
        + "\n"
        + _avc(NOW - 50, 2, "ALLOWED", "ghostty", "/usr/bin/arch-update")
        + "\n"
    )
    stats = enforce_advisor.scan_complain_activity(7)
    assert stats["ghostty"].complaint_count == 2
    suggestions = log_tuner.scan_apparmor_log_suggestions(7)
    assert any("/usr/bin/arch-update" in s.suggested_rule for s in suggestions["ghostty"])


def test_state_needs_a_running_auditd_and_a_readable_log(audit_dir, monkeypatch):
    assert audit_log.audit_log_state() == audit_log.AuditLogState(running=True, readable=False)
    assert audit_log.audit_log_state().blind
    assert audit_log.log_coverage(7) == pytest.approx(time.time(), abs=5)  # blind: nothing watched
    (audit_dir / "audit.log").write_text("")
    audit_log.AUDITD_CONF.write_text("log_file = /var/log/audit/audit.log\nlog_group = wheel\n")
    audit_log._cache.clear()
    state = audit_log.audit_log_state()
    assert state.running and state.readable and not state.blind and state.log_group == "wheel"
    (audit_dir / "audit.log").chmod(0)
    audit_log._cache.clear()
    if os.geteuid() != 0:
        assert audit_log.audit_log_state().blind


def test_blind_logs_never_make_a_profile_ready(tmp_path):
    prof = AppArmorProfile(
        filename="ghostty",
        file_path=str(tmp_path / "ghostty"),
        profile_name="ghostty",
        attachment="",
        flags=["complain"],
    )
    (tmp_path / "ghostty").write_text("")
    old = NOW - 30 * 86400
    seen = {"ghostty": NOW - 3600}
    used = {"ghostty": [time.strftime("%Y-%m-%d", time.localtime(NOW - d * 86400)) for d in (9, 5, 1)]}
    ready = enforce_advisor.assess_promotion(
        prof, {}, 7, observed_runs=seen, profile_mtime=old, log_blind=False, confined_days=used
    )
    assert ready.ready
    blind = enforce_advisor.assess_promotion(
        prof, {}, 7, observed_runs=seen, profile_mtime=old, log_blind=True, confined_days=used
    )
    assert not blind.ready and "/var/log/audit" in blind.summary


# --- the root change --------------------------------------------------------------------------
def test_log_group_action_is_reviewable():
    act = audit_log.log_group_action("wheel")
    assert act.kind == "audit_log_group" and act.argv == ["wheel"] and act.old_content == "root"
    shown = polkit.format_actions_diff([act])
    assert "log_group = wheel" in shown and "kill" not in shown and "systemctl" not in shown
    assert any("whole audit log" in w for w in polkit.collect_batch_warnings([act]))
    with pytest.raises(ValueError):
        audit_log.log_group_action("users")


def test_helper_edits_only_log_group():
    text = "# comment\nlog_file = /var/log/audit/audit.log\nlog_group = root\nlog_format = ENRICHED\n"
    assert pa.set_log_group_text(text, "wheel") == text.replace("log_group = root", "log_group = wheel")
    assert pa.set_log_group_text("log_file = x", "wheel") == "log_file = x\nlog_group = wheel\n"
    assert pa.log_group_in("a = 1\n  log_group =  adm \n") == "adm"
    assert pa.log_group_in("") == "root"


def test_helper_validates_the_group():
    pa.validate_action({"kind": "audit_log_group", "argv": ["root"]})
    for bad in (["users"], ["wheel", "x"], [], ["root\n"]):
        with pytest.raises(ValueError):
            pa.validate_action({"kind": "audit_log_group", "argv": bad})


@pytest.fixture
def fake_audit(tmp_path, monkeypatch):
    conf = tmp_path / "etc" / "audit" / "auditd.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text("log_file = /var/log/audit/audit.log\nlog_group = root\n")
    conf.chmod(0o640)
    logs = tmp_path / "var" / "log" / "audit"
    logs.mkdir(parents=True)
    for name in ("audit.log", "audit.log.1", "notes.txt"):
        (logs / name).write_text("")
    monkeypatch.setattr(pa, "AUDITD_CONF", conf)
    monkeypatch.setattr(pa, "AUDIT_DIR", logs)
    monkeypatch.setattr(pa, "STATE_DIR", tmp_path / "var" / "lib" / "blocker")
    monkeypatch.setattr(pa, "journal_log", lambda *a, **k: None)
    monkeypatch.setattr(pa, "compile_check", lambda actions: None)
    perms: list[tuple[str, int, int]] = []
    monkeypatch.setattr(pa, "_set_owner_mode", lambda path, gid, mode: perms.append((path.name, gid, mode)))
    return conf, perms


def test_helper_applies_and_rolls_back_log_group(fake_audit):
    conf, perms = fake_audit
    act = {"kind": "audit_log_group", "description": "let root read", "argv": ["root"], "target_path": str(conf)}
    out = pa.apply_plan([act], uid="1000", tx_root=pa.STATE_DIR / "transactions")
    assert out["ok"], out
    assert "log_group = root" in conf.read_text() and conf.stat().st_mode & 0o777 == 0o640
    assert sorted(perms) == [("audit", 0, 0o700), ("audit.log", 0, 0o600), ("audit.log.1", 0, 0o600)]
    assert "next start" in out["results"][0]["message"]

    perms.clear()
    conf.write_text(conf.read_text())  # same content: no drift
    done = pa.rollback_transaction(out["txid"], "1000", tx_root=pa.STATE_DIR / "transactions")
    assert done["ok"], done
    assert perms  # permissions follow the restored log_group


def test_auditd_is_found_by_pid_file_or_process(tmp_path):
    proc = tmp_path / "proc"
    for pid, comm in (("1", "systemd"), ("1215", "auditd"), ("self", "python")):
        (proc / pid).mkdir(parents=True)
        (proc / pid / "comm").write_text(comm + "\n")
    pid_file = tmp_path / "run" / "audit" / "auditd.pid"
    pid_file.parent.mkdir(parents=True)
    pid_file.write_text("1215\n")
    assert audit_log.find_auditd((pid_file,), proc)
    pid_file.write_text("1\n")  # stale pid file
    assert not audit_log.find_auditd((pid_file,), proc)
    assert audit_log.find_auditd((tmp_path / "missing.pid",), proc)  # found by scanning /proc
    (proc / "1215" / "comm").write_text("bash\n")
    assert not audit_log.find_auditd((tmp_path / "missing.pid",), proc)


def test_coverage_is_how_far_back_the_rotated_logs_reach(audit_dir):
    (audit_dir / "audit.log").write_text(
        "type=DAEMON_START msg=audit(%.3f:1): op=start\n" % (NOW - 5 * 3600)
        + _avc(NOW - 60, 2, "ALLOWED", "ghostty", "/usr/bin/x")
        + "\n"
    )
    assert audit_log.log_coverage(7) == pytest.approx(NOW - 5 * 3600, abs=0.01)
    audit_log._cache.clear()
    (audit_dir / "audit.log.1").write_text("type=DAEMON_START msg=audit(%.3f:0): op=start\n" % (NOW - 9 * 86400))
    assert audit_log.log_coverage(7) == pytest.approx(NOW - 7 * 86400, abs=5)


def test_ledger_joins_reads_and_keeps_rotated_complaints(tmp_path):
    ledger = tmp_path / "ledger.json"
    day = 86400.0
    t0 = NOW - 8 * day
    quiet: dict = {}
    # Daily reads, each reaching back past the one before: continuous coverage
    for i in range(8):
        now = t0 + i * day
        since, _ = enforce_advisor.update_ledger(quiet, now - 1.02 * day, now, ledger)
    assert since == pytest.approx(t0 - 1.02 * day)
    # A two-day gap breaks it
    since, _ = enforce_advisor.update_ledger(quiet, NOW + 2 * day - 0.5 * day, NOW + 2 * day, ledger)
    assert since == pytest.approx(NOW + 1.5 * day)

    stats = {
        "ghostty": enforce_advisor.ProfileComplaintStats("ghostty", 3, NOW - day, ["exec -> /usr/bin/arch-update"])
    }
    _, last = enforce_advisor.update_ledger(stats, NOW - 0.5 * day, NOW, ledger)
    assert last["ghostty"][0] == NOW - day and "arch-update" in last["ghostty"][1]


def test_scan_remembers_complaints_auditd_rotated_away(audit_dir):
    (audit_dir / "audit.log").write_text(_avc(NOW - 60, 1, "ALLOWED", "ghostty", "/usr/bin/arch-update") + "\n")
    assert enforce_advisor.scan_complain_activity(7)["ghostty"].complaint_count == 1
    (audit_dir / "audit.log").write_text(_avc(NOW - 30, 2, "ALLOWED", "brave", "/etc/os-release") + "\n")
    audit_log._cache.clear()
    act = enforce_advisor.scan_complain_activity(7)
    assert "rotated" in act["ghostty"].samples[0] and act["brave"].complaint_count == 1


def test_short_watch_is_not_a_quiet_week(tmp_path):
    prof = AppArmorProfile(
        filename="ghostty",
        file_path=str(tmp_path / "ghostty"),
        profile_name="ghostty",
        attachment="",
        flags=["complain"],
    )
    (tmp_path / "ghostty").write_text("")
    act = enforce_advisor.ComplaintActivity()
    act.watched_since = NOW - 17 * 3600
    seen = {"ghostty": NOW - 3600}
    res = enforce_advisor.assess_promotion(
        prof, act, 7, observed_runs=seen, profile_mtime=NOW - 30 * 86400, log_blind=False, now=NOW
    )
    assert not res.ready and "17 hours" in res.summary
    act.watched_since = NOW - 8 * 86400
    used = {"ghostty": [time.strftime("%Y-%m-%d", time.localtime(NOW - d * 86400)) for d in (9, 5, 1)]}
    res = enforce_advisor.assess_promotion(
        prof, act, 7, observed_runs=seen, profile_mtime=NOW - 30 * 86400, log_blind=False, now=NOW, confined_days=used
    )
    assert res.ready


def test_helper_never_signals_or_restarts_auditd(fake_audit, monkeypatch):
    _conf, perms = fake_audit
    monkeypatch.setattr(pa.os, "kill", lambda *a: pytest.fail("signalled auditd"))
    monkeypatch.setattr(pa, "_run_checked", lambda *a, **k: pytest.fail(f"ran {a}"))
    ok, msg = pa._act_audit_log_group({"kind": "audit_log_group", "argv": ["root"]})
    assert ok and "next start" in msg and perms


# --- retention --------------------------------------------------------------------------------
def test_helper_sets_retention_and_validates_it(fake_audit):
    conf, _ = fake_audit
    conf.write_text("log_file = /var/log/audit/audit.log\nmax_log_file = 8\nnum_logs = 5\nlog_group = wheel\n")
    ok, msg = pa._act_audit_retention({"kind": "audit_retention", "argv": ["64", "10"]})
    assert ok and "next start" in msg
    text = conf.read_text()
    assert "max_log_file = 64\n" in text and "num_logs = 10\n" in text and "log_group = wheel" in text
    for bad in (["4", "10"], ["64", "1"], ["64"], ["64", "x"], ["2048", "10"]):
        with pytest.raises(ValueError):
            pa.validate_action({"kind": "audit_retention", "argv": bad})


def test_retention_action_review_and_need(audit_dir):
    act = audit_log.retention_action(64, 10, previous=(8, 5))
    shown = polkit.format_actions_diff([act])
    assert "max_log_file = 64" in shown and "num_logs = 10" in shown
    assert any("640 MB" in w for w in polkit.collect_batch_warnings([act]))

    busy = audit_log.AuditLogState(running=True, readable=True, max_log_file=8, num_logs=5, files=5)
    assert audit_log.needs_more_retention(busy, NOW - 5 * 3600)
    assert not audit_log.needs_more_retention(busy, NOW - 8 * 86400)  # the log reaches back far enough
    fresh = audit_log.AuditLogState(running=True, readable=True, max_log_file=8, num_logs=5, files=2)
    assert not audit_log.needs_more_retention(fresh, NOW - 5 * 3600)  # nothing deleted yet
    pending = audit_log.AuditLogState(running=True, readable=True, max_log_file=64, num_logs=10, files=5)
    assert not audit_log.needs_more_retention(pending, NOW - 5 * 3600)  # bigger setting waits for a boot

    (audit_dir / "audit.log").write_text("")
    audit_log.AUDITD_CONF.write_text("max_log_file = 16\nnum_logs = 7\n")
    audit_log._cache.clear()
    state = audit_log.audit_log_state()
    assert (state.max_log_file, state.num_logs, state.files, state.log_group) == (16, 7, 1, "root")


def test_rotated_files_are_parsed_once_and_follow_renames(audit_dir, monkeypatch):
    (audit_dir / "audit.log.1").write_text(_avc(NOW - 7200, 1, "ALLOWED", "ghostty", "/usr/bin/a") + "\n")
    (audit_dir / "audit.log").write_text(_avc(NOW - 60, 2, "ALLOWED", "ghostty", "/usr/bin/b") + "\n")
    assert len(audit_log.apparmor_log_lines(7, ("ALLOWED",))) == 2
    calls = []
    real = audit_log.parse_audit_lines
    monkeypatch.setattr(audit_log, "parse_audit_lines", lambda *a: calls.append(a) or real(*a))
    # auditd rotates: .1 -> .2, current -> .1, a new current file appears
    (audit_dir / "audit.log.1").rename(audit_dir / "audit.log.2")
    (audit_dir / "audit.log").rename(audit_dir / "audit.log.1")
    (audit_dir / "audit.log").write_text(_avc(NOW - 5, 3, "ALLOWED", "ghostty", "/usr/bin/c") + "\n")
    audit_log._cache.clear()
    assert len(audit_log.apparmor_log_lines(7, ("ALLOWED",))) == 3
    assert len(calls) == 1  # only the new file was read


def test_history_can_undo_retention_and_log_group():
    from blocker.backends.history_db import HistoryDB, build_inverse_privileged_actions

    paired = build_inverse_privileged_actions(
        [audit_log.retention_action(64, 10, previous=(8, 5)), audit_log.log_group_action("wheel")]
    )
    (_, ret_meta), (_, grp_meta) = paired
    assert ret_meta["inverse_actions"][0]["argv"] == ["8", "5"]
    assert grp_meta["inverse_actions"][0]["argv"] == ["root"]
    db = HistoryDB()
    rec = db.get_change(db.record_privileged_batch(paired))
    assert rec.layer == "auditd"


def test_apparmor_page_offers_the_right_fix(monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from blocker.ui import apparmor_page

    app = QApplication.instance() or QApplication([])
    page = apparmor_page.AppArmorPage(polkit.ChangeQueue())
    monkeypatch.setattr(apparmor_page, "admin_group", lambda: "wheel")
    page.editor.reviewRequested.connect(lambda: None)

    page.set_audit_state(audit_log.AuditLogState(running=True, readable=False))
    assert not page.audit_banner.isHidden() and "Let wheel Read It" in page.audit_fix_btn.text()
    page.audit_fix_btn.click()
    assert [a.kind for a in page.queue.actions] == ["audit_log_group"]
    page.queue.clear()

    busy = audit_log.AuditLogState(running=True, readable=True, log_group="wheel", files=5)
    page.set_audit_state(busy, NOW - 5 * 3600)
    assert not page.audit_banner.isHidden() and "Keep 10 × 64 MB" in page.audit_fix_btn.text()
    assert "5 hours" in page.audit_banner.label.text()
    page.audit_fix_btn.click()
    (act,) = page.queue.actions
    assert act.kind == "audit_retention" and act.argv == ["64", "10"] and act.old_content == "8 5"

    page.set_audit_state(busy, NOW - 8 * 86400)
    assert page.audit_banner.isHidden()
    _ = app
