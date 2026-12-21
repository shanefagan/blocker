"""AppArmor's log under auditd: reading it, noticing when Blocker can't, and the log_group change."""

from __future__ import annotations

import os
import time
from types import SimpleNamespace

import pytest

from blocker.backends import audit_log, enforce_advisor, polkit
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
    monkeypatch.setattr(audit_log, "auditd_running", lambda: True)
    return d


def test_state_needs_a_running_auditd_and_a_readable_log(audit_dir, monkeypatch):
    assert audit_log.audit_log_state() == audit_log.AuditLogState(running=True, readable=False, files=0)
    assert audit_log.audit_log_state().blind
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
    monkeypatch.setattr(pa, "AUDIT_TMPFILES", tmp_path / "etc" / "tmpfiles.d" / "zz-blocker-audit-log.conf")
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


def test_helper_keeps_the_folder_readable_after_reboots(fake_audit, monkeypatch):
    """The audit package's tmpfiles rule makes /var/log/audit root-only at every boot; Blocker's own
    rule sorts after it (its `z` line runs last) and goes away again with the change."""
    conf, _perms = fake_audit
    monkeypatch.setattr(pa.grp, "getgrnam", lambda name: SimpleNamespace(gr_name=name, gr_gid=998))
    tx_root = pa.STATE_DIR / "transactions"
    assert pa.AUDIT_TMPFILES.name > "audit.conf"

    act = {"kind": "audit_log_group", "description": "let wheel read", "argv": ["wheel"], "target_path": str(conf)}
    out = pa.apply_plan([act], uid="1000", tx_root=tx_root)
    assert out["ok"], out
    text = pa.AUDIT_TMPFILES.read_text()
    assert f"z {pa.AUDIT_DIR} 0750 root wheel - -" in text.splitlines()
    assert pa.AUDIT_TMPFILES.stat().st_mode & 0o777 == 0o644

    done = pa.rollback_transaction(out["txid"], "1000", tx_root=tx_root)
    assert done["ok"], done
    assert not pa.AUDIT_TMPFILES.exists()

    pa.apply_plan([act], uid="1000", tx_root=tx_root)
    back = {**act, "argv": ["root"]}
    assert pa.apply_plan([back], uid="1000", tx_root=tx_root)["ok"]
    assert not pa.AUDIT_TMPFILES.exists()
    assert pa.audit_tmpfiles_text("root") is None


def test_action_says_when_the_folder_was_reset(audit_dir):
    again = audit_log.log_group_action("wheel", previous="wheel")
    assert "again" in again.description and "after reboots" in again.description
    first = audit_log.log_group_action("wheel", previous="root")
    assert "again" not in first.description
    assert any("zz-blocker-audit-log.conf" in line for line in audit_log.audit_shell_lines("wheel"))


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

    # An un-watched ComplaintActivity (watched_since=None, e.g. stale digest past GAP) is never ready
    unwatched = enforce_advisor.ComplaintActivity()
    stale = enforce_advisor.assess_promotion(
        prof,
        unwatched,
        7,
        observed_runs=seen,
        profile_mtime=NOW - 30 * 86400,
        log_blind=False,
        now=NOW,
        confined_days=used,
    )
    assert not stale.ready and "continuously" in stale.summary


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


def test_retention_action_review_and_state(audit_dir):
    act = audit_log.retention_action(64, 10, previous=(8, 5))
    shown = polkit.format_actions_diff([act])
    assert "max_log_file = 64" in shown and "num_logs = 10" in shown
    assert any("640 MB" in w for w in polkit.collect_batch_warnings([act]))
    assert "more" not in audit_log.retention_action(8, 5, previous=(64, 10)).description
    (audit_dir / "audit.log").write_text("")
    audit_log.AUDITD_CONF.write_text("max_log_file = 16\nnum_logs = 7\n")
    audit_log._cache.clear()
    state = audit_log.audit_log_state()
    assert (state.max_log_file, state.num_logs, state.files, state.log_group) == (16, 7, 1, "root")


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
