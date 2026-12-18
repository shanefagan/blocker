"""Root helper transactions: validation, compile check, rollback on failure, txid-only rollback."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from blocker.backends import privileged_client
from blocker.helper import privileged_apply as pa


@pytest.fixture
def fake_root(tmp_path, monkeypatch):
    aa = tmp_path / "etc" / "apparmor.d"
    (aa / "local").mkdir(parents=True)
    (aa / "disable").mkdir()
    state = tmp_path / "var" / "lib" / "blocker"
    monkeypatch.setattr(pa, "APPARMOR_ROOT", aa)
    monkeypatch.setattr(pa, "DISABLE_DIR", aa / "disable")
    monkeypatch.setattr(pa, "STATE_DIR", state)
    monkeypatch.setattr(pa, "UFW_STATE_FILES", ())
    monkeypatch.setattr(pa, "compile_check", lambda actions: None)
    monkeypatch.setattr(pa, "journal_log", lambda *a, **k: None)
    reloads: list[list[str]] = []
    monkeypatch.setattr(pa, "_reload_profiles", lambda paths: reloads.append(list(paths)) or [])
    return aa, state / "transactions", reloads


def _write(path: str, content: str) -> dict:
    return {"kind": "write_file", "description": f"write {path}", "target_path": path, "new_content": content}


def test_failed_batch_is_rolled_back_completely(fake_root, monkeypatch) -> None:
    aa, txroot, _ = fake_root
    (aa / "local" / "app").write_text("original\n")
    real_exec = pa.execute_action
    calls = {"n": 0}

    def flaky(act):
        calls["n"] += 1
        if calls["n"] == 2:
            return False, "simulated failure"
        return real_exec(act)

    monkeypatch.setattr(pa, "execute_action", flaky)
    out = pa.apply_plan(
        [_write(str(aa / "local" / "app"), "changed\n"), _write(str(aa / "local" / "other"), "new\n")],
        uid="1000",
        tx_root=txroot,
    )
    assert out["ok"] is False and out["rolled_back"] is True
    assert (aa / "local" / "app").read_text() == "original\n"
    assert not (aa / "local" / "other").exists()
    manifest = json.loads((txroot / out["txid"] / "manifest.json").read_text())
    assert manifest["status"] == "rolled_back" and manifest["uid"] == "1000"


def test_rollback_uses_root_owned_preimages_and_refuses_drift(fake_root) -> None:
    aa, txroot, reloads = fake_root
    (aa / "app").write_text("profile app /usr/bin/app {}\n")
    out = pa.apply_plan(
        [
            _write(str(aa / "app"), "profile app /usr/bin/app flags=(complain) {}\n"),
            _write(str(aa / "local" / "app"), "x,\n"),
        ],
        uid="1000",
        tx_root=txroot,
    )
    assert out["ok"] and pa.TXID_RE.match(out["txid"])
    assert reloads == []  # nothing failed, nothing restored yet

    # Drift: someone edited the file after the transaction
    (aa / "local" / "app").write_text("edited later\n")
    refused = pa.rollback_transaction(out["txid"], "1000", tx_root=txroot)
    assert refused["ok"] is False and str(aa / "local" / "app") in refused["drifted"]

    done = pa.rollback_transaction(out["txid"], "1000", force=True, tx_root=txroot)
    assert done["ok"], done
    assert (aa / "app").read_text() == "profile app /usr/bin/app {}\n"
    assert not (aa / "local" / "app").exists()
    assert reloads and str(aa / "app") in reloads[-1]
    again = pa.rollback_transaction(out["txid"], "1000", tx_root=txroot)
    assert again["ok"] is False and "reverted" in again["error"]
    # The rollback is itself a transaction that can be rolled back
    redo = pa.rollback_transaction(done["txid"], "1000", tx_root=txroot)
    assert redo["ok"] and (aa / "app").read_text().count("complain") == 1


def test_transaction_ids_and_actions_are_validated(fake_root) -> None:
    _, txroot, _ = fake_root
    with pytest.raises(ValueError):
        pa.Transaction.load("../../etc", txroot)
    with pytest.raises(ValueError, match="Disallowed ufw"):
        pa.validate_action({"kind": "ufw_cmd", "argv": ["ufw", "reset"]})
    pa.validate_action({"kind": "ufw_cmd", "argv": ["ufw", "route", "allow", "in", "on", "wg0"]})
    with pytest.raises(ValueError, match="Unknown action"):
        pa.validate_action({"kind": "exec", "argv": ["sh"]})
    with pytest.raises(ValueError, match="outside"):
        pa.apply_plan([_write("/etc/shadow", "x")], uid="1000", tx_root=txroot)
    assert not txroot.exists()  # validation happens before any transaction is created


@pytest.mark.skipif(not shutil.which("apparmor_parser"), reason="apparmor_parser not installed")
def test_compile_check_rejects_broken_policy_before_writing(tmp_path, monkeypatch) -> None:
    aa = tmp_path / "apparmor.d"
    aa.mkdir()
    monkeypatch.setattr(pa, "APPARMOR_ROOT", aa)
    good = "profile ok /usr/bin/true {\n  /tmp/x r,\n}\n"
    pa.compile_check([_write(str(aa / "ok"), good)])
    with pytest.raises(ValueError, match="apparmor_parser rejected"):
        pa.compile_check([_write(str(aa / "bad"), "profile bad /usr/bin/true {\n  this is not policy\n}\n")])


def test_dev_helper_needs_explicit_opt_in(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(privileged_client, "SYSTEM_HELPER_BIN", tmp_path / "missing")
    monkeypatch.setattr(privileged_client.shutil, "which", lambda name: "/usr/bin/pkexec")
    monkeypatch.delenv(privileged_client.DEV_HELPER_ENV, raising=False)
    with pytest.raises(privileged_client.HelperUnavailableError):
        privileged_client.helper_command()
    monkeypatch.setenv(privileged_client.DEV_HELPER_ENV, "1")
    cmd = privileged_client.helper_command()
    assert cmd[-1].endswith("privileged_apply.py") and "-I" in cmd
    assert privileged_client.read_transaction("../x") is None
    assert Path(privileged_client.LOCAL_HELPER_SCRIPT).is_file()
