"""Package-owned profiles change mode through force-complain/ links, never by editing the file."""

from __future__ import annotations

import pytest

from blocker import suggestion_apply
from blocker import suggestions as sg
from blocker.backends import apparmor
from blocker.helper import privileged_apply as pa
from blocker.models import AppArmorMode, AppArmorProfile

RAW = "abi <abi/4.0>,\ninclude <tunables/global>\nprofile btop /usr/bin/btop {\n  include if exists <local/btop>\n}\n"


def _prof(**kw) -> AppArmorProfile:
    base = {
        "filename": "btop",
        "file_path": "/etc/apparmor.d/btop",
        "profile_name": "btop",
        "attachment": "/usr/bin/btop",
        "is_repo_owned": True,
        "raw_content": RAW,
        "local_include": "local/btop",
    }
    base.update(kw)
    return AppArmorProfile(**base)


def test_effective_mode_honours_force_complain() -> None:
    assert _prof(force_complain=True).mode == AppArmorMode.COMPLAIN
    assert _prof(force_complain=True).file_mode == AppArmorMode.ENFORCE
    assert _prof(force_complain=True, is_disabled=True).mode == AppArmorMode.DISABLED
    assert _prof(flags=["complain"]).mode == AppArmorMode.COMPLAIN


def test_link_decision(monkeypatch) -> None:
    monkeypatch.setattr(apparmor, "has_aa_install", lambda: False)
    assert apparmor.mode_switch_by_link(_prof(), AppArmorMode.COMPLAIN) is True
    assert apparmor.mode_switch_by_link(_prof(force_complain=True), AppArmorMode.ENFORCE) is False
    assert apparmor.mode_switch_by_link(_prof(is_repo_owned=False), AppArmorMode.COMPLAIN) is None  # ours: edit
    assert apparmor.mode_switch_by_link(_prof(flags=["complain"]), AppArmorMode.ENFORCE) is None  # file says so
    monkeypatch.setattr(apparmor, "has_aa_install", lambda: True)  # flags.d owns modes there
    assert apparmor.mode_switch_by_link(_prof(), AppArmorMode.COMPLAIN) is None


def test_parser_sees_the_link(tmp_path, monkeypatch) -> None:
    (tmp_path / "force-complain").mkdir()
    (tmp_path / "btop").write_text(RAW)
    (tmp_path / "force-complain" / "btop").symlink_to("../btop")
    monkeypatch.setattr(apparmor, "FORCE_COMPLAIN_DIR", tmp_path / "force-complain")
    monkeypatch.setattr(apparmor, "DISABLE_DIR", tmp_path / "disable")
    prof = apparmor.parse_profile_file(tmp_path / "btop", repo_owned={"btop"})
    assert prof.force_complain and prof.mode == AppArmorMode.COMPLAIN


def test_suggested_complain_mode_leaves_the_vendor_file_alone(monkeypatch) -> None:
    monkeypatch.setattr(apparmor, "has_aa_install", lambda: False)
    monkeypatch.setattr(suggestion_apply, "validate_profile_text", lambda *a, **k: (True, ""))
    sug = sg.create_suggestion("btop", "soak first", apparmor={"mode": "complain"})
    actions = suggestion_apply.proposed_apparmor_actions(sug, _prof())
    kinds = [a.kind for a in actions]
    assert "set_force_complain_symlink" in kinds
    assert not any(a.kind == "write_file" and a.target_path == "/etc/apparmor.d/btop" for a in actions)
    assert "force-complain" in suggestion_apply.plan_diff(suggestion_apply.SuggestionPlan(apparmor_actions=actions))


@pytest.fixture
def helper_root(tmp_path, monkeypatch):
    aa = tmp_path / "apparmor.d"
    aa.mkdir()
    (aa / "btop").write_text(RAW)
    monkeypatch.setattr(pa, "APPARMOR_ROOT", aa)
    monkeypatch.setattr(pa, "DISABLE_DIR", aa / "disable")
    monkeypatch.setattr(pa, "FORCE_COMPLAIN_DIR", aa / "force-complain")
    monkeypatch.setattr(pa, "STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(pa, "UFW_STATE_FILES", ())
    monkeypatch.setattr(pa, "compile_check", lambda actions: None)
    monkeypatch.setattr(pa, "journal_log", lambda *a, **k: None)
    monkeypatch.setattr(pa, "apparmor_running", lambda: True)
    monkeypatch.setattr(pa, "_tool", lambda name: name)
    monkeypatch.setattr(pa.shutil, "which", lambda name, path=None: name)
    calls: list[list[str]] = []
    monkeypatch.setattr(pa, "_run_checked", lambda argv: calls.append(argv) or (True, ""))
    return aa, tmp_path / "state" / "transactions", calls


def test_helper_loads_linked_profiles_in_complain_and_rolls_back(helper_root) -> None:
    aa, txroot, calls = helper_root
    act = {
        "kind": "set_force_complain_symlink",
        "description": "soak",
        "target_path": str(aa / "btop"),
        "enabled": True,
    }
    out = pa.apply_plan([act], uid="1000", tx_root=txroot)
    assert out["ok"] and (aa / "force-complain" / "btop").is_symlink()
    assert calls[-1] == ["apparmor_parser", "-r", "-C", str(aa / "btop")]
    assert (aa / "btop").read_text() == RAW  # the packaged file is untouched
    # any later reload (e.g. after a local/ override edit) keeps complain mode
    pa._reload_profiles([str(aa / "btop")])
    assert calls[-1] == ["apparmor_parser", "-r", "-C", str(aa / "btop")]
    pa.rollback_transaction(out["txid"], uid="1000", tx_root=txroot)
    assert not (aa / "force-complain" / "btop").exists()
    assert calls[-1] == ["apparmor_parser", "-r", str(aa / "btop")]
