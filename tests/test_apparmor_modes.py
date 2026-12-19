"""Package-owned profiles change mode through force-complain/ links, never by editing the file."""

from __future__ import annotations

import dataclasses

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


# --- packages that ship a profile in Complain mode: enforced through Blocker's copy ---------------------
COMPLAIN_RAW = (
    "# Copyright (C) 2024 Upstream Authors\n# SPDX-License-Identifier: GPL-2.0-only\n"
    "abi <abi/4.0>,\ninclude <tunables/global>\n"
    "profile btop /usr/bin/btop flags=(complain) {\n  include if exists <local/btop>\n}\n"
)


@pytest.fixture
def packaged(tmp_path, monkeypatch):
    monkeypatch.setattr(apparmor, "has_aa_install", lambda: False)
    monkeypatch.setattr(apparmor, "DISABLE_DIR", tmp_path / "disable")
    monkeypatch.setattr(apparmor, "FORCE_COMPLAIN_DIR", tmp_path / "force-complain")
    (tmp_path / "btop").write_text(COMPLAIN_RAW)
    return tmp_path, apparmor.parse_profile_file(tmp_path / "btop", repo_owned={"btop"})


def test_copy_is_needed_only_where_the_package_file_would_change(packaged, monkeypatch):
    _root, prof = packaged
    assert prof.file_mode == AppArmorMode.COMPLAIN
    assert apparmor.needs_copy(prof, AppArmorMode.ENFORCE)
    assert not apparmor.needs_copy(prof, AppArmorMode.COMPLAIN)  # already there
    assert not apparmor.needs_copy(_prof(is_repo_owned=False, flags=["complain"]), AppArmorMode.ENFORCE)  # ours
    assert not apparmor.needs_copy(_prof(), AppArmorMode.COMPLAIN)  # a force-complain/ link does it
    stub = _prof(flags=["unconfined"], raw_content=RAW.replace("{", "flags=(unconfined) {"))
    assert not apparmor.needs_copy(stub, AppArmorMode.ENFORCE)  # becomes Blocker's template instead
    monkeypatch.setattr(apparmor, "has_aa_install", lambda: True)
    assert not apparmor.needs_copy(prof, AppArmorMode.ENFORCE)  # flags.d owns modes there


def test_copy_keeps_upstream_text_and_records_where_it_came_from(packaged):
    root, prof = packaged
    text = apparmor.build_profile_copy(prof, AppArmorMode.ENFORCE)
    assert text.startswith(f"# Blocker: copy of {root / 'btop'} (sha256 ")
    assert "# Copyright (C) 2024 Upstream Authors" in text and "SPDX-License-Identifier" in text
    assert "flags=(complain)" not in text and "profile btop /usr/bin/btop" in text

    (root / "blocker.btop").write_text(text)
    copy = apparmor.parse_profile_file(root / "blocker.btop")
    assert copy.copy_of == str(root / "btop") and not copy.copy_stale
    assert copy.mode == AppArmorMode.ENFORCE and copy.profile_name == "btop"
    assert apparmor.original_file_mode(copy) == AppArmorMode.COMPLAIN

    (root / "btop").write_text(COMPLAIN_RAW + "# upstream fix\n")  # a package update
    assert apparmor.parse_profile_file(root / "blocker.btop").copy_stale
    refreshed = apparmor.refresh_copy_actions(apparmor.parse_profile_file(root / "blocker.btop"))
    assert "# upstream fix" in refreshed[0].new_content and "flags=(complain)" not in refreshed[0].new_content
    (root / "btop").unlink()  # package removed
    assert apparmor.parse_profile_file(root / "blocker.btop").copy_stale


def test_copy_and_revert_actions(packaged):
    root, prof = packaged
    acts = apparmor.copy_actions(prof, AppArmorMode.ENFORCE)
    assert [(a.kind, a.target_path) for a in acts] == [
        ("write_file", str(root / "blocker.btop")),
        ("set_disable_symlink", str(root / "btop")),
        ("reload_apparmor", str(root / "blocker.btop")),
    ]
    assert acts[1].enabled and acts[1].keep_loaded
    (root / "blocker.btop").write_text(acts[0].new_content)
    copy = apparmor.parse_profile_file(root / "blocker.btop")
    back = apparmor.revert_copy_actions(copy)
    assert [(a.kind, a.target_path, a.enabled) for a in back] == [
        ("set_disable_symlink", str(root / "btop"), False),
        ("delete_file", str(root / "blocker.btop"), False),
    ]


def test_suggestion_enforces_through_the_copy(packaged, monkeypatch):
    root, prof = packaged
    monkeypatch.setattr(suggestion_apply, "validate_profile_text", lambda *a, **k: (True, ""))
    sug = sg.create_suggestion("btop", "ready", apparmor={"mode": "enforce"})
    actions = suggestion_apply.proposed_apparmor_actions(sug, prof)
    assert not any(a.target_path == str(root / "btop") and a.kind == "write_file" for a in actions)
    assert any(a.target_path == str(root / "blocker.btop") for a in actions)
    diff = suggestion_apply.plan_diff(suggestion_apply.SuggestionPlan(apparmor_actions=actions))
    assert "ln -s ../btop /etc/apparmor.d/disable/btop" in diff and "apparmor_parser -R" not in diff


def test_helper_swaps_in_the_copy_without_unloading_and_rolls_back(helper_root):
    aa, txroot, calls = helper_root
    (aa / "btop").write_text(COMPLAIN_RAW)
    copy_path = aa / "blocker.btop"
    plan = [
        {"kind": "write_file", "description": "copy", "target_path": str(copy_path), "new_content": "copy\n"},
        {
            "kind": "set_disable_symlink",
            "description": "d",
            "target_path": str(aa / "btop"),
            "enabled": True,
            "keep_loaded": True,
        },
        {"kind": "reload_apparmor", "description": "load", "target_path": str(copy_path)},
    ]
    out = pa.apply_plan(plan, uid="1000", tx_root=txroot)
    assert out["ok"], out
    assert (aa / "disable" / "btop").is_symlink() and copy_path.read_text() == "copy\n"
    assert not any("-R" in c for c in calls)  # running instances never pass through unconfined
    assert calls[-1] == ["apparmor_parser", "-r", str(copy_path)]
    assert (aa / "btop").read_text() == COMPLAIN_RAW
    calls.clear()
    pa.rollback_transaction(out["txid"], uid="1000", tx_root=txroot)
    assert not copy_path.exists() and not (aa / "disable" / "btop").exists()
    assert ["apparmor_parser", "-r", str(aa / "btop")] in calls  # the packaged profile is back


def test_editor_stages_the_copy_and_the_way_back(packaged, monkeypatch, tmp_path):
    from PySide6.QtWidgets import QApplication

    from blocker.backends.history_db import HistoryDB
    from blocker.backends.polkit import ChangeQueue
    from blocker.ui import apparmor_editor

    _ = QApplication.instance() or QApplication([])
    root, prof = packaged
    monkeypatch.setattr(apparmor_editor, "validate_profile_text", lambda *a, **k: (True, ""))
    queue = ChangeQueue(db=HistoryDB(tmp_path / "h.db"))
    ed = apparmor_editor.AppArmorProfileEditor(queue)
    ed.load_profile(prof)
    ed._set_mode(AppArmorMode.ENFORCE)
    ed._stage_changes()
    assert [(a.kind, a.target_path) for a in queue.actions] == [
        ("write_file", str(root / "blocker.btop")),
        ("set_disable_symlink", str(root / "btop")),
        ("reload_apparmor", str(root / "blocker.btop")),
    ]
    queue.clear()

    (root / "blocker.btop").write_text(apparmor.build_profile_copy(prof, AppArmorMode.ENFORCE))
    copy = apparmor.parse_profile_file(root / "blocker.btop")
    ed.load_profile(copy)
    assert ed.copy_banner.isVisibleTo(ed) and not ed.copy_refresh_btn.isVisibleTo(ed)
    ed._set_mode(AppArmorMode.COMPLAIN)  # the packaged file's own mode: back to it
    ed._stage_changes()
    assert [(a.kind, a.target_path) for a in queue.actions] == [
        ("set_disable_symlink", str(root / "btop")),
        ("delete_file", str(root / "blocker.btop")),
    ]
    queue.clear()

    # The packaged file, disabled in favour of the copy, points there and cannot be loaded beside it
    (root / "disable").mkdir(exist_ok=True)
    (root / "disable" / "btop").symlink_to(root / "btop")
    original = apparmor.parse_profile_file(root / "btop", repo_owned={"btop"})
    monkeypatch.setattr(apparmor_editor.QMessageBox, "information", lambda *a, **k: None)
    ed.load_profile(original)
    assert ed.copy_banner.isVisibleTo(ed) and "blocker.btop" in ed.copy_banner.label.text()
    ed._set_mode(AppArmorMode.ENFORCE)
    ed._stage_changes()
    assert queue.actions == []

    from blocker.ui.apparmor_page import AppArmorPage

    copies = {"btop": "blocker.btop"}
    healthy = {"missing_includes": []}  # tunables/abstractions may be absent where tests run
    assert AppArmorPage._row_tag(None, dataclasses.replace(original, **healthy), copies) == "↪ blocker.btop"
    assert AppArmorPage._row_tag(None, dataclasses.replace(copy, **healthy), copies) == "● Enforce · copy"
