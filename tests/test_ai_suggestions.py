"""Opt-in AI suggestions: strict vocabulary, off by default, review-only inbox, MCP surface."""

from __future__ import annotations

import importlib.util
import json
import stat

import pytest

from blocker import suggestions as sg


@pytest.fixture
def inbox(tmp_path, monkeypatch):
    monkeypatch.setattr(sg, "INBOX_DIR", tmp_path / "inbox")
    monkeypatch.setattr(sg, "AI_CONFIG_PATH", tmp_path / "ai.json")
    return tmp_path / "inbox"


def test_vocabulary_refuses_anything_that_weakens_hardening() -> None:
    for bad in (
        {"custom_args": ["--bind", "/", "/"]},
        {"extra_binds": [{"host_path": "~/.ssh", "mode": "rw"}]},
        {"dbus_unfiltered": True},
        {"seccomp": False},
        {"landlock_scope": False},
        {"home_mode": "real_rw"},
        {"share_net": "yes"},
    ):
        with pytest.raises(ValueError):
            sg.validate_bwrap(bad)
    for bad in ({"extra_raw_rules": "/** rwx,"}, {"custom_paths": []}, {"mode": "unconfined"}):
        with pytest.raises(ValueError):
            sg.validate_apparmor(bad)
    ok = sg.create_suggestion(
        "org.example.Viewer", "Image viewer; needs no network.", {"share_net": False}, {"deny_network_ipv4": True}
    )
    assert ok.bwrap == {"share_net": False} and ok.status == "pending"
    with pytest.raises(ValueError, match="rationale"):
        sg.create_suggestion("org.example.Viewer", "   ", {"share_net": False})


def test_off_by_default_and_only_the_gui_can_enable(inbox, monkeypatch) -> None:
    from blocker import mcp_server

    monkeypatch.setattr(mcp_server, "_find", lambda app_id: None)
    assert sg.mcp_enabled() is False
    res = mcp_server.suggest_confinement("org.example.Viewer", "offline viewer", {"share_net": False})
    assert res["queued"] is False and not inbox.exists()

    sg.set_mcp_enabled(True)
    res = mcp_server.suggest_confinement("org.example.Viewer", "offline viewer", {"share_net": False})
    assert res["queued"] is True
    files = list(inbox.glob("*.json"))
    assert len(files) == 1 and stat.S_IMODE(files[0].stat().st_mode) == 0o600
    assert [s.app_id for s in sg.list_suggestions(inbox)] == ["org.example.Viewer"]


def test_tampered_inbox_files_are_ignored(inbox) -> None:
    sug = sg.create_suggestion("org.example.Viewer", "x", {"share_net": False})
    path = sg.save_suggestion(sug, inbox)
    data = json.loads(path.read_text())
    data["bwrap"]["custom_args"] = ["--bind", "/", "/"]
    path.write_text(json.dumps(data))
    assert sg.list_suggestions(inbox) == []


def test_review_lines_flag_loosening() -> None:
    sug = sg.create_suggestion(
        "org.example.Chat", "needs camera for calls", {"camera": True, "share_net": True}, {"mode": "enforce"}
    )
    lines = dict(sg.describe_changes(sug, {"camera": False, "share_net": True}))
    assert lines["Bubblewrap: camera False → True"] is True
    assert lines["AppArmor: mode → enforce"] is False


@pytest.mark.skipif(importlib.util.find_spec("mcp") is None, reason="optional mcp package not installed")
def test_mcp_server_exposes_read_only_tools_and_one_suggest_tool() -> None:
    import asyncio

    from blocker.mcp_server import build_server

    tools = {t.name: t for t in asyncio.run(build_server().list_tools())}
    assert set(tools) == {"list_apps", "get_app_confinement", "list_pending_suggestions", "suggest_confinement"}


def test_every_mcp_tool_is_inert_until_enabled(inbox) -> None:
    from blocker import mcp_server

    for call in (
        mcp_server.list_apps,
        mcp_server.list_pending_suggestions,
        lambda: mcp_server.get_app_confinement("x"),
    ):
        with pytest.raises(mcp_server.SuggestionsDisabledError):
            call()


def test_accepting_builds_a_diff_for_one_suggestion(tmp_path, monkeypatch) -> None:
    from blocker import suggestion_apply
    from blocker.models import BwrapProfile

    monkeypatch.setattr(suggestion_apply, "format_bwrap_command_preview", lambda p: f"bwrap --share-net={p.share_net}")
    cur = BwrapProfile(app_id="org.example.Viewer", share_net=True, camera=False)
    sug = sg.create_suggestion(
        "org.example.Viewer", "offline viewer", {"share_net": False, "xdg_folders": {"Pictures": "ro"}}
    )
    plan = suggestion_apply.build_plan(sug, cur, aa_profile=None)
    assert plan.bwrap_after is not None and plan.bwrap_after.share_net is False
    assert plan.bwrap_after.xdg_folders["Pictures"] == "ro" and plan.bwrap_after.xdg_folders["Downloads"] == "rw"
    diff = suggestion_apply.plan_diff(plan)
    assert '-  "share_net": true' in diff and '+  "share_net": false' in diff
    assert "-bwrap --share-net=True" in diff
    # A suggestion that changes nothing cannot be accepted
    same = sg.create_suggestion("org.example.Viewer", "x", {"share_net": True})
    assert suggestion_apply.build_plan(same, cur, None).empty
    # AppArmor part without a profile is reported, not invented
    aa_only = sg.create_suggestion("org.example.Viewer", "x", apparmor={"deny_network_ipv4": True})
    plan = suggestion_apply.build_plan(aa_only, cur, None)
    assert plan.empty and "no AppArmor profile" in plan.notes[0]


def test_suggestions_target_the_profile_that_confines_the_app() -> None:
    from blocker.models import AppArmorProfile
    from blocker.suggestion_apply import target_profile

    def prof(name: str, **kw) -> AppArmorProfile:
        return AppArmorProfile(
            filename=name, file_path=f"/etc/apparmor.d/{name}", profile_name=name, attachment="", **kw
        )

    disabled = prof("discord", is_disabled=True)
    unconfined = prof("Discord", flags=["unconfined"])
    complain = prof("discord.apparmor.d", flags=["complain"])
    enforce = prof("discord-enforced")
    assert target_profile([disabled, unconfined, complain]) is complain
    assert target_profile([unconfined, complain, enforce]) is enforce
    assert target_profile([disabled, unconfined]) is disabled  # nothing active: first match, unchanged
    assert target_profile([]) is None

    # A browser matches its own profile and its sandbox helper's: the running label decides
    from blocker.models import DesktopApp

    helper = prof("brave-sandbox", flags=["complain"])
    real = AppArmorProfile(
        filename="brave.apparmor.d",
        file_path="/etc/apparmor.d/brave.apparmor.d",
        profile_name="brave",
        attachment="",
        flags=["complain"],
    )
    app = DesktopApp(
        app_id="brave-browser", desktop_filename="b.desktop", desktop_path="", name="Brave", binary_name="brave"
    )
    assert target_profile([helper, real], app) is real  # named after the binary
    app.running_pids = [(1, "brave-sandbox (complain)")]
    assert target_profile([real, helper], app) is helper  # the kernel says which one applies
    app.running_pids = [(1, "brave//&helper (complain)")]
    assert target_profile([helper, real], app) is real


def test_mcp_omits_denials_from_disabled_apparmor_profiles(inbox, monkeypatch) -> None:
    from blocker import mcp_server
    from blocker.backends import log_tuner
    from blocker.models import AppArmorProfile, DesktopApp

    sg.set_mcp_enabled(True)
    disabled = AppArmorProfile(
        filename="brave",
        file_path="/etc/apparmor.d/brave",
        profile_name="brave",
        attachment="",
        is_disabled=True,
    )
    active = AppArmorProfile(
        filename="brave.apparmor.d",
        file_path="/etc/apparmor.d/brave.apparmor.d",
        profile_name="brave",
        attachment="",
        flags=[],
    )
    app = DesktopApp(
        app_id="brave-browser",
        desktop_filename="brave-browser.desktop",
        desktop_path="/usr/share/applications/brave-browser.desktop",
        name="Brave",
        binary_name="brave",
        matched_apparmor=["brave", "brave.apparmor.d"],
    )
    monkeypatch.setattr(mcp_server, "_apparmor", lambda: True)
    monkeypatch.setattr(
        mcp_server,
        "_cache",
        {"at": 1e18, "apps": [app], "profiles": {"brave": disabled, "brave.apparmor.d": active}},
    )
    monkeypatch.setattr(
        log_tuner,
        "scan_apparmor_log_suggestions",
        lambda window_days=7: {
            "brave": [
                log_tuner.AppArmorLogSuggestion(
                    profile="brave",
                    event_type="DENIED",
                    operation="open",
                    target_display="/tmp/test",
                    suggested_rule="/tmp/test r,",
                    count=2,
                )
            ]
        },
    )
    out = mcp_server.get_app_confinement("brave-browser")
    by_prof = {a["profile"]: a["recent_denials"] for a in out["apparmor"]}
    assert by_prof["brave"] == []
    assert len(by_prof["brave.apparmor.d"]) == 1
