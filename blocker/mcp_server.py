"""`blocker-mcp`: opt-in MCP server so an AI assistant can *suggest* confinement for apps.

Read-only tools describe installed apps and their current Bubblewrap confinement, plus AppArmor
where AppArmor is usable on this machine (otherwise AppArmor is never mentioned or accepted).
`suggest_confinement` validates a restricted settings vocabulary and drops it in Blocker's
suggestion inbox. Nothing is applied: the user reviews suggestions in the Blocker GUI, which
loads them into the normal editors (save for Bubblewrap; diff review + Polkit for AppArmor).

Every tool refuses to work until suggestions are turned on in Blocker's settings, so no
app data leaves the machine before the user opts in. No tool can change that setting, and no
suggestion is ever accepted automatically: the user accepts each one individually after
reviewing its diff.

Install the optional dependency (`pip install 'blocker[mcp]'` or your distro's python-mcp) and
register `blocker-mcp` as a stdio server in your MCP client.
"""

from __future__ import annotations

import dataclasses
import sys
import time
from typing import Any

from blocker import __version__
from blocker import suggestions as inbox

_INSTRUCTIONS = (
    "Blocker manages Linux desktop app confinement ({layers}). "
    "Use list_apps and get_app_confinement to understand an app, then call suggest_confinement with "
    "the least access the app needs for its job and a short plain-language rationale. Suggestions are "
    "only queued: the user reviews each one's diff in Blocker and accepts it individually. Make one "
    "focused suggestion per app, do not suggest loosening access unless the app clearly needs it, and "
    "say so in the rationale."
)
APPARMOR_UNAVAILABLE = "Only Bubblewrap settings can be suggested on this machine."


def instructions(apparmor: bool) -> str:
    if apparmor:
        return _INSTRUCTIONS.format(layers="Bubblewrap sandboxes and AppArmor profiles")
    return _INSTRUCTIONS.format(layers="Bubblewrap sandboxes") + " " + APPARMOR_UNAVAILABLE


def _apparmor() -> bool:
    if "apparmor" not in _cache:
        from blocker.backends.mac import detect_mac_support

        _cache["apparmor"] = detect_mac_support().apparmor
    return bool(_cache["apparmor"])


_cache: dict[str, Any] = {"at": 0.0, "apps": []}
DISABLED = (
    "Blocker's MCP suggestions are switched off. The user can turn them on in "
    "Blocker's settings; nothing is shared until then."
)


class SuggestionsDisabledError(RuntimeError):
    pass


def _require_enabled() -> None:
    if not inbox.mcp_enabled():
        raise SuggestionsDisabledError(DISABLED)


def _apps() -> list:
    if time.monotonic() - _cache["at"] > 60:
        from blocker.backends.apparmor import load_all_profiles
        from blocker.backends.desktop_apps import discover_desktop_apps
        from blocker.backends.ufw import load_ufw_state

        profiles = load_all_profiles() if _apparmor() else []
        _cache["profiles"] = {p.filename: p for p in profiles}
        _cache["apps"] = discover_desktop_apps(profiles, load_ufw_state().app_presets)
        _cache["at"] = time.monotonic()
    return _cache["apps"]


def _find(app_id: str):
    for app in _apps():
        if app.app_id == app_id:
            return app
    raise ValueError(f"Unknown app_id {app_id!r}; call list_apps first")


def list_apps(unconfined_only: bool = False) -> list[dict]:
    """List installed desktop apps with a one-line confinement summary."""
    _require_enabled()
    out = []
    for app in _apps():
        sandboxed = app.is_bwrap_overridden
        confined = bool(app.matched_apparmor)
        if unconfined_only and (sandboxed or confined):
            continue
        row = {
            "app_id": app.app_id,
            "name": app.name,
            "categories": app.categories,
            "binary": app.binary_name,
            "uses_network": app.net_report.uses_network,
            "bubblewrap_launcher": sandboxed,
        }
        if _apparmor():
            row["apparmor_profiles"] = app.matched_apparmor
        out.append(row)
    return out


def get_app_confinement(app_id: str) -> dict:
    """Current Bubblewrap profile for one app, plus AppArmor mode, overrides and recent denials
    where AppArmor is available on this machine."""
    from blocker.backends.bwrap import load_bwrap_profile
    from blocker.backends.log_tuner import scan_apparmor_log_suggestions

    _require_enabled()
    app = _find(app_id)
    bw_profile = load_bwrap_profile(app)
    bw = dataclasses.asdict(bw_profile)
    for private in ("exec_cmd", "extra_binds", "custom_args", "desktop_filename"):
        bw.pop(private, None)
    profiles = _cache.get("profiles", {})
    aa = []
    denials = scan_apparmor_log_suggestions(window_days=7) if _apparmor() else {}
    for fname in app.matched_apparmor if _apparmor() else []:
        prof = profiles.get(fname)
        if prof is None:
            continue
        ov = dataclasses.asdict(prof.managed_overrides)
        ov.pop("custom_paths", None)
        ov.pop("extra_raw_rules", None)
        prof_denials = [] if prof.is_disabled else denials.get(prof.profile_name, [])[:20]
        aa.append(
            {
                "profile": fname,
                "mode": prof.mode.value,
                "managed_overrides": ov,
                "recent_denials": [
                    {"event": d.event_type, "operation": d.operation, "target": d.target_display, "count": d.count}
                    for d in prof_denials
                ],
            }
        )
    settings: dict[str, Any] = {
        "bwrap_bool": list(inbox.BWRAP_BOOL_KEYS),
        "bwrap_enum": {k: list(v) for k, v in inbox.BWRAP_ENUM_KEYS.items()},
        "bwrap_xdg_folders": "map of Downloads/Documents/Pictures/Music/Videos/Desktop to none|ro|rw",
    }
    from blocker.permissions import as_dicts, launch_mode, launch_summary, permission_rows
    from blocker.suggestion_apply import target_profile

    launch = launch_mode(wrapped=app.is_bwrap_overridden, saved=app.has_saved_bwrap)
    aa_target = (
        target_profile([p for f in app.matched_apparmor if (p := profiles.get(f))], app) if _apparmor() else None
    )
    out = {
        "app_id": app.app_id,
        "name": app.name,
        "categories": app.categories,
        "mime_types": app.mime_types[:20],
        "network_signals": app.net_report.signals[:10],
        "permissions_summary": launch_summary(app.name, launch, aa_target),
        "permissions": as_dicts(permission_rows(bw_profile, launch, aa_target, app)),
        "bubblewrap": bw,
        "suggestable_settings": settings,
    }
    from blocker import policy, policy_render

    if policy_render.policy_enabled():
        try:
            res = policy_render.resolve(app.app_id, app.binary_name)
            out["policy"] = {
                "files": [f.rsplit("/", 1)[-1] for f in res.files],
                "locked_by_admin": sorted(res.locked),  # suggestions cannot loosen these
            }
        except (policy.PolicyError, OSError):
            pass
    if _apparmor():
        out["apparmor"] = aa
        settings["apparmor_mode"] = list(inbox.AA_MODES)
        settings["apparmor_bool"] = list(inbox.AA_BOOL_KEYS)
        settings["apparmor_xdg_access"] = "map of folder to default|deny|allow_ro|allow_rw"
    return out


def suggest_confinement(app_id: str, rationale: str, bwrap: dict | None = None, apparmor: dict | None = None) -> dict:
    """Queue a suggestion. It appears as "AI suggestion" in Blocker; the user reviews its diff and
    accepts or dismisses it individually. Nothing is applied by this call."""
    if not inbox.mcp_enabled():
        return {"queued": False, "reason": DISABLED}
    if apparmor and not _apparmor():
        raise ValueError(APPARMOR_UNAVAILABLE)
    _find(app_id)
    sug = inbox.create_suggestion(app_id, rationale, bwrap, apparmor, client="mcp")
    inbox.save_suggestion(sug)
    return {"queued": True, "suggestion_id": sug.id, "note": "Shown to the user as an AI suggestion to review."}


def list_pending_suggestions() -> list[dict]:
    """Suggestions waiting for review (ids, apps and settings only)."""
    _require_enabled()
    aa = _apparmor()
    return [
        {"id": s.id, "app_id": s.app_id, "bwrap": s.bwrap, **({"apparmor": s.apparmor} if aa else {})}
        for s in inbox.list_suggestions()
        if s.status == "pending" and (aa or s.bwrap)
    ]


def build_server():
    try:
        from mcp.server.mcpserver import MCPServer  # mcp >= 2
    except ImportError:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP as MCPServer  # type: ignore[no-redef]
    from mcp.types import ToolAnnotations

    server = MCPServer("blocker", instructions=instructions(_apparmor()))
    ro = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
    server.tool(annotations=ro)(list_apps)
    server.tool(annotations=ro)(get_app_confinement)
    server.tool(annotations=ro)(list_pending_suggestions)
    server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False))(
        suggest_confinement
    )
    return server


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if "--version" in args:
        print(f"blocker-mcp {__version__}")
        return 0
    try:
        server = build_server()
    except ImportError:
        sys.stderr.write(
            "blocker-mcp needs the optional 'mcp' package: pip install 'blocker[mcp]' "
            "(or your distribution's python-mcp).\n"
        )
        return 1
    server.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
