"""One summary of where this machine stands: layers, policy files, the plan, coverage and health.

`blockerctl --status` prints it; `--status --json` gives the same data to scripts and timers.
"""

from __future__ import annotations

import time
from collections import Counter
from typing import Any

from blocker import exits
from blocker.i18n import count
from blocker.models import AppArmorMode, AppArmorProfile, DesktopApp
from blocker.plan import LAYER_LABELS, Plan, recorded_modes


def status_report(
    apps: list[DesktopApp],
    profiles: dict[str, AppArmorProfile],
    plan: Plan,
    *,
    bwrap_ok: bool,
    bwrap_blocked: bool = False,
    apparmor_ok: bool,
    selinux: str = "",
    firewall: str,
    last_change: Any = None,
    risks: dict[str, Any] | None = None,
    lost: Any = None,
) -> dict[str, Any]:
    from blocker import policy, policy_render
    from blocker.selfcheck import blocker_version

    store = policy_render.get_store() if policy_render.policy_enabled() else None
    by_layer = Counter(pf.layer for pf in store.files) if store is not None else Counter()
    enabled = [p for p in profiles.values() if not p.is_disabled]
    modes = Counter(p.mode.value for p in enabled)
    report: dict[str, Any] = {
        "version": blocker_version(),
        "layers": {
            "bubblewrap": bwrap_ok,
            "bubblewrap_blocked": bwrap_blocked,  # installed, but the system stops it (backends.userns)
            "apparmor": apparmor_ok,
            "selinux": selinux,  # "enforcing", "permissive" or "" where Blocker doesn't use it
            "firewall": firewall,
        },
        "policy": {
            "enabled": store is not None,
            "files": dict(by_layer),
            "errors": list(store.errors) if store is not None else [],
            "directory": str(policy.user_policy_dir()),
            "every_launch": sum(1 for a in apps if a.policy_sandbox == "every-launch"),
        },
        "plan": {
            "changes": len(plan.items),
            "needs_password": len(plan.root_items),
            "by_layer": plan.by_layer(),
            "digest": plan.digest,
            "notes": list(plan.notes),
        },
        "coverage": {
            "wrapped": sum(1 for a in apps if a.is_bwrap_overridden),
            "outside_sandbox": {a.app_id: len(a.outside_sandbox) for a in apps if a.outside_sandbox},
            "stale_launchers": {a.app_id: a.launcher_stale for a in apps if a.launcher_stale},
        },
        "health": {
            "broken_profiles": sorted(p.filename for p in enabled if p.readable and not p.is_healthy),
            "unreadable_profiles": sorted(p.filename for p in enabled if not p.readable),
            "stale_copies": sorted(p.filename for p in profiles.values() if p.copy_of and p.copy_stale),
            "apparmor_log": "",
        },
        "last_change": None,
    }
    if lost is not None:  # AppArmor worked before, and you haven't said that it's meant to be off
        here = {a.app_id for a in apps}
        report["health"]["apparmor_lost"] = {
            "what": lost.how,
            "worked": time.strftime("%Y-%m-%d %H:%M", time.localtime(lost.note.seen)),
            "apps": sorted(a for a in lost.note.apps if a in here),
            "reason": lost.reason,
            "steps": list(lost.steps),
        }
    if risks is not None:
        by_score = sorted(risks.items(), key=lambda kv: (-kv[1].score, kv[0]))
        levels = Counter(r.level for r in risks.values())
        report["risk"] = {
            "high": [app_id for app_id, r in by_score if r.level == "high"],
            "medium": levels.get("medium", 0),
            "low": levels.get("low", 0),
        }
    if apparmor_ok:
        from blocker.backends.audit_log import audit_log_state
        from blocker.backends.enforce_advisor import scan_complain_activity

        audit = audit_log_state()
        report["health"]["apparmor_log"] = "unreadable" if audit.blind else "auditd" if audit.running else "journal"
        if audit.running and not audit.blind:  # reading it also extends Blocker's notes of it
            from blocker.backends import log_digest

            watched = scan_complain_activity(7).watched_since or time.time()
            report["health"]["apparmor_log_watched_hours"] = round((time.time() - watched) / 3600, 1)
            report["health"]["apparmor_log_loud"] = [
                {"profile": prof, "per_day": round(per_day), "share": round(share, 2)}
                for prof, per_day, share in log_digest.loud_profiles(log_digest.update())
            ]
        report["layers"]["apparmor_profiles"] = {
            "enforce": modes.get(AppArmorMode.ENFORCE.value, 0),
            "complain": modes.get(AppArmorMode.COMPLAIN.value, 0),
            "unconfined": modes.get(AppArmorMode.UNCONFINED.value, 0),
            "disabled": len(profiles) - len(enabled),
            "modes_recorded": len(recorded_modes()),
        }
    if selinux:
        report["layers"]["selinux_apps"] = {
            a.app_id: {"limits": s.limits, "log_only": s.log_only, "missing": s.missing}
            for a in apps
            if (s := a.selinux) is not None and (s.limits or s.missing)
        }
    if last_change is not None:
        report["last_change"] = {
            "id": last_change.id,
            "when": time.strftime("%Y-%m-%d %H:%M", time.localtime(last_change.created_at)),
            "title": last_change.title,
            "status": last_change.status,
            "txid": last_change.txid or "",
        }
    return report


def exit_code(report: dict[str, Any]) -> int:
    cov, health = report["coverage"], report["health"]
    if health.get("apparmor_lost"):
        return exits.PROBLEMS
    if cov["outside_sandbox"] or cov["stale_launchers"] or health["broken_profiles"] or report["policy"]["errors"]:
        return exits.PROBLEMS
    return exits.CHANGES if report["plan"]["changes"] else exits.OK


def _few(names: list[str], n: int = 4) -> str:
    return ", ".join(names[:n]) + (f" and {len(names) - n} more" if len(names) > n else "")


def format_status(report: dict[str, Any]) -> str:
    lay, pol, plan, cov, health = (report[k] for k in ("layers", "policy", "plan", "coverage", "health"))
    lines = [f"Blocker {report['version']}"]

    ready = "blocked by this system" if lay.get("bubblewrap_blocked") else "ready"
    parts = [f"Bubblewrap {ready if lay['bubblewrap'] else 'missing'}"]
    if lay["apparmor"]:
        aa = lay["apparmor_profiles"]
        recorded = f", {aa['modes_recorded']} modes recorded" if aa["modes_recorded"] else ""
        parts.append(f"AppArmor ({aa['enforce']} enforce, {aa['complain']} complain{recorded})")
    if lay.get("selinux"):
        held = lay["selinux_apps"].values()
        parts.append(f"SELinux ({lay['selinux']}, {count(sum(1 for s in held if s['limits']), 'app')} limited)")
    parts.append(f"firewall: {lay['firewall']}")
    lines.append("Layers:    " + " · ".join(parts))

    if not pol["enabled"]:
        lines.append("Policy:    off (BLOCKER_NO_POLICY is set)")
    else:
        files = pol["files"]
        counted = ", ".join(f"{n} {layer}" for layer, n in sorted(files.items())) or "none yet"
        lines.append(f"Policy:    files: {counted} · {count(pol['every_launch'], 'app')} set to sandbox every launch")
        lines += [f"           ⚠ {e}" for e in pol["errors"]]

    if not plan["changes"]:
        lines.append("Plan:      in sync")
    else:
        layers = ", ".join(f"{n} {LAYER_LABELS.get(k, k).lower()}" for k, n in plan["by_layer"].items())
        pw = f"; {plan['needs_password']} need your password" if plan["needs_password"] else ""
        lines.append(f"Plan:      {count(plan['changes'], 'change')} ({layers}{pw}). See blockerctl plan")
    lines += [f"           note: {n}" for n in plan["notes"]]

    if not cov["wrapped"]:
        lines.append("Coverage:  no launchers wrapped")
    elif not cov["outside_sandbox"] and not cov["stale_launchers"]:
        lines.append(f"Coverage:  {count(cov['wrapped'], 'wrapped app')}, every running instance inside its sandbox")
    else:
        lines.append(f"Coverage:  {count(cov['wrapped'], 'wrapped app')}. See blockerctl coverage")
        lines += [f"           ⚠ {app}: {count(n, 'instance')} outside" for app, n in cov["outside_sandbox"].items()]
        lines += [f"           ⚠ {app}: launch command out of date" for app in cov["stale_launchers"]]

    if gone := health.get("apparmor_lost"):
        if gone["what"] == "no-tools":
            text = "AppArmor's tools are gone: its profiles hold until the next start"
        else:
            text = f"AppArmor {'is off' if gone['what'] == 'off' else 'holds nothing'}, and worked {gone['worked']}"
        if gone["apps"]:
            text += f". It held {count(len(gone['apps']), 'app')}: {_few(gone['apps'])}"
        lines += [f"Health:    ⚠ {text}.", "           See blockerctl apparmor"]
    for app, s in lay.get("selinux_apps", {}).items():
        if s["missing"]:
            gone = ", ".join(s["missing"])
            lines.append(f"Health:    ⚠ SELinux doesn't hold {gone} for {app}: apply its limits again")
    if lay["apparmor"]:
        if health["broken_profiles"]:
            lines.append(
                f"Health:    {count(len(health['broken_profiles']), 'enabled profile')} with missing include files: "
                + _few(health["broken_profiles"])
            )
        else:
            lines.append("Health:    every enabled profile has its includes")
        if health.get("unreadable_profiles"):
            lines.append(
                f"           {count(len(health['unreadable_profiles']), 'profile')} only root can read, so Blocker "
                "can't check or edit them (they still load): " + _few(health["unreadable_profiles"])
            )
        if health["stale_copies"]:
            lines.append("           copies behind their packaged profile: " + _few(health["stale_copies"]))
        hours = health.get("apparmor_log_watched_hours")
        if hours is not None and hours < 7 * 24:
            lines.append(
                f"           AppArmor's log watched for {hours:.0f} of the {7 * 24} hours the Enforce check wants "
                "(auditd keeps only the newest part; run Blocker or this daily)"
            )
        for loud in health.get("apparmor_log_loud") or []:
            lines.append(
                f"           {loud['profile']} wrote {loud['share']:.0%} of AppArmor's log lately "
                f"({loud['per_day']:,} messages a day), pushing other profiles' messages out before Blocker "
                "reads them: allow or keep blocked what it's suggested on the AppArmor page, or set it "
                "unconfined if it runs everything (a terminal or build tool)"
            )
        if health.get("apparmor_log") == "unreadable":
            lines.append(
                "           ⚠ AppArmor's log is in /var/log/audit, readable only by root: Blocker can't tell "
                "whether a profile is ready to enforce (fix it on the AppArmor page; if you did, the audit "
                "package made the folder root-only again at boot, and fixing it again keeps it readable)"
            )

    risk = report.get("risk")
    if risk is not None:
        high = f" ({_few(risk['high'])})" if risk["high"] else ""
        lines.append(
            f"Risk:      {len(risk['high'])} high{high}, {risk['medium']} medium, {risk['low']} low. "
            "See blockerctl risk"
        )

    last = report["last_change"]
    if last:
        tx = f" (transaction {last['txid']})" if last["txid"] else ""
        lines.append(f"Last:      #{last['id']} {last['when']} {last['title']} [{last['status']}]{tx}")
    return "\n".join(lines)
