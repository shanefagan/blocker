"""Qt-free command line for Blocker (`blockerctl`, and `blocker --<option>`).

Nothing here imports PySide6, so it works on headless machines, over SSH and from timers.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

from blocker import selfcheck
from blocker.backends.history_db import HistoryDB
from blocker.i18n import count

SIGNATURE_NAMESPACE = "blocker-rules"


def build_parser(prog: str = "blockerctl") -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=prog, description="Blocker: application confinement workbench")
    act = p.add_mutually_exclusive_group()
    act.add_argument("--version", action="store_true", help="print the installed version")
    act.add_argument(
        "--check-install",
        action="store_true",
        help="check every module imports (and, with the app installed, its window builds offscreen)",
    )
    act.add_argument("--history", action="store_true", help="list recent recorded security changes")
    act.add_argument("--revert-last", action="store_true", help="revert the most recent active change")
    act.add_argument("--revert-problematic", action="store_true", help="revert all changes flagged as problematic")
    act.add_argument("--revert", metavar="ID", help="revert a specific change by ID")
    act.add_argument("--export-rules", metavar="DIR_OR_JSON", help="export personal bwrap, AppArmor & UFW rules")
    act.add_argument("--import-rules", metavar="DIR_OR_JSON", help="show (and with --yes apply) a ruleset")
    act.add_argument("--lint-bwrap", metavar="APP_ID", help="check a saved Bubblewrap profile for weak settings")
    act.add_argument("--probe", metavar="APP_ID", help="run the escape probe inside an app's saved sandbox")
    act.add_argument("--permissions", metavar="APP_ID", help="list an app's permissions and what enforces each")
    act.add_argument(
        "--cat-policy", metavar="APP_ID", help="print an app's merged policy and the file behind each value"
    )
    act.add_argument("--check-policy", action="store_true", help="validate every policy file and preset")
    act.add_argument(
        "--coverage", action="store_true", help="list sandboxed apps running outside their sandbox (exit 3 if any)"
    )
    act.add_argument(
        "--status", action="store_true", help="summarise layers, policy, plan, coverage and health (exit 2/3)"
    )
    act.add_argument(
        "--digest",
        action="store_true",
        help="read what's new in AppArmor's log into Blocker's summary (run by the background job)",
    )
    act.add_argument(
        "--risk",
        nargs="?",
        const="",
        metavar="APP_ID",
        help="rate apps low, medium or high risk and say why (or one app, with its incoming ports)",
    )
    act.add_argument(
        "--plan", action="store_true", help="list the changes that make the system match its policy (exit 2 if any)"
    )
    act.add_argument(
        "--apply",
        nargs="?",
        const="",
        metavar="PLAN_JSON",
        help="apply the plan (or a plan saved with --plan --out, if the system has not changed since)",
    )
    p.add_argument(
        "--json", action="store_true", help="with --coverage, --permissions, --plan, --risk or --status: print JSON"
    )
    p.add_argument("--diff", action="store_true", help="with --plan or --apply: show each file change as a diff")
    p.add_argument("--out", metavar="FILE", help="with --plan: also save the plan as JSON for --apply")
    p.add_argument(
        "--yes", action="store_true", help="with --import-rules: apply instead of a dry run; with --apply: don't ask"
    )
    p.add_argument("--force", action="store_true", help="with --revert*: overwrite files changed since")
    p.add_argument(
        "--allow-dangerous", action="store_true", help="with --import-rules: accept profiles that weaken sandboxes"
    )
    p.add_argument("--sign-key", metavar="SSH_KEY", help="with --export-rules (.json): write an ssh signature")
    p.add_argument(
        "--allowed-signers", metavar="FILE", help="with --import-rules (.json): require a valid ssh signature"
    )
    p.add_argument("--signer", default="blocker", help="signer identity for --allowed-signers (default: blocker)")
    p.add_argument("--page", choices=["apps", "radar", "apparmor", "ufw", "history", "posture"], help="GUI start page")
    return p


def wants_cli(ns: argparse.Namespace) -> bool:
    return any(
        (
            ns.version,
            ns.check_install,
            ns.history,
            ns.revert_last,
            ns.revert_problematic,
            ns.revert,
            ns.export_rules,
            ns.import_rules,
            ns.lint_bwrap,
            ns.probe,
            ns.risk is not None,
            ns.digest,
            ns.coverage,
            ns.permissions,
            ns.cat_policy,
            ns.check_policy,
            ns.status,
            ns.plan,
            ns.apply is not None,
        )
    )


# ---------------------------------------------------------------------------
def _history() -> int:
    db = HistoryDB()
    db.scan_system_for_problematic_changes()
    records = db.list_changes(limit=50)
    if not records:
        print(f"No recorded changes in {db.path}")
        return 0
    for r in records:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r.created_at))
        flag = f"[{r.status.upper()}]"
        extra = f" — {r.problem_reason}" if r.problem_reason and r.status == "problematic" else ""
        tx = f" tx={r.txid}" if r.txid else ""
        print(f"#{r.id:<4} {ts}  {r.layer:<8} {r.subject:<20} {flag:<13} {r.title}{extra}{tx}")
    return 0


def _revert(target: str, *, force: bool) -> int:
    db = HistoryDB()
    db.scan_system_for_problematic_changes()
    if target == "last":
        records = [r for r in db.list_changes(limit=50) if r.can_revert and r.is_revert_of is None]
        if not records:
            print("No active changes available to revert.")
            return 0
        change_id = records[0].id
    elif target == "problematic":
        probs = [r for r in db.list_changes(limit=100) if r.status == "problematic" and r.can_revert]
        if not probs:
            print("No problematic changes found.")
            return 0
        failed = 0
        for rec in probs:
            ok, msg = db.revert_change(rec.id, force=force)
            print(msg)
            failed += 0 if ok else 1
        return 1 if failed else 0
    else:
        try:
            change_id = int(target.lstrip("#"))
        except ValueError:
            sys.stderr.write(f"Invalid change ID: {target}\n")
            return 2
    ok, msg = db.revert_change(change_id, force=force)
    (sys.stdout if ok else sys.stderr).write(msg + "\n")
    return 0 if ok else 1


def _ssh_keygen() -> str:
    exe = shutil.which("ssh-keygen")
    if not exe:
        raise FileNotFoundError("ssh-keygen not found (install OpenSSH) for bundle signatures")
    return exe


def sign_file(path: Path, key: Path) -> Path:
    subprocess.run([_ssh_keygen(), "-Y", "sign", "-f", str(key), "-n", SIGNATURE_NAMESPACE, str(path)], check=True)
    return path.with_name(path.name + ".sig")


def verify_file(path: Path, allowed_signers: Path, signer: str) -> bool:
    sig = path.with_name(path.name + ".sig")
    if not sig.is_file():
        return False
    with path.open("rb") as fh:
        res = subprocess.run(
            [
                _ssh_keygen(),
                "-Y",
                "verify",
                "-f",
                str(allowed_signers),
                "-I",
                signer,
                "-n",
                SIGNATURE_NAMESPACE,
                "-s",
                str(sig),
            ],
            stdin=fh,
            capture_output=True,
            check=False,
        )
    return res.returncode == 0


def _export(raw_target: str, sign_key: str | None) -> int:
    from blocker.backends.sync_bundle import collect_local_ruleset, export_bundle_to_file, sync_bundle_to_folder

    target = Path(raw_target).expanduser()
    bundle = collect_local_ruleset()
    if target.suffix.lower() == ".json":
        export_bundle_to_file(bundle, target)
        if sign_key:
            print(f"Signed: {sign_file(target, Path(sign_key).expanduser())}")
    else:
        if sign_key:
            sys.stderr.write("--sign-key needs a .json export target\n")
            return 2
        sync_bundle_to_folder(bundle, target)
    print(f"Exported {bundle.summary_counts()} to {target}")
    return 0


def _import(raw_source: str, ns: argparse.Namespace) -> int:
    from blocker.backends.bwrap import profile_path_for
    from blocker.backends.polkit import ChangeQueue
    from blocker.backends.sync_bundle import (
        bwrap_lint_for_json,
        load_bundle_from_file,
        load_bundle_from_folder,
        stage_and_apply_bundle,
    )

    src = Path(raw_source).expanduser()
    if ns.allowed_signers:
        if src.is_dir():
            sys.stderr.write("Signature checks need a single .json bundle\n")
            return 2
        if not verify_file(src, Path(ns.allowed_signers).expanduser(), ns.signer):
            sys.stderr.write(f"Refusing {src}: missing or invalid signature ({src.name}.sig)\n")
            return 3
    try:
        bundle = load_bundle_from_folder(src) if src.is_dir() else load_bundle_from_file(src)
    except (OSError, ValueError, KeyError) as exc:
        sys.stderr.write(f"Failed to load ruleset from {src}: {exc}\n")
        return 1

    db = HistoryDB()
    queue = ChangeQueue(db=db)
    if not ns.yes:
        print(f"Dry run: nothing will change. Re-run with --yes to apply.\n\nBundle from {bundle.hostname or '?'}")
        for _fname, content in bundle.bwrap_profiles.items():
            parsed = json.loads(content)
            dest = profile_path_for(str(parsed.get("app_id", "")))
            cur = dest.read_text(encoding="utf-8", errors="replace") if dest.exists() else ""
            state = "unchanged" if cur == content else ("update" if cur else "new")
            print(f"  bwrap {parsed.get('app_id')}: {state}")
            for sev, msg in bwrap_lint_for_json(parsed):
                print(f"    [{sev}] {msg}")
        from blocker import policy, policy_render

        for name, content in bundle.policies.items():
            dest = policy.user_policy_dir() / name
            cur = dest.read_text(encoding="utf-8", errors="replace") if dest.exists() else ""
            state = "unchanged" if cur == content else ("update" if cur else "new")
            print(f"  policy {name}: {state}")
            for sev, msg in policy_render.lint_policy_text(name, content):
                print(f"    [{sev}] {msg}")
        stage_and_apply_bundle(bundle, queue, db, apply_bwrap=False)
        print("\n" + queue.format_diff_preview())
        return 0

    bw_n, priv_n, notes = stage_and_apply_bundle(bundle, queue, db, allow_dangerous_bwrap=ns.allow_dangerous)
    for n in notes:
        print(n)
    if priv_n > 0:
        ok, msg, _ = queue.apply_via_pkexec()
        (sys.stdout if ok else sys.stderr).write(msg + "\n")
        return 0 if ok else 1
    _ = bw_n
    return 0


def _lint(app_id: str) -> int:
    from blocker.backends.bwrap import lint_bwrap_profile, load_bwrap_profile_by_id

    prof = load_bwrap_profile_by_id(app_id)
    if prof is None:
        sys.stderr.write(f"No saved Bubblewrap profile for {app_id}\n")
        return 1
    findings = lint_bwrap_profile(prof)
    for sev, msg in findings:
        print(f"[{sev}] {msg}")
    if not findings:
        print("No weak settings found.")
    return 1 if any(sev == "danger" for sev, _ in findings) else 0


def _probe(app_id: str) -> int:
    from blocker.backends.bwrap import load_bwrap_profile_by_id
    from blocker.backends.sandbox_probe import format_results, run_probe

    prof = load_bwrap_profile_by_id(app_id)
    if prof is None:
        sys.stderr.write(f"No saved Bubblewrap profile for {app_id}\n")
        return 1
    try:
        results = run_probe(prof)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.stderr.write(f"Probe failed: {exc}\n")
        return 2
    print(format_results(results))
    return 1 if any(r.status == "fail" for r in results) else 0


def coverage_report(apps: list, *, as_json: bool = False) -> tuple[str, int]:
    """Text (or JSON) for --coverage and its exit code: 0 all covered, 3 an instance is outside."""
    wrapped = [a for a in apps if a.is_bwrap_overridden]
    gaps = [a for a in wrapped if a.outside_sandbox]
    stale = [a for a in apps if a.launcher_stale]
    code = 3 if gaps or stale else 0
    if as_json:
        data = {
            "wrapped_apps": [a.app_id for a in wrapped],
            "outside_sandbox": {
                a.app_id: [{"pid": g.pid, "started_by": g.started_by, "unit": g.unit} for g in a.outside_sandbox]
                for a in gaps
            },
            "stale_launchers": {a.app_id: a.launcher_stale for a in stale},
        }
        return json.dumps(data, indent=2), code
    if not wrapped and not stale:
        return "No app launchers are wrapped by Blocker, so there is nothing to check.", code
    lines = [f"{count(len(wrapped), 'app')} launch through Blocker's sandbox."]
    if not gaps and not stale:
        lines.append("Every running instance of them is inside its sandbox.")
    lines += [
        f"⚠ {a.name} ({a.app_id}): Blocker's copy of its launch command is out of date; the system now runs "
        f"{a.launcher_stale}"
        for a in stale
    ]
    for a in gaps:
        lines.append(f"⚠ {a.name} ({a.app_id}): {count(len(a.outside_sandbox), 'instance')} outside its sandbox")
        lines += [f"    PID {g.pid}, started from {g.started_by}" for g in a.outside_sandbox]
    return "\n".join(lines), code


def _discover() -> tuple[list, dict]:
    """Installed apps (with sandbox coverage) and AppArmor profiles by file, when AppArmor is usable."""
    from blocker.backends.apparmor import load_all_profiles, scan_running_processes
    from blocker.backends.coverage import apply_coverage
    from blocker.backends.desktop_apps import discover_desktop_apps
    from blocker.backends.mac import detect_mac_support
    from blocker.backends.ufw import load_ufw_state

    profiles = load_all_profiles() if detect_mac_support().apparmor else []
    apps = discover_desktop_apps(profiles, load_ufw_state().app_presets, scan_running_processes())
    apply_coverage(apps)
    return apps, {p.filename: p for p in profiles}


def _permissions(app_id: str, *, as_json: bool) -> int:
    from blocker.backends.bwrap import load_bwrap_profile
    from blocker.permissions import as_dicts, enforced_label, launch_mode, launch_summary, permission_rows
    from blocker.suggestion_apply import target_profile

    apps, profiles = _discover()
    app = next((a for a in apps if a.app_id == app_id), None)
    if app is None:
        sys.stderr.write(f"Unknown app {app_id}; app IDs are desktop file names without .desktop\n")
        return 1
    launch = launch_mode(wrapped=app.is_bwrap_overridden, saved=app.has_saved_bwrap)
    aa = target_profile([p for f in app.matched_apparmor if (p := profiles.get(f))], app)
    rows = permission_rows(load_bwrap_profile(app), launch, aa)
    summary = launch_summary(app.name, launch, aa, len(app.outside_sandbox))
    if as_json:
        from blocker.backends.inbound import load_firewall_view
        from blocker.backends.risk import app_risk

        risk, inbound = app_risk(app, profiles, load_firewall_view())
        doc = {
            "app_id": app.app_id,
            "summary": summary,
            "risk": risk.as_dict(),
            "inbound": [p.as_dict() for p in inbound.ports],
            "permissions": as_dicts(rows),
        }
        print(json.dumps(doc, indent=2))
        return 0
    print(summary)
    group = ""
    for r in rows:
        if r.group != group:
            group = r.group
            print(f"\n{group}")
        note = f"  ({r.note})" if r.note else ""
        print(f"  {r.label:<44} {r.access:<24} {enforced_label(r)}{note}")
    return 0


def _cat_policy(app_id: str) -> int:
    from blocker import policy, policy_render
    from blocker.backends.bwrap import profile_path_for
    from blocker.backends.desktop_apps import find_desktop_entry

    store = policy.load_store()
    entry = find_desktop_entry(app_id)
    res = store.resolve(app_id, entry.binary_name if entry else "")
    defaults = policy_render.policy_from_bwrap(policy_render.app_defaults(app_id))
    defaults.setdefault("sandbox", "on-demand")
    print(policy.cat_policy(res, defaults=defaults))

    if not policy_render.user_policy_path(app_id).exists() and profile_path_for(app_id).exists():
        print(
            f"# note: {profile_path_for(app_id)} holds a saved sandbox that is not a policy yet; "
            "Blocker moves it into one the first time it loads the app"
        )
    for err in store.errors:
        sys.stderr.write(f"error: {err}\n")
    return 1 if store.errors or res.warnings else 0


def _check_policy() -> int:
    from blocker import policy

    store = policy.load_store()
    files = [str(pf.path) for pf in store.files]
    presets = [str(pf.path) for pf in store.presets.values()]
    for path in files + presets:
        print(f"ok     {path}")
    for err in store.errors:
        print(f"error  {err}")
    # extends and when blocks are checked per app at resolve time; try each named app once
    problems = 0
    for pf in store.files:
        app = pf.doc.get("app")
        if isinstance(app, str) and app != "*":
            res = store.resolve(app)
            for w in res.warnings:
                print(f"warn   {w}")
                problems += 1
    if not files and not presets and not store.errors:
        print("No policy files found.")
    return 1 if store.errors else (3 if problems else 0)


def _coverage(*, as_json: bool) -> int:
    apps, _profiles = _discover()
    text, code = coverage_report(apps, as_json=as_json)
    print(text)
    return code


def _current_plan() -> tuple[list, dict, object, bool]:
    from blocker.backends.bwrap import is_bwrap_available
    from blocker.backends.inbound import load_firewall_view
    from blocker.plan import build_plan

    apps, profiles = _discover()
    bwrap_ok = is_bwrap_available()
    plan = build_plan(apps, profiles, bwrap_ok=bwrap_ok, firewall=load_firewall_view())
    return apps, profiles, plan, bwrap_ok


def format_plan(plan, *, diff: bool = False) -> str:
    """Human-readable plan: one line per change, its reason, and optionally the file diffs."""
    from blocker.backends.polkit import format_actions_diff
    from blocker.plan import LAYER_LABELS

    if not plan.items:
        lines = ["In sync: the system matches its policy files and Blocker's records."]
    else:
        pw = len(plan.root_items)
        lines = [count(len(plan.items), "change") + (f", {pw} need your password:" if pw else ":")]
        for n, item in enumerate(plan.items, start=1):
            lines.append(f"{n:>3}. [{LAYER_LABELS[item.layer]}] {item.change}")
            lines.append(f"     why: {item.reason}")
            if diff and item.detail:
                lines.append(f"     does: {item.detail}")
        if diff and plan.root_items:
            lines += ["", format_actions_diff([a for i in plan.root_items for a in i.actions])]
    lines += [f"note: {n}" for n in plan.notes]
    if plan.items:
        lines.append(f"digest: {plan.digest}")
    return "\n".join(lines)


def _plan(*, as_json: bool, diff: bool, out: str | None) -> int:
    _apps, _profiles, plan, _ok = _current_plan()
    if out:
        Path(out).expanduser().write_text(json.dumps(plan.to_dict(), indent=2) + "\n", encoding="utf-8")
    print(json.dumps(plan.to_dict(), indent=2) if as_json else format_plan(plan, diff=diff))
    return 2 if plan.items else 0


def _apply(saved: str, *, assume_yes: bool, diff: bool) -> int:
    from blocker.backends.inbound import load_firewall_view
    from blocker.plan import apply_plan, build_plan, still_planned

    apps, _profiles, plan, bwrap_ok = _current_plan()
    if saved:
        try:
            want = json.loads(Path(saved).expanduser().read_text(encoding="utf-8")).get("digest", "")
        except (OSError, ValueError, AttributeError) as exc:
            sys.stderr.write(f"Could not read the saved plan {saved}: {exc}\n")
            return 1
        if want != plan.digest:
            sys.stderr.write(
                "The system or its policy files changed since that plan was made, so it was not applied. "
                "Run blockerctl --plan again.\n"
            )
            return 1
    print(format_plan(plan, diff=diff))
    if not plan.items:
        return 0
    if not assume_yes:
        if not sys.stdin.isatty():
            sys.stderr.write("Not applied: add --yes to apply without a terminal to confirm in.\n")
            return 2
        if input(f"Apply {count(len(plan.items), 'change')}? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Nothing changed.")
            return 1
    result = apply_plan(plan, apps)
    print(result.message)
    for note in result.notes:
        print(f"note: {note}")
    for item, err in result.failed:
        sys.stderr.write(f"failed: {item.change}: {err}\n")
    for problem in result.verify:
        sys.stderr.write(f"verify: {problem}\n")
    if not result.ok:
        return 1
    apps2, profiles2 = _discover()
    left = still_planned(result.applied, build_plan(apps2, profiles2, bwrap_ok=bwrap_ok, firewall=load_firewall_view()))
    for item in left:
        sys.stderr.write(f"verify: still differs after applying: {item.change}\n")
    return 4 if result.verify or left else 0


def _status(*, as_json: bool) -> int:
    from blocker.backends.inbound import load_firewall_view
    from blocker.backends.mac import detect_mac_support
    from blocker.backends.risk import app_risk
    from blocker.status import exit_code, format_status, status_report

    apps, profiles, plan, bwrap_ok = _current_plan()
    changes = HistoryDB().list_changes(limit=1)
    view = load_firewall_view()
    aa_ok = detect_mac_support().apparmor
    risks = {a.app_id: app_risk(a, profiles, view, apparmor=aa_ok)[0] for a in apps}
    report = status_report(
        apps,
        profiles,
        plan,
        bwrap_ok=bwrap_ok,
        apparmor_ok=aa_ok,
        firewall=view.backend,
        last_change=changes[0] if changes else None,
        risks=risks,
    )
    print(json.dumps(report, indent=2) if as_json else format_status(report))
    return exit_code(report)


def _digest() -> int:
    """Update Blocker's summary of AppArmor's log and say what it covers."""
    from blocker.backends import audit_log, log_digest

    state = audit_log.audit_log_state()
    digest = log_digest.update(force=True)
    now = time.time()
    since = digest.watched_since(now)
    days = sum(1 for d in digest.days.values() if d)
    if state.blind:
        print("auditd keeps AppArmor's log root-only; Blocker can't read it (see the AppArmor page)")
    elif since is None:
        print("No AppArmor log read yet")
    else:
        hours = (now - since) / 3600
        span = f"{hours:.0f} hours" if hours < 48 else f"{hours / 24:.1f} days"
        print(f"AppArmor log summarised without a gap for the last {span} ({days} days with messages kept)")
    loss = digest.recent_loss(now - 7 * 86400)
    if loss is not None:
        start, end = (time.strftime("%Y-%m-%d %H:%M", time.localtime(x)) for x in loss)
        print(f"auditd deleted log from {start} to {end} before Blocker read it")
    return 0


def _risk(app_id: str, *, as_json: bool) -> int:
    """Every app's risk level and reasons, highest first; or one app with its incoming ports."""
    from blocker.backends.inbound import load_firewall_view
    from blocker.backends.mac import detect_mac_support
    from blocker.backends.risk import app_risk

    apps, profiles = _discover()
    if app_id:
        apps = [a for a in apps if a.app_id == app_id]
        if not apps:
            sys.stderr.write(f"Unknown app {app_id}; app IDs are desktop file names without .desktop\n")
            return 1
    view = load_firewall_view()
    aa_ok = detect_mac_support().apparmor
    rated = sorted(
        ((a, *app_risk(a, profiles, view, apparmor=aa_ok)) for a in apps),
        key=lambda x: (-x[1].score, x[0].name.lower()),
    )
    if as_json:
        doc = [
            {"app_id": a.app_id, "name": a.name, **r.as_dict(), "inbound": [p.as_dict() for p in ib.ports]}
            for a, r, ib in rated
        ]
        print(json.dumps(doc[0] if app_id else doc, indent=2))
        return 0
    for a, r, ib in rated:
        print(f"{r.label:<7} {r.score:>2}  {a.name} ({a.app_id})")
        for why in r.reasons if (app_id or r.level != "low") else []:
            print(f"             {why}")
        if app_id:
            print("\nIncoming connections:" if ib.ports else "\nNot listening for connections right now.")
            for p in ib.ports:
                print(f"  {p.summary()}{'  [in policy]' if p.in_policy else ''}")
    if not app_id:
        levels = Counter(r.level for _, r, _ in rated)
        print(
            f"\n{levels['high']} high, {levels['medium']} medium, {levels['low']} low. One app in detail: --risk APP_ID"
        )
    return 0


def run(ns: argparse.Namespace) -> int:
    if ns.version:
        print(f"blocker {selfcheck.blocker_version()}")
        return 0
    if ns.check_install:
        return selfcheck.check_install()
    if ns.history:
        return _history()
    if ns.revert_last:
        return _revert("last", force=ns.force)
    if ns.revert_problematic:
        return _revert("problematic", force=ns.force)
    if ns.revert:
        return _revert(ns.revert, force=ns.force)
    if ns.export_rules:
        return _export(ns.export_rules, ns.sign_key)
    if ns.import_rules:
        return _import(ns.import_rules, ns)
    if ns.lint_bwrap:
        return _lint(ns.lint_bwrap)
    if ns.probe:
        return _probe(ns.probe)
    if ns.coverage:
        return _coverage(as_json=ns.json)
    if ns.permissions:
        return _permissions(ns.permissions, as_json=ns.json)
    if ns.cat_policy:
        return _cat_policy(ns.cat_policy)
    if ns.check_policy:
        return _check_policy()
    if ns.status:
        return _status(as_json=ns.json)
    if ns.risk is not None:
        return _risk(ns.risk, as_json=ns.json)
    if ns.digest:
        return _digest()
    if ns.plan:
        return _plan(as_json=ns.json, diff=ns.diff, out=ns.out)
    if ns.apply is not None:
        return _apply(ns.apply, assume_yes=ns.yes, diff=ns.diff)
    return 2


def main(argv: list[str] | None = None) -> int:
    """`blockerctl` entry point: CLI only, never starts the GUI."""
    parser = build_parser("blockerctl")
    ns = parser.parse_args(sys.argv[1:] if argv is None else argv)
    if not wants_cli(ns):
        parser.print_help()
        return 2
    return run(ns)


if __name__ == "__main__":
    raise SystemExit(main())
