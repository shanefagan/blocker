"""Qt-free command line for Blocker (`blockerctl <command>`, and `blocker <command>`).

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
from typing import TYPE_CHECKING, Any, NoReturn

from blocker import exits, selfcheck
from blocker.backends.history_db import HistoryDB
from blocker.i18n import count

if TYPE_CHECKING:
    from blocker.models import DesktopApp
    from blocker.recommend import Recommendation

SIGNATURE_NAMESPACE = "blocker-rules"


GUI_PAGES = ("apps", "radar", "apparmor", "ufw", "history", "unused", "posture", "review", "settings")

# Legacy `--flag` invocations kept silently compatible for scripts, timers, and upgraded installs
_LEGACY_ACTIONS: dict[str, tuple[str, str, str]] = {
    "--check-install": ("check-install", "zero", ""),
    "--history": ("history", "zero", ""),
    "--revert-last": ("revert", "fixed", "last"),
    "--revert-problematic": ("revert", "fixed", "problematic"),
    "--check-policy": ("check-policy", "zero", ""),
    "--coverage": ("coverage", "zero", ""),
    "--status": ("status", "zero", ""),
    "--digest": ("digest", "zero", ""),
    "--plan": ("plan", "zero", ""),
    "--revert": ("revert", "req", ""),
    "--export-rules": ("export-rules", "req", ""),
    "--import-rules": ("import-rules", "req", ""),
    "--lint-bwrap": ("lint-bwrap", "req", ""),
    "--probe": ("probe", "req", ""),
    "--permissions": ("permissions", "req", ""),
    "--cat-policy": ("cat-policy", "req", ""),
    "--risk": ("risk", "opt", ""),
    "--unused": ("unused", "opt", ""),
    "--apply": ("apply", "opt", ""),
}
CLI_COMMANDS = frozenset(
    {
        "version",
        "check-install",
        "status",
        "plan",
        "apply",
        "unused",
        "risk",
        "permissions",
        "recommend",
        "settings",
        "copy-settings",
        "coverage",
        "monitor",
        "traffic",
        "selinux",
        "apparmor",
        "probe",
        "lint-bwrap",
        "lint",
        "cat-policy",
        "check-policy",
        "history",
        "revert",
        "gone",
        "undo-all",
        "export-rules",
        "export",
        "import-rules",
        "import",
        "digest",
        "networks",
    }
)


def normalize_argv(argv: list[str]) -> list[str]:
    """Translate legacy `--<action>` invocations into `<command>` form before argparse runs."""
    args = list(argv)
    if not args or args[0] in CLI_COMMANDS:
        return args
    if any(tok == "--page" or tok.startswith("--page=") for tok in args):
        return args
    for idx, tok in enumerate(args):
        flag, eq, val = tok.partition("=")
        spec = _LEGACY_ACTIONS.get(flag)
        if spec is None:
            continue
        subcmd, kind, fixed = spec
        if eq and kind in ("zero", "fixed"):
            return args  # malformed `--flag=val`: let argparse report it
        rest = args[:idx] + args[idx + 1 :]
        if kind == "zero":
            return [subcmd, *rest]
        if kind == "fixed":
            return [subcmd, fixed, *rest]
        if kind == "req":
            if eq:
                return [subcmd, val, *rest]
            if idx < len(rest):
                return [subcmd, rest[idx], *rest[:idx], *rest[idx + 1 :]]
            return [subcmd, *rest]
        # opt (`--unused [DAYS]`, `--risk [APP_ID]`, `--apply [PLAN_JSON]`)
        if eq:
            return [subcmd, val, *rest]
        if idx < len(rest) and not rest[idx].startswith("-"):
            return [subcmd, rest[idx], *rest[:idx], *rest[idx + 1 :]]
        return [subcmd, *rest]
    return args


def is_cli_argv(argv: list[str]) -> bool:
    """Return True when `blocker` was invoked as a CLI command rather than a GUI launch."""
    norm = normalize_argv(argv)
    if not norm:
        return False
    i = 0
    while i < len(norm):
        tok = norm[i]
        if tok in ("-h", "--help", "--version"):
            return True
        if tok in ("--page", "--show"):
            i += 2
            continue
        if tok == "--background" or tok.startswith(("--page=", "--show=")):
            i += 1
            continue
        if tok.startswith("-") and not tok.startswith("--"):
            # Qt flags (`-platform offscreen`, `-style breeze`, `-widgetcount`) use single dashes
            i += 2 if (i + 1 < len(norm) and not norm[i + 1].startswith("-")) else 1
            continue
        return True
    return False


class _Parser(argparse.ArgumentParser):
    """argparse says "wrong use" with 2, which here means that changes are waiting."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(exits.USAGE, f"{self.prog}: error: {message}\n")


def build_parser(prog: str = "blockerctl", *, include_gui: bool = False) -> argparse.ArgumentParser:
    p = _Parser(
        prog=prog,
        description="Blocker: application confinement workbench (each action is its own command)",
    )
    p.add_argument("--version", action="store_true", help="print the installed version")
    if include_gui:
        p.add_argument("--page", choices=GUI_PAGES, help="open the desktop window on a specific page")

    sub = p.add_subparsers(dest="command", metavar="COMMAND", title="commands")

    def _cmd(name: str, help_text: str, *, action: str | None = None, aliases: tuple[str, ...] = ()):
        sp = sub.add_parser(name, help=help_text, description=help_text, aliases=list(aliases))
        sp.set_defaults(action=action or name)
        return sp

    sp_status = _cmd("status", "summarise layers, policy, plan, coverage and health (exit 2/3)")
    sp_status.add_argument("--json", action="store_true", help="print output as JSON")

    sp_rep = _cmd("report", "print what a bug report needs, with names and files left out; nothing is sent")
    sp_rep.add_argument("app_id", nargs="?", default="", metavar="APP", help="the app that has the problem")
    sp_rep.add_argument("--out", metavar="FILE", help="save it in a file instead")

    sp_plan = _cmd("plan", "list the changes that make the system match its policy (exit 2 if any)")
    sp_plan.add_argument("--diff", action="store_true", help="show each file change as a diff")
    sp_plan.add_argument("--json", action="store_true", help="print output as JSON")
    sp_plan.add_argument("--out", metavar="FILE", help="also save the plan as JSON for apply")

    sp_apply = _cmd("apply", "apply the plan (or a plan saved with plan --out, if unchanged since)")
    sp_apply.add_argument("apply_file", nargs="?", default="", metavar="PLAN_JSON", help="saved plan JSON file")
    sp_apply.add_argument("--diff", action="store_true", help="show each file change as a diff")
    sp_apply.add_argument("--yes", action="store_true", help="apply without prompting")

    sp_unused = _cmd("unused", "list unused apps/packages (idle >= DAYS or never opened, default 30, or 'never')")
    sp_unused.add_argument(
        "days", nargs="?", default="30", metavar="DAYS", help="minimum idle days or 'never' (default: 30)"
    )
    sp_unused.add_argument("--json", action="store_true", help="print output as JSON")
    sp_unused.add_argument(
        "--all", action="store_true", help="include OS/desktop defaults and dependency-locked packages"
    )

    sp_risk = _cmd("risk", "rate apps low, medium or high risk and say why (or one app with its ports)")
    sp_risk.add_argument("app_id", nargs="?", default="", metavar="APP_ID", help="inspect a single app ID")
    sp_risk.add_argument("--json", action="store_true", help="print output as JSON")

    sp_perm = _cmd("permissions", "list an app's permissions and what enforces each")
    sp_perm.add_argument("app_id", metavar="APP_ID", help="application ID (.desktop stem)")
    sp_perm.add_argument("--json", action="store_true", help="print output as JSON")

    sp_rec = _cmd("recommend", "sandboxes for the apps you have: from Flathub, their maintainer or their package")
    sp_rec.add_argument("app_id", nargs="?", default="", metavar="APP_ID", help="application ID (.desktop stem)")
    sp_rec.add_argument("--use", action="store_true", help="base the app's sandbox on it (its launcher stays as it is)")
    sp_rec.add_argument("--strict", action="store_true", help="with --use: only the usual folders, no other drives")
    sp_rec.add_argument("--draft", action="store_true", help="for maintainers: print one to put into the app's package")
    sp_rec.add_argument("--json", action="store_true", help="print output as JSON")

    sp_seed = _cmd("copy-settings", "copy an app's current settings into its separate sandbox home")
    sp_seed.add_argument("app_id", metavar="APP_ID", help="application ID (.desktop stem)")

    sp_set = _cmd("settings", "list Blocker's own settings, or turn one on or off")
    sp_set.add_argument("key", nargs="?", default="", metavar="NAME", help="as listed without one")
    sp_set.add_argument("value", nargs="?", choices=("on", "off"), help="leave out to say how it is")

    sp_mon = _cmd("monitor", "keep the network monitor on, turn it off, or say how it is")
    sp_mon.add_argument("switch", nargs="?", choices=("on", "off", "status"), default="status")

    sp_tra = _cmd("traffic", "traffic per program, from the always-on network monitor")
    sp_tra.add_argument("--days", type=int, default=7, metavar="N", help="how many days, today included (default 7)")
    sp_tra.add_argument("--json", action="store_true", help="print every day as JSON")

    sp_se = _cmd("selinux", "list or change what SELinux holds for an app, where SELinux runs")
    sp_se.add_argument("app_id", nargs="?", default="", metavar="APP_ID", help="application ID (.desktop stem)")
    sp_se.add_argument("mode", nargs="?", choices=("enforce", "log", "off"), help="hold the limits, only log, or stop")
    sp_se.add_argument("limits", nargs="*", metavar="LIMIT", help="network, camera, usb, keys (default: as they are)")

    sp_aa = _cmd("apparmor", "whether AppArmor works, and what to do if it did before (exit 3 then)")
    sp_aa.add_argument("--off-is-fine", action="store_true", help="it's meant to be off: say nothing about it any more")

    sp_cov = _cmd("coverage", "list sandboxed apps running outside their sandbox (exit 3 if any)")
    sp_cov.add_argument("--json", action="store_true", help="print output as JSON")

    sp_probe = _cmd("probe", "run the escape probe inside an app's saved sandbox")
    sp_probe.add_argument("app_id", metavar="APP_ID", help="application ID (.desktop stem)")

    sp_lint = _cmd("lint-bwrap", "check a saved Bubblewrap profile for weak settings", aliases=("lint",))
    sp_lint.add_argument("app_id", metavar="APP_ID", help="application ID (.desktop stem)")

    sp_cat = _cmd("cat-policy", "print an app's merged policy and the file behind each value")
    sp_cat.add_argument("app_id", metavar="APP_ID", help="application ID (.desktop stem)")

    _cmd("check-policy", "validate every policy file and preset")
    _cmd("history", "list recent recorded security changes")

    sp_rev = _cmd("revert", "roll back a recorded change by ID, 'last', or 'problematic'")
    sp_rev.add_argument("revert_target", metavar="ID|last|problematic", help="change ID, 'last', or 'problematic'")
    sp_rev.add_argument("--force", action="store_true", help="overwrite files changed after the transaction")

    sp_gone = _cmd("gone", "list what is left of apps you removed: open ports, profiles, permissions")
    sp_gone.add_argument("app_id", nargs="*", metavar="APP_ID", help="only these")
    sp_gone.add_argument("--yes", action="store_true", help="take it away; undo brings it back")
    sp_gone.add_argument("--json", action="store_true", help="print output as JSON")

    sp_all = _cmd("undo-all", "put back everything Blocker changed on this system, for example before removing it")
    sp_all.add_argument("--yes", action="store_true", help="do it without asking")

    sp_exp = _cmd("export-rules", "export personal bwrap, AppArmor & UFW rules", aliases=("export",))
    sp_exp.add_argument("export_target", metavar="DIR_OR_JSON", help="output directory or .json bundle path")
    sp_exp.add_argument("--sign-key", metavar="SSH_KEY", help="for a .json export, write an ssh signature")

    sp_imp = _cmd("import-rules", "show (and with --yes apply) an exported ruleset", aliases=("import",))
    sp_imp.add_argument("import_source", metavar="DIR_OR_JSON", help="input directory or .json bundle path")
    sp_imp.add_argument("--yes", action="store_true", help="apply the ruleset instead of a dry run")
    sp_imp.add_argument("--allow-dangerous", action="store_true", help="accept profiles that weaken sandboxes")
    sp_imp.add_argument("--allowed-signers", metavar="FILE", help="for a .json bundle, require an ssh signature")
    sp_imp.add_argument("--signer", default="blocker", help="signer identity for --allowed-signers (default: blocker)")

    _cmd("digest", "read what's new in AppArmor's log into Blocker's summary")

    sp_net = _cmd("networks", "list the networks this machine is on and which you trust")
    sp_net.add_argument(
        "--trust", metavar="CIDR", help="trust a network: a range like 192.168.1.0/24, or 'current' for every one here"
    )
    sp_net.add_argument("--untrust", metavar="CIDR", help="stop trusting a network")
    sp_net.add_argument("--name", default="", help="a name for the network you trust, such as Home")
    sp_net.add_argument("--json", action="store_true", help="print output as JSON")
    _cmd(
        "check-install",
        "check every module imports (and, with the app installed, its window builds offscreen)",
    )
    _cmd("version", "print the installed version")
    return p


def wants_cli(ns: argparse.Namespace) -> bool:
    return bool(getattr(ns, "version", False) or getattr(ns, "action", None))


# ---------------------------------------------------------------------------
def _history() -> int:
    from blocker import problems

    db = HistoryDB()
    db.scan_system_for_problematic_changes()
    records = db.list_changes(limit=50)
    if not records:
        print(f"No recorded changes in {db.path}")
        return 0
    for r in records:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r.created_at))
        flag = f"[{r.status.upper()}]"
        problem = problems.explain(r, [])
        extra = f" — {problem.title}. {problem.detail}" if problem is not None else ""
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
            return exits.USAGE
    ok, msg = db.revert_change(change_id, force=force)
    (sys.stdout if ok else sys.stderr).write(msg + "\n")
    return 0 if ok else 1


def _gone(only: list[str], *, assume_yes: bool, as_json: bool) -> int:
    from blocker.backends import gone
    from blocker.backends.apparmor import load_all_profiles
    from blocker.backends.inbound import load_firewall_view

    found = gone.find(load_all_profiles(), load_firewall_view())
    if unknown := set(only) - {g.app_id for g in found}:
        sys.stderr.write(f"Nothing is left of {', '.join(sorted(unknown))}, or it is still installed.\n")
        return 1
    found = [g for g in found if not only or g.app_id in only]
    if as_json:
        print(json.dumps([g.as_dict() for g in found], indent=2))
        return 0
    if not found:
        print("Nothing is left of apps that you removed.")
        return 0
    for g in found:
        name = g.name if g.name == g.app_id else f"{g.name} ({g.app_id})"
        print(f"{'⚠ ' if g.matters else ''}{name}: {' · '.join(g.parts)}")
    if not assume_yes:
        if any(g.ports for g in found):
            print("\nA port that was opened for an app stays open, for whatever listens there next.")
        elif not any(g.matters for g in found):
            print("\nNone of it does anything. If you install one of these again, its permissions are back.")
        print("To take it away: blockerctl gone --yes [APP_ID ...]")
        return 0
    ok, message = gone.apply(found)
    (sys.stdout if ok else sys.stderr).write(f"\n{message}\n")
    return 0 if ok else 1


def _undo_all(*, assume_yes: bool) -> int:
    from blocker import undo_all

    undo = undo_all.find()
    if not undo:
        print("Nothing of Blocker's is in effect here.")
        return 0
    print("This will:")
    for line in undo.lines():
        print(f"  - {line}")
    print(f"\n{undo_all.what_stays()}\n")
    if not assume_yes:
        if not sys.stdin.isatty():
            sys.stderr.write("Nothing changed: add --yes to do it without a terminal to confirm in.\n")
            return exits.CHANGES
        if input("Put it all back? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Nothing changed.")
            return 1
    ok, message = undo_all.apply(undo)
    (sys.stdout if ok else sys.stderr).write(f"{message}\n")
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
            return exits.USAGE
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
            return exits.USAGE
        if not verify_file(src, Path(ns.allowed_signers).expanduser(), ns.signer):
            sys.stderr.write(f"Refusing {src}: missing or invalid signature ({src.name}.sig)\n")
            return exits.PROBLEMS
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
    return exits.PROBLEMS if any(sev == "danger" for sev, _ in findings) else exits.OK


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
        return exits.FAILED
    print(format_results(results))
    return exits.PROBLEMS if any(r.status == "fail" for r in results) else exits.OK


def coverage_report(apps: list, *, as_json: bool = False) -> tuple[str, int]:
    """Text (or JSON) for --coverage and its exit code: 0 all covered, 3 an instance is outside."""
    wrapped = [a for a in apps if a.is_bwrap_overridden]
    gaps = [a for a in wrapped if a.outside_sandbox]
    stale = [a for a in apps if a.launcher_stale]
    code = exits.PROBLEMS if gaps or stale else exits.OK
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


def _recommend(app_id: str, *, use: bool, strict: bool = False, as_json: bool = False, draft: bool = False) -> int:
    from blocker import recommend
    from blocker.backends import seed_home
    from blocker.backends.bwrap import load_bwrap_profile

    apps, _profiles = _discover()
    if app_id and not any(a.app_id == app_id for a in apps):
        sys.stderr.write(f"Unknown app {app_id}; app IDs are desktop file names without .desktop\n")
        return 1
    if (use or draft) and not app_id:
        sys.stderr.write(f"--{'use' if use else 'draft'} needs an app: blockerctl recommend APP_ID\n")
        return exits.USAGE
    chosen = [a for a in apps if not app_id or a.app_id == app_id]
    if draft:
        return _draft(chosen[0])
    # (one that has none gets one made from its package, if you ask about it)
    found = [(a, r) for a in chosen if (r := recommend.for_app(a, make=bool(app_id))) is not None]
    if as_json:
        out = [_recommendation_json(a, r) for a, r in found]
        if app_id and not found:
            out = [_recommendation_json(chosen[0], None)]
        print(json.dumps(out, indent=2))
        return 1 if app_id and not found else 0
    if not found:
        if app_id:
            print(f"No sandbox to recommend for {chosen[0].name}. {recommend.needs(chosen[0]).against}".rstrip())
        else:
            print("No recommendations for the apps installed here.")
        return 1 if app_id else 0
    for app, rec in found:
        new = recommend.news(app) if app_id and rec.in_use else None
        if use and new is not None:
            recommend.accept_news(app, new, list(new.more))
            print(f"{app.name} {new.version} may now have what it wants. Start it again, so that it counts.")
            continue
        if use:
            recommend.use(app, rec, strict=strict)
            if seed_home.offer(app, load_bwrap_profile(app).home_mode):
                print(f"It starts with fresh settings. To bring yours: blockerctl copy-settings {app.app_id}")
            print(f"{app.name} now builds on {rec.preset}. Try it with: blocker-bwrap-exec --app-id {app.app_id}")
            continue
        state = " (in use, strict)" if rec.strict else " (in use)" if rec.in_use else ""
        print(f"{app.app_id}: {rec.description}{state}")
        if app_id and not rec.in_use:
            _explain_recommendation(app, rec)
        if new is not None:
            print(f"  {new.version} wants more than you accepted, and doesn't have it:")
            for key, value in sorted(new.more.items()):
                sign = f" ({new.reasons[key]})" if key in new.reasons else ""
                print(f"    {key}: {', '.join(value) if isinstance(value, list) else value}{sign}")
            print("  Choose in Blocker, under Review, or accept all of it with:")
            print(f"    blockerctl recommend {app.app_id} --use")
    return 0


def _explain_recommendation(app: DesktopApp, rec: Recommendation) -> None:
    """The same as on its card in Review."""
    from blocker import review
    from blocker.backends.bwrap import load_bwrap_profile

    for line in review.where_from(rec, app):
        print(f"  {line}")
    changes = review.levels(app, load_bwrap_profile(app), rec)[0].changes
    for kind, title in (("keeps", "It gets"), ("limits", "It doesn't get")):
        print(f"  {title}:")
        for text in (t for k, t in changes if k == kind):
            print(f"    {text}")
    print("  Nothing changes until you accept it in Blocker, under Review, or with:")
    print(f"    blockerctl recommend {app.app_id} --use")


def _recommendation_json(app: DesktopApp, rec: Recommendation | None) -> dict[str, Any]:
    from blocker import policy_render, recommend

    known = rec if rec is not None and rec.source not in ("made", "package") else None
    needs = recommend.needs(app) if known is None else None
    settings = policy_render.preset_settings(rec.preset).settings if rec is not None else {}
    new = recommend.news(app) if rec is not None and rec.in_use else None
    return {
        "app_id": app.app_id,
        "app": app.name,
        "preset": rec.preset if rec is not None else "",
        "source": rec.source if rec is not None else "",
        "description": rec.description if rec is not None else "",
        "in_use": rec.in_use if rec is not None else False,
        "strict": rec.strict if rec is not None else False,
        "package": needs.package if needs is not None else "",
        "version": needs.version if needs is not None else "",
        "found": needs.found if needs is not None else {},
        "against": needs.against if needs is not None and rec is None else "",
        "permissions": {k: s.value for k, s in sorted(settings.items())},
        "wants": new.more if new is not None else {},  # by a newer version, beyond what you accepted
    }


def _draft(app: DesktopApp) -> int:
    """For the app's maintainer: a recommendation to correct and to put into the package."""
    import yaml

    from blocker import recommend

    needs = recommend.needs(app)
    print(f"# A sandbox for {app.name}, drafted from {needs.package or 'nothing'} {needs.version}.".replace(" .", "."))
    print("# Try it, correct it, and install it with your package as")
    print(f"# {recommend.PACKAGED}/{app.app_id}.yaml")
    if needs.against:
        print(f"# Blocker wouldn't offer one by itself: {needs.against}")
    for need, sign in needs.found.items():
        if need not in ("wayland", "streams"):  # (every app has the one, and the other is no permission)
            print(f"# found: {need} ({sign})")
    print(yaml.safe_dump(recommend.draft(app), sort_keys=False, default_flow_style=None, width=110), end="")
    return 0


def _settings(key: str, value: str | None) -> int:
    from blocker import preferences

    if not key:
        print(preferences.listing())
        return 0
    if (pref := preferences.find(key)) is None:
        known = ", ".join(p.key for p in preferences.PREFERENCES)
        sys.stderr.write(f"Unknown setting {key}. There are: {known}\n")
        return exits.USAGE
    if value is None:
        print("on" if pref.get() else "off")
        return 0
    if not pref.available():
        sys.stderr.write(f"{key} isn't available on this system.\n")
        return 1
    if pref.app_only and value == "on":
        sys.stderr.write("Turn this on yourself, on the Settings page of Blocker.\n")
        return 1
    ok, message = pref.set(value == "on")
    if not ok:
        sys.stderr.write(f"{message}\n")
        return 1
    print(f"{key} is {value}.")
    return 0


def _monitor(switch: str) -> int:
    from blocker.backends import netmon_client

    if switch == "status":
        on = netmon_client.running()
        print(
            "The network monitor is on." if on else "The network monitor is off. Turn it on with: blockerctl monitor on"
        )
        return 0
    if not netmon_client.installed():
        sys.stderr.write("The monitor's service isn't installed here\n")
        return 1
    res = netmon_client.set_always_on(switch == "on")
    if not res.ok:
        sys.stderr.write(f"{res.message}\n")
        return 1
    print("The network monitor is on, now and after every boot." if switch == "on" else "The network monitor is off.")
    return 0


def _selinux_found(app: DesktopApp) -> list[str]:
    """What SELinux's log says about an app's limits, and the command for what may be done about it."""
    from blocker.backends import selinux_log
    from blocker.problems import ago

    s = app.selinux
    if s.found is None:
        return []
    if s.found.unreadable:
        return ["", f"What it was denied can't be said: {s.found.unreadable}."]
    out, tried = [""], s.found.tried
    if tried:
        verb = "would have been blocked" if s.log_only else "was blocked"
        out.append(f"What it tried and {verb} in the last {selinux_log.DAYS} days, since its limits are as they are:")
        out += [f"  {x:<9}{count(hit.count, 'time')}, last {ago(hit.last_ts)}" for x, hit in sorted(tried.items())]
        rest = " ".join(x for x in s.limits if x not in tried)
        out.append("To let it, and keep the other limits:" if rest else "To let it:")
        out.append(f"  blockerctl selinux {app.app_id} " + (f"enforce {rest}" if rest else "off"))
    else:
        out.append(f"It tried nothing that these limits block in the last {selinux_log.DAYS} days.")
    if "keys" in s.limits and "keys" not in tried:
        out.append("(SELinux usually doesn't log when keys are read.)")
    if s.found.amiss:
        out += ["", "⚠ Also denied, though no limit is about it and other apps may do it:"]
        out += [f"  {d.permissions} {d.kind} {d.target_type}  {count(d.count, 'time')}" for d in s.found.amiss[:10]]
        out.append(f"Please report it: blockerctl report {app.app_id}")
        if not s.log_only:
            out.append(f"Until that is corrected, only log: blockerctl selinux {app.app_id} log")
    return out


def _apparmor(*, fine: bool) -> int:
    from blocker import review, settings
    from blocker.backends import apparmor_lost
    from blocker.problems import ago

    apps, profiles = _discover()
    lost = apparmor_lost.look(apps, profiles)
    note = apparmor_lost.load()
    if lost is None:
        if fine:
            sys.stderr.write("There is nothing to put away: AppArmor works, or never did while Blocker was here\n")
            return 1
        if note is None:
            print("AppArmor isn't used here.")
        else:
            print(
                f"AppArmor works. {count(note.enforced, 'profile')} enforced, for {count(len(note.apps), 'app')} here."
            )
            for app_id, name in sorted(note.apps.items(), key=lambda x: x[1].lower()):
                print(f"  {name} ({app_id})")
        return exits.OK
    if fine:
        settings.put(review.NEVER_KEY, sorted({*settings.get(review.NEVER_KEY, []), lost.key}))
        print("Blocker says nothing about it any more, unless AppArmor comes back and goes again.")
        return exits.OK
    print(f"{lost.title}. It worked {ago(note.seen)}, with Linux {note.kernel}.")
    here = {a.app_id for a in apps}
    if names := [f"{name} ({app_id})" for app_id, name in note.apps.items() if app_id in here]:
        print("It held:")
        print("\n".join(f"  {n}" for n in sorted(names, key=str.lower)))
    print(f"\n{lost.reason}")
    print("\n".join(f"  {n}. {step}" for n, step in enumerate(lost.steps, 1)))
    if apparmor_lost.news(lost) is None:
        print("\nYou said that this is fine.")
        return exits.OK
    print("\nIf it's meant to be off: blockerctl apparmor --off-is-fine")
    return exits.PROBLEMS


def _selinux(app_id: str, mode: str | None, limits: list[str]) -> int:
    from blocker.backends import selinux, selinux_log
    from blocker.backends.polkit import ChangeQueue

    if not selinux.usable():
        sys.stderr.write("SELinux isn't running here, or your login isn't one Blocker can use it with\n")
        return 1
    apps = [a for a in _discover()[0] if a.selinux is not None]
    if not app_id:
        shown = [a for a in apps if a.selinux.limits or a.selinux.missing]
        selinux_log.look(shown)
        for a in shown:
            s = a.selinux
            print(f"{a.app_id:<44} {'logs' if s.log_only else 'holds'} {', '.join(s.limits) or 'nothing'}")
            if s.found is not None and (s.found.tried or s.found.amiss):
                tried = ", ".join(sorted(s.found.tried)) or "something else"
                print(f"{'':<44} it tried to use: {tried} (blockerctl selinux {a.app_id})")
            if s.missing:
                print(f"{'':<44} ⚠ chosen, but not in the kernel: {', '.join(s.missing)}")
        if not shown:
            print(f"SELinux holds no limits yet. It can for {count(len(apps), 'app')}.")
        if not selinux.enforcing():
            print("SELinux as a whole only logs now (permissive mode), so nothing is blocked.")
        return 0
    app = next((a for a in apps if a.app_id == app_id), None)
    if app is None:
        sys.stderr.write(f"SELinux can't limit {app_id}: it isn't installed, or its program is shared or not root's\n")
        return 1
    if mode is None:
        s = app.selinux
        print(f"{app.name}: SELinux {'logs' if s.log_only else 'holds'} {', '.join(s.limits) or 'nothing'}")
        print("Programs: " + ", ".join(s.programs))
        selinux_log.look([app])
        for line in _selinux_found(app):
            print(line)
        return 0
    if unknown := sorted(set(limits) - set(selinux.FIELDS)):
        sys.stderr.write(f"Unknown limit {', '.join(unknown)}; choose from {', '.join(selinux.FIELDS)}\n")
        return 1
    chosen = [] if mode == "off" else limits or app.selinux.limits
    if mode != "off" and not chosen:
        sys.stderr.write(f"Say what to limit: {', '.join(selinux.FIELDS)}\n")
        return 1
    queue = ChangeQueue()
    ok, msg, _results, paired = queue.execute_pkexec_actions(
        [selinux.confine_action(app.selinux, chosen, log_only=mode == "log")]
    )
    if not ok:
        sys.stderr.write(f"{msg}\n")
        return 1
    queue.commit_applied_batch(paired)
    now = selinux.confinement(app.selinux.programs)
    print(f"{app.name}: SELinux {'logs' if now.log_only else 'holds'} {', '.join(now.limits) or 'nothing'}")
    if app.running_pids and mode != "off":
        print(f"{app.name} is running; quit and start it again for this to apply.")
    return 1 if now.missing else 0


def _traffic(days: int, *, as_json: bool) -> int:
    from blocker.backends import netmon_client
    from blocker.models import format_bytes

    found = netmon_client.daily_totals()
    if found is None:
        sys.stderr.write("The network monitor is off. Turn it on with: blockerctl monitor on\n")
        return 1
    since = time.strftime("%Y-%m-%d", time.localtime(time.time() - (days - 1) * 86400))
    found = {day: exes for day, exes in sorted(found.items()) if day >= since}
    if as_json:
        days_out = {
            day: {exe: {"sent": tx, "received": rx} for exe, (tx, rx) in exes.items()} for day, exes in found.items()
        }
        print(json.dumps({"days": days_out}, indent=2))
        return 0
    totals: dict[str, list[int]] = {}
    for exes in found.values():
        for exe, (tx, rx) in exes.items():
            row = totals.setdefault(exe, [0, 0])
            row[0] += tx
            row[1] += rx
    print(f"{'Sent':>12} {'Received':>12}  Program ({len(found)} of the last {days} days counted)")
    for exe, (tx, rx) in sorted(totals.items(), key=lambda kv: -sum(kv[1])):
        print(f"{format_bytes(tx):>12} {format_bytes(rx):>12}  {exe}")
    return 0


def _copy_settings(app_id: str) -> int:
    from blocker.backends import seed_home
    from blocker.backends.bwrap import load_bwrap_profile

    app = next((a for a in _discover()[0] if a.app_id == app_id), None)
    if app is None:
        sys.stderr.write(f"Unknown app {app_id}; app IDs are desktop file names without .desktop\n")
        return 1
    if load_bwrap_profile(app).home_mode != "sandbox":
        print(f"{app.name} doesn't have a home of its own, so it uses your settings already.")
        return 0
    done = seed_home.copy_settings(app)
    for path in done:
        print(f"Copied ~/{path.relative_to(Path.home())}")
    if not done:
        print(f"Nothing to copy: {app.name} has no settings here, or its sandbox has its own already.")
    return 0


def _permissions(app_id: str, *, as_json: bool) -> int:
    from blocker import app_updates
    from blocker.backends import selinux_log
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
    selinux_log.look([app])
    rows = permission_rows(load_bwrap_profile(app), launch, aa, app)
    summary = launch_summary(app.name, launch, aa, len(app.outside_sandbox))
    app_updates.note(apps)
    if as_json:
        from blocker.backends.inbound import load_firewall_view
        from blocker.backends.risk import app_risk

        risk, inbound = app_risk(app, profiles, load_firewall_view())
        doc = {
            "app_id": app.app_id,
            "summary": summary,
            "updated": app_updates.as_dict(app.app_id),
            "risk": risk.as_dict(),
            "inbound": [p.as_dict() for p in inbound.ports],
            "permissions": as_dicts(rows),
        }
        print(json.dumps(doc, indent=2))
        return 0
    print(summary)
    if updated := app_updates.in_words(app.app_id, sandboxed=app.is_bwrap_overridden or app.has_saved_bwrap):
        print(updated)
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
    return exits.FAILED if store.errors else exits.PROBLEMS if res.warnings else exits.OK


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
    return exits.FAILED if store.errors else exits.PROBLEMS if problems else exits.OK


def _coverage(*, as_json: bool) -> int:
    apps, _profiles = _discover()
    text, code = coverage_report(apps, as_json=as_json)
    print(text)
    return code


def _current_plan() -> tuple[list, dict, object, bool]:
    from blocker.backends import userns
    from blocker.backends.bwrap import is_bwrap_available
    from blocker.backends.inbound import load_firewall_view
    from blocker.plan import build_plan

    apps, profiles = _discover()
    bwrap_ok = is_bwrap_available()
    view = load_firewall_view()
    plan = build_plan(apps, profiles, bwrap_ok=bwrap_ok, bwrap_blocked=userns.blocked(), firewall=view)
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
    return exits.CHANGES if plan.items else exits.OK


def _apply(saved: str, *, assume_yes: bool, diff: bool) -> int:
    from blocker.backends import userns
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
                "Run blockerctl plan again.\n"
            )
            return 1
    print(format_plan(plan, diff=diff))
    if not plan.items:
        return 0
    if not assume_yes:
        if not sys.stdin.isatty():
            sys.stderr.write("Not applied: add --yes to apply without a terminal to confirm in.\n")
            return exits.CHANGES
        if input(f"Apply {count(len(plan.items), 'change')}? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Nothing changed.")
            return exits.CHANGES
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
    after = build_plan(
        apps2, profiles2, bwrap_ok=bwrap_ok, bwrap_blocked=userns.blocked(), firewall=load_firewall_view()
    )
    left = still_planned(result.applied, after)
    for item in left:
        sys.stderr.write(f"verify: still differs after applying: {item.change}\n")
    return exits.DIFFERS if result.verify or left else exits.OK


def status_data() -> tuple[dict, list, dict]:
    """(what `status` says, the apps, the AppArmor profiles by file)"""
    from blocker.backends import apparmor_lost, selinux, userns
    from blocker.backends.inbound import load_firewall_view
    from blocker.backends.mac import detect_mac_support
    from blocker.backends.risk import app_risk
    from blocker.status import status_report

    apps, profiles, plan, bwrap_ok = _current_plan()
    changes = HistoryDB().list_changes(limit=1)
    view = load_firewall_view()
    lost = apparmor_lost.look(apps, profiles)
    aa_ok = detect_mac_support().apparmor and lost is None
    risks = {a.app_id: app_risk(a, profiles, view, apparmor=aa_ok)[0] for a in apps}
    report = status_report(
        apps,
        profiles,
        plan,
        bwrap_ok=bwrap_ok,
        bwrap_blocked=userns.blocked(),
        apparmor_ok=aa_ok,
        selinux=("enforcing" if selinux.enforcing() else "permissive") if detect_mac_support().selinux else "",
        firewall=view.backend,
        last_change=changes[0] if changes else None,
        risks=risks,
        lost=apparmor_lost.news(lost),
    )
    return report, apps, profiles


def _status(*, as_json: bool) -> int:
    from blocker.status import exit_code, format_status

    report, _apps, _profiles = status_data()
    print(json.dumps(report, indent=2) if as_json else format_status(report))
    return exit_code(report)


def _report(wanted: str, out: str | None) -> int:
    """What a bug report needs, without anybody's names in it."""
    from blocker import report

    status, apps, profiles = status_data()
    app = report.find_app(apps, wanted) if wanted else None
    if wanted and app is None:
        like = report.similar(apps, wanted)
        sys.stderr.write(f"Unknown app {wanted}.{' Did you mean ' + ', '.join(like) + '?' if like else ''}\n")
        return exits.FAILED
    text = report.make(status, app, profiles)
    if out:
        try:
            report.write(text, out)
        except OSError as exc:
            sys.stderr.write(f"Couldn't save it: {exc}\n")
            return exits.FAILED
        return exits.OK
    print(text, end="")
    if app is None and sys.stderr.isatty():
        sys.stderr.write("\nIf the problem is with one app, name it: blockerctl report APP\n")
    return exits.OK


def _record_confined_use() -> None:
    """Note which profiles the kernel applies to running apps now: the Enforce check wants use on
    several days, and on a machine without the app only this (hourly) command sees it."""
    from blocker.backends.apparmor import load_all_profiles, scan_running_processes
    from blocker.backends.enforce_advisor import update_observed_profile_runs
    from blocker.backends.mac import detect_mac_support

    if detect_mac_support().apparmor:
        update_observed_profile_runs(scan_running_processes(), load_all_profiles())


def _digest() -> int:
    """Update Blocker's summary of AppArmor's log and say what it covers."""
    from blocker.backends import audit_log, log_digest

    state = audit_log.audit_log_state()
    digest = log_digest.update(force=True)
    _record_confined_use()
    now = time.time()
    since = digest.watched_since(now)
    days = sum(1 for d in digest.days.values() if d)
    if state.blind and state.log_group != "root":
        print(
            f"auditd's log_group is {state.log_group}, but its folder is root-only again (the audit package resets "
            "it at boot); Blocker can't read it (fix it again on the AppArmor page to keep it readable)"
        )
    elif state.blind:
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
            f"\n{levels['high']} high, {levels['medium']} medium, {levels['low']} low. "
            "One app in detail: blockerctl risk APP_ID"
        )
    return 0


def _unused(days_arg: str, *, as_json: bool, show_all: bool = False) -> int:
    """List apps/packages never opened or idle at least DAYS, ordered by attack-surface risk and size."""
    from blocker.backends.inbound import load_firewall_view
    from blocker.backends.mac import detect_mac_support
    from blocker.backends.risk import app_risk
    from blocker.backends.unused_apps import analyze_unused_apps, format_size

    raw = days_arg.strip().lower()
    if raw in ("never", "0"):
        days: int | None = None
    elif raw.isdigit():
        days = int(raw)
    else:
        sys.stderr.write(f"Invalid unused window {days_arg!r}; give days (e.g. 30, 60) or 'never'\n")
        return exits.USAGE

    apps, profiles = _discover()
    view = load_firewall_view()
    aa_ok = detect_mac_support().apparmor
    risks = {a.app_id: app_risk(a, profiles, view, apparmor=aa_ok)[0] for a in apps}
    report = analyze_unused_apps(apps, risks)
    hits = report.unused(days)
    ignored_count = sum(1 for g in report.ignored_groups() if g.matches_threshold(days))
    if as_json:
        print(
            json.dumps(
                {
                    "threshold_days": days,
                    "watched_since": report.watched_since,
                    "sources": report.sources_used,
                    "ignored_count": ignored_count,
                    "unused": [g.as_dict() for g in hits],
                    "leftovers": [g.as_dict() for g in report.cleanup()],
                },
                indent=2,
            )
        )
        return 0
    actionable = [g for g in hits if g.removable and not g.is_distro_default]
    defaults = [g for g in hits if not (g.removable and not g.is_distro_default)]
    shown = hits if show_all else actionable

    window_lbl = "never observed" if days is None else f"idle {days}+ days or never observed"
    watched_days = max(0, int((time.time() - (report.watched_since or time.time())) / 86400))
    print(f"Unused apps ({window_lbl}; history covers {watched_days}d via {', '.join(report.sources_used)}):")
    for g in shown:
        pkg_info = f"{g.package.name} ({format_size(g.size_bytes)})" if g.package else "standalone launcher"
        idle = g.idle_days()
        when = "never seen" if idle is None else f"{int(idle)}d ago"
        note = g.protection_reason
        if g.removable and not g.is_distro_default:
            suffix = f"  ->  {g.uninstall_cmd}" if g.uninstall_cmd else ""
        elif note:
            suffix = f"  ({note})"
        else:
            suffix = f"  ->  {g.uninstall_cmd}" if g.uninstall_cmd else ""
        print(f"  {g.risk.label:<6} {g.title} [{pkg_info}] · {when}{suffix}")
    extras: list[str] = []
    if not show_all and defaults:
        extras.append(f"{len(defaults)} OS/desktop default or protected (use --all)")
    if ignored_count:
        extras.append(f"{ignored_count} ignored")
    extra_txt = f" ({', '.join(extras)})" if extras else ""
    print(f"\n{len(actionable)} removable target(s) out of {len(report.groups)} total{extra_txt}.")
    if rows := report.cleanup():
        print("\nOutdated or installed twice:")
        for g in rows:
            print(f"  {g.title} [{g.package.name}, {format_size(g.size_bytes)}]")
            print(f"      {g.note}")
            print(f"      ->  {g.uninstall_cmd}")
    return 0


def _networks(trust: str | None, untrust: str | None, *, name: str, as_json: bool) -> int:
    """The networks this machine is on, which you trust, and changes to that (no root needed)."""
    from dataclasses import asdict

    from blocker.backends import networks as nw

    view = nw.load_network_view()
    try:
        if trust:
            targets = [c.cidr for c in nw.current_networks(view)] if trust == "current" else [trust]
            if not targets:
                sys.stderr.write("This machine isn't on a network with a router right now\n")
                return 1
            for cidr in targets:
                entry = nw.trust(cidr, view, name)
                router = f" behind router {entry.gateway_mac}" if entry.gateway_mac else " behind any router"
                print(f"Trusted {entry.label}{router}")
        if untrust:
            print(f"No longer trusted: {untrust}" if nw.untrust(untrust) else f"{untrust} wasn't trusted")
    except ValueError as exc:
        sys.stderr.write(f"Not a network range: {exc}\n")
        return 1
    if trust or untrust:
        view = nw.load_network_view()
    rows = []
    for iface in view.interfaces:
        home = view.trusted_for(iface)
        rows.append(
            {
                "interface": iface.name,
                "addresses": list(iface.addresses),
                "gateway": iface.gateway,
                "gateway_mac": iface.gateway_mac,
                "trusted": home.label if home else None,
                "only_trusted": None
                if iface.local_bridge
                else bool(view.only_trusted_reach(iface.addresses[0].split("/")[0]))
                if iface.addresses
                else None,
            }
        )
    if as_json:
        print(json.dumps({"interfaces": rows, "trusted": [asdict(t) for t in view.trusted]}, indent=2))
        return 0
    if trust or untrust:
        print()
    for r in rows:
        where = (
            "bridge to this machine's containers or VMs"
            if r["only_trusted"] is None
            else (f"trusted: {r['trusted']}" if r["trusted"] else "not trusted")
        )
        router = f" via {r['gateway']} ({r['gateway_mac'] or 'router address unknown'})" if r["gateway"] else ""
        print(f"{r['interface']:<10} {', '.join(r['addresses']) or '-'}{router}\n           {where}")
    here = {t for i in view.interfaces if (t := view.trusted_for(i)) is not None}
    away = [t for t in view.trusted if t not in here]
    for t in away:
        print(f"Trusted, not connected now: {t.label}" + (f" behind router {t.gateway_mac}" if t.gateway_mac else ""))
    if not view.trusted:
        print("\nNo trusted networks. Trust the one you're on: blockerctl networks --trust current")
    return 0


def run(ns: argparse.Namespace) -> int:
    action = getattr(ns, "action", None)
    if ns.version or action == "version":
        print(f"blocker {selfcheck.blocker_version()}")
        return 0
    if action == "check-install":
        return selfcheck.check_install()
    if action == "history":
        return _history()
    if action == "revert":
        return _revert(ns.revert_target, force=ns.force)
    if action == "gone":
        return _gone(ns.app_id, assume_yes=ns.yes, as_json=ns.json)
    if action == "undo-all":
        return _undo_all(assume_yes=ns.yes)
    if action == "export-rules":
        return _export(ns.export_target, ns.sign_key)
    if action == "import-rules":
        return _import(ns.import_source, ns)
    if action == "lint-bwrap":
        return _lint(ns.app_id)
    if action == "probe":
        return _probe(ns.app_id)
    if action == "coverage":
        return _coverage(as_json=ns.json)
    if action == "permissions":
        return _permissions(ns.app_id, as_json=ns.json)
    if action == "monitor":
        return _monitor(ns.switch)
    if action == "apparmor":
        return _apparmor(fine=ns.off_is_fine)
    if action == "selinux":
        return _selinux(ns.app_id, ns.mode, ns.limits)
    if action == "traffic":
        return _traffic(max(1, ns.days), as_json=ns.json)
    if action == "copy-settings":
        return _copy_settings(ns.app_id)
    if action == "settings":
        return _settings(ns.key, ns.value)
    if action == "recommend":
        return _recommend(ns.app_id, use=ns.use, strict=ns.strict, as_json=ns.json, draft=ns.draft)
    if action == "cat-policy":
        return _cat_policy(ns.app_id)
    if action == "check-policy":
        return _check_policy()
    if action == "status":
        return _status(as_json=ns.json)
    if action == "report":
        return _report(ns.app_id, ns.out)
    if action == "risk":
        return _risk(ns.app_id, as_json=ns.json)
    if action == "unused":
        return _unused(ns.days, as_json=ns.json, show_all=getattr(ns, "all", False))
    if action == "digest":
        return _digest()
    if action == "networks":
        return _networks(ns.trust, ns.untrust, name=ns.name, as_json=ns.json)
    if action == "plan":
        return _plan(as_json=ns.json, diff=ns.diff, out=ns.out)
    if action == "apply":
        return _apply(ns.apply_file, assume_yes=ns.yes, diff=ns.diff)
    return exits.USAGE


def main(argv: list[str] | None = None) -> int:
    """`blockerctl` entry point: CLI only, never starts the GUI."""
    parser = build_parser("blockerctl")
    raw = sys.argv[1:] if argv is None else list(argv)
    ns = parser.parse_args(normalize_argv(raw))
    if not wants_cli(ns):
        parser.print_help()
        return exits.USAGE
    return run(ns)


if __name__ == "__main__":
    raise SystemExit(main())
