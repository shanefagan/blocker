"""`blockerctl report`: what it takes to find out why something doesn't work, in one text.

It goes into a public bug report, so it holds what Blocker knows about the system and about one app,
and nothing that says whose computer it is: `blocker.redact` takes names out, and other apps are only
counted. In English whatever the desktop's language, for whoever reads it. No Qt.
"""

from __future__ import annotations

import contextlib
import difflib
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable
from importlib import metadata
from pathlib import Path
from typing import Any

from blocker.i18n import count
from blocker.models import AppArmorProfile, DesktopApp
from blocker.redact import Redactor

DAYS = 7
MOST = 40  # denials listed per profile
INTRO = (
    "Names of people, files, folders, networks and other apps are left out: * stands for one. Read it before\n"
    "you share it, and take out what you would rather keep to yourself."
)
NEW_ISSUE = "https://github.com/shanefagan/blocker/issues/new?template=bug_report.yml"
_TOOLS = ("bubblewrap", "xdg-dbus-proxy", "passt", "xdg-desktop-portal", "apparmor", "policycoreutils", "ufw")

Rows = list[tuple[str, str]]


def _typed(message: str) -> str:
    """A message about a policy file, without the words it quotes from it."""
    message = re.sub(r" in a loop \(.*\)", " in a loop", message)
    return re.sub(r"'(?![~/])[^'\n]*'|\"(?![~/])[^\"\n]*\"", "*", message)


# ---------------------------------------------------------------------------
# Packages
# ---------------------------------------------------------------------------
def _run(*argv: str) -> str:
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        env = {**os.environ, "LC_ALL": "C"}
        res = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=10, check=False, env=env)
        return res.stdout
    return ""


def package_versions(names: Iterable[str]) -> dict[str, str]:
    """{package: version} for those of `names` that are installed."""
    if shutil.which("pacman"):
        text = _run("pacman", "-Q", *names)
    elif shutil.which("dpkg-query"):
        text = _run("dpkg-query", "-W", "-f", "${db:Status-Status} ${Package} ${Version}\n", *names)
        text = "\n".join(x.removeprefix("installed ") for x in text.splitlines() if x.startswith("installed "))
    elif shutil.which("rpm"):
        text = _run("rpm", "-q", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\n", *names)
    else:
        return {}
    rows = (line.split() for line in text.splitlines())
    return {r[0]: r[1] for r in rows if len(r) == 2}


def package_of(path: str) -> str:
    """ "kate 25.12.0-1" for the package a file is from, "" for none."""
    if not path:
        return ""
    if shutil.which("pacman"):
        name = _run("pacman", "-Qqo", path).strip()
    elif shutil.which("dpkg-query"):
        name = _run("dpkg-query", "-S", path).partition(":")[0].strip()
    elif shutil.which("rpm"):
        name = _run("rpm", "-qf", "--qf", "%{NAME}\n", path).strip()
    else:
        name = ""
    versions = package_versions([name]) if name and " " not in name and "\n" not in name else {}
    return f"{name} {versions[name]}" if name in versions else ""


# ---------------------------------------------------------------------------
# The system
# ---------------------------------------------------------------------------
def _qt() -> str:
    with contextlib.suppress(metadata.PackageNotFoundError):
        return f", PySide6 {metadata.version('PySide6')}"
    with contextlib.suppress(ImportError):
        import PySide6

        return f", PySide6 {PySide6.__version__}"
    return ""


def _system_rows(status: dict[str, Any], red: Redactor) -> Rows:
    from blocker import preferences
    from blocker.backends import landlock, netmon_client, userns, wayland_context
    from blocker.selfcheck import check_core, gui_installed

    packages = package_versions([*_TOOLS, "blocker", "blocker-core"])
    ours = [f"{n} {v}" for n in ("blocker-core", "blocker") if (v := packages.pop(n, ""))]
    distro = platform.freedesktop_os_release() if Path("/etc/os-release").exists() else {}
    lsm = Path("/sys/kernel/security/lsm")
    env = os.environ.get
    layers, plan, coverage, health = (status[k] for k in ("layers", "plan", "coverage", "health"))
    failures = check_core()
    states = [
        f"{p.key} {('on' if p.get() else 'off') if p.available() else 'not available'}" for p in preferences.PREFERENCES
    ]
    rows = [
        ("Blocker", f"{status['version']}, {'app and commands' if gui_installed() else 'commands only'}"),
        ("Installed as", ", ".join(ours) or "no package"),
        ("Complete", "yes" if not failures else red.text("; ".join(failures[:5]))),
        ("System", f"{distro.get('PRETTY_NAME') or distro.get('ID', 'unknown')}, Linux {platform.release()}"),
        ("Desktop", f"{env('XDG_CURRENT_DESKTOP') or 'none'}, {env('XDG_SESSION_TYPE') or 'no session'}"),
        ("Python", f"{platform.python_version()}{_qt()}"),
        ("Packages", ", ".join(f"{n} {v}" for n, v in sorted(packages.items())) or "unknown"),
        ("Kernel modules", lsm.read_text(encoding="utf-8").strip() if lsm.exists() else "unknown"),
        (
            "Bubblewrap",
            "missing" if not layers["bubblewrap"] else "stopped by the system" if userns.blocked() else "ready",
        ),
        ("Landlock", f"version {landlock.abi_version()}" if landlock.abi_version() else "none"),
        ("Wayland", "tells sandboxed apps apart" if wayland_context.can_tag() else "can't tell sandboxed apps apart"),
    ]
    if layers["apparmor"]:
        modes = layers["apparmor_profiles"]
        rows.append(
            ("AppArmor", f"{modes['enforce']} enforced, {modes['complain']} complain, {modes['unconfined']} unconfined")
        )
        bad = [(len(health[k]), what) for k, what in (
            ("broken_profiles", "miss an include"), ("unreadable_profiles", "only root can read"),
            ("stale_copies", "are copies of an older package"))]  # fmt: skip
        rows.append(("Profiles", ", ".join(f"{n} {what}" for n, what in bad if n) or "all in order"))
        rows.append(("AppArmor's log", health.get("apparmor_log") or "unknown"))
    if gone := health.get("apparmor_lost"):
        rows.append(("AppArmor", red.text(f"{gone['what']}, worked {gone['worked']}: {gone['reason']}")))
    rows.append(("SELinux", layers.get("selinux") or "not used"))
    rows.append(("Firewall", layers["firewall"]))
    rows.append(
        ("Monitor", "runs" if netmon_client.running() else "off" if netmon_client.installed() else "not installed")
    )
    rows.append(("Settings", ", ".join(states)))
    files = ", ".join(f"{n} {layer}" for layer, n in sorted(status["policy"]["files"].items()))
    rows.append(("Policy files", (files or "none") if status["policy"]["enabled"] else "turned off"))
    rows += [("Policy error", _typed(red.text(e))) for e in status["policy"]["errors"][:10]]
    waiting = ", ".join(f"{n} {layer}" for layer, n in sorted(plan["by_layer"].items()))
    rows.append(("Plan", f"{count(plan['changes'], 'change')} waiting ({waiting})" if waiting else "in sync"))
    outside, stale = len(coverage["outside_sandbox"]), len(coverage["stale_launchers"])
    trouble = [f"{outside} running outside" if outside else "", f"{stale} with an outdated command" if stale else ""]
    rows.append(("Sandboxed apps", ", ".join([str(coverage["wrapped"]), *filter(None, trouble)])))
    return rows


# ---------------------------------------------------------------------------
# One app
# ---------------------------------------------------------------------------
def names_of(app: DesktopApp) -> list[str]:
    """What the app's own folders can be called."""
    return [app.app_id, app.app_id.rsplit(".", 1)[-1], app.binary_name]


def find_app(apps: list[DesktopApp], wanted: str) -> DesktopApp | None:
    """By its ID, or else by the name of its program or its own, if only one app has it."""
    low = wanted.lower().removesuffix(".desktop")
    for same in (lambda a: a.app_id == wanted, lambda a: a.app_id.lower() == low):
        if hit := next(filter(same, apps), None):
            return hit
    hits = [a for a in apps if low in (a.binary_name.lower(), a.name.lower())]
    return hits[0] if len(hits) == 1 else None


def similar(apps: list[DesktopApp], wanted: str) -> list[str]:
    """IDs of the apps that may be meant."""
    low = wanted.lower()
    named = {w: a.app_id for a in apps for w in (a.app_id.lower(), a.binary_name.lower(), a.name.lower()) if w}
    close = [*(w for w in named if low in w), *difflib.get_close_matches(low, named, 5, 0.6)]
    return list(dict.fromkeys(named[w] for w in close))[:5]


_BUS_ANYBODY = re.compile(
    r"^(org\.(freedesktop|kde|gnome|gtk|a11y|mpris|xfce|cinnamon|mate)|com\.canonical|ca\.desrt)\."
)


def _policy_value(key: str, value: Any, red: Redactor, app: DesktopApp) -> str:
    """Words from the policy language as they are, everything people type themselves without names."""
    from blocker import policy

    if value in policy.ACCESS.get(key, ()) or isinstance(value, bool):
        return str(value).lower() if isinstance(value, bool) else str(value)
    if key == "sandbox" and value in policy.SANDBOX_MODES:
        return str(value)
    shown = []
    for item in policy._as_list(value):
        if key == "files.extra":
            place = f" at {red.path(item['to'])}" if item.get("to") else ""
            shown.append(f"{red.path(item['path'])}{place} ({item.get('mode', 'ro')})")
        elif key == "inbound":
            where = item["from"] if item["from"] in ("any", "lan", "trusted") else "an address"
            shown.append(f"{item['port']}/{item['proto']} from {where}")
        elif key.startswith("session-bus."):
            own = str(item).lower().startswith(app.app_id.lower())
            shown.append(str(item) if own or _BUS_ANYBODY.match(str(item)) else "*")
        elif key == "launcher.args":
            word = str(item)
            shown.append(word if re.fullmatch(r"--[a-z-]+", word) else red.path(word) if "/" in word else "*")
        else:
            shown.append("*")
    return ", ".join(shown) or "nothing"


def _policy_rows(app: DesktopApp, red: Redactor) -> Rows:
    from blocker import policy, policy_render

    if not policy_render.policy_enabled():
        return [("Policy", "turned off")]
    res = policy_render.resolve(app.app_id, app.binary_name)
    if not res.settings:
        return [("Policy", "none")]
    places = [(str(d), layer) for layer, dirs in policy.layer_dirs() for d in dirs]

    def layer(origin: str) -> str:
        shipped = str(policy.DATA_DIR)
        return "shipped" if origin.startswith(shipped) else next((x for d, x in places if origin.startswith(d)), "")

    rows = [("Policy", f"holds {', '.join(policy._as_list(res.enforce))}")]
    for key, s in sorted(res.settings.items()):
        extra = f", held by {', '.join(policy._as_list(s.enforce))}" if s.enforce is not None else ""
        lock = ", locked" if key in res.locked else ""
        where = layer(str(s.origin))
        rows.append(
            (f"  {key}", f"{_policy_value(key, s.value, red, app)}{f'  ({where})' if where else ''}{extra}{lock}")
        )
    return rows + [("  warning", _typed(red.text(w))) for w in res.warnings]


def _ago(ts: float, now: float) -> str:
    days = int((now - ts) / 86400)
    return "today" if days < 1 else f"{count(days, 'day')} ago"


def _denied(app: DesktopApp, profiles: dict[str, AppArmorProfile], red: Redactor, now: float) -> list[str]:
    """What AppArmor kept from the app, or would have, with equal lines together."""
    from blocker.backends import log_digest

    active = {p.profile_name: p for f in app.matched_apparmor if (p := profiles.get(f)) and not p.is_disabled}
    if not active:
        return []
    logged = log_digest.suggestions(log_digest.update(), DAYS, now)
    out = []
    for prof in active.values():
        times: Counter[tuple[str, ...]] = Counter()
        last: dict[tuple[str, ...], float] = {}
        for hit in logged.get(prof.profile_name, []):
            target = hit.target_display
            if m := re.search(r" ([a-z]+),$", hit.suggested_rule) if "/" in target else None:
                target = f"{m.group(1)} {red.path(target.removesuffix(' (and more)'))}"
            key = ("denied" if hit.event_type == "DENIED" else "logged only", hit.operation, target)
            times[key] += hit.count
            last[key] = max(last.get(key, 0.0), hit.last_ts)
        out.append(
            f"AppArmor, {red.names(prof.profile_name)}, last {DAYS} days: {'' if times else 'nothing denied'}".rstrip()
        )
        rows = sorted(times.items(), key=lambda kv: (kv[0][0] != "denied", -kv[1]))
        out += [f"  {n:>5}x {' '.join(key)}  ({_ago(last[key], now)})" for key, n in rows[:MOST]]
        if len(rows) > MOST:
            out.append(f"  and {len(rows) - MOST} more")
    return out


def _selinux(app: DesktopApp, red: Redactor, now: float) -> list[str]:
    from blocker.backends import selinux_log
    from blocker.helper import selinux_module

    held = app.selinux
    if held is None:
        return []
    out = [f"SELinux: holds {', '.join(held.limits) or 'nothing'}{', only logs' if held.log_only else ''}"]
    if held.missing:
        out.append(f"  chosen, but not held: {', '.join(held.missing)}")
    if "keys" in held.limits:
        out.append("  (the system's policy keeps it out of the log when keys are denied)")
    if not held.limits and not held.missing:
        return out
    try:
        hits = selinux_log.denials(f"{selinux_module.module_name(held.programs[0])}_t", DAYS)
    except OSError as exc:
        return [*out, f"  its log can't be read: {red.text(str(exc))}"]
    lines: Counter[str] = Counter()
    for d in hits:
        target = d.target if d.target.startswith("port ") else red.path(d.target) if d.target else ""
        lines[" ".join(filter(None, (
            "logged only" if d.only_logged else "denied", d.permissions, d.kind, d.target_type, target,
            f"({_ago(d.last_ts, now)})")))] += d.count  # fmt: skip
    return out + [f"  {n:>5}x {line}" for line, n in lines.most_common(MOST)]


def _missed(app: DesktopApp, red: Redactor) -> list[str]:
    from blocker.backends import missing_files

    grants = missing_files.load(app.app_id)
    if not grants:
        return []
    out: Counter[str] = Counter()
    for g in grants:
        what, who = "write" if g.write else "read", "AppArmor" if g.kernel else "the sandbox"
        out[f"{red.path(g.path)} (to {what}, kept by {who})"] += 1
    return ["Looked for, but couldn't see", *(f"  {n:>5}x {line}" for line, n in out.most_common(MOST))]


def _history(app: DesktopApp, red: Redactor) -> list[str]:
    from blocker.backends.history_db import HistoryDB

    out = []
    for c in HistoryDB().list_changes(limit=10, subject=app.app_id):
        day = time.strftime("%Y-%m-%d", time.localtime(c.created_at))
        out.append(f"  {day} {c.layer} {c.status}: {red.text(c.title)}")
        out += [
            f"      {red.text(t)}" for t in dict.fromkeys([c.problem_reason, *(i.detail for i in c.incidents)]) if t
        ]
    return ["Latest changes", *out] if out else []


def _sandbox_test(app: DesktopApp, red: Redactor) -> list[str]:
    from blocker.backends.bwrap import lint_bwrap_profile, load_bwrap_profile_by_id
    from blocker.backends.sandbox_probe import format_results, run_probe

    profile = load_bwrap_profile_by_id(app.app_id)
    if profile is None:
        return []
    out = [f"  [{sev}] {red.text(message)}" for sev, message in lint_bwrap_profile(profile)]
    if out:
        out.insert(0, "Notes on its sandbox")
    try:
        results = format_results(run_probe(profile)).splitlines()
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        return [*out, f"Its sandbox doesn't start: {red.text(str(exc))}"]
    return [*out, "Test of its sandbox", *(f"  {red.text(line)}" for line in results)]


def _how(started: str) -> str:
    """How an instance outside the sandbox was started, without another app's or service's name."""
    started = re.sub(r" \([^)]*\)", "", started)
    return re.sub(r"^the .* service$", "a service", started)


def _app_rows(app: DesktopApp, profiles: dict[str, AppArmorProfile], red: Redactor) -> Rows:
    from blocker import recommend

    system_entry = app.desktop_path.startswith(("/usr/share/", "/var/lib/flatpak/", "/var/lib/snapd/"))
    rows = [
        ("App", app.app_id),
        ("Program", red.path(app.binary_path) if app.binary_path else "not found"),
        ("Package", package_of(app.binary_path) or "none"),
        ("Menu entry", "the system's" if system_entry else "your own, or Blocker's copy"),
        (
            "Sandbox",
            "every start from the menu"
            if app.is_bwrap_overridden
            else "set up, not used by the menu"
            if app.has_saved_bwrap
            else "none",
        ),
    ]
    if app.launcher_stale:
        rows.append(("Start command", "older than the one of the installed version"))
    if rec := recommend.for_app(app):
        used = ("in use, strict" if rec.strict else "in use") if rec.in_use else "not used"
        rows.append(("Recommended", f"{rec.preset}, {used}"))
    for f in app.matched_apparmor:
        if prof := profiles.get(f):
            kind = "Blocker's copy" if prof.copy_of else f"from {prof.origin.value}"
            broken = f", misses {count(len(prof.missing_includes), 'include')}" if prof.missing_includes else ""
            rows.append(("AppArmor", f"{red.names(prof.profile_name)}, {prof.mode.value}, {kind}{broken}"))
    outside = Counter(_how(g.started_by) for g in app.outside_sandbox)
    rows.append(("Running", f"{count(len(app.running_pids), 'process', 'processes')}"))
    rows += [("  outside", f"{n} started by {red.text(how)}") for how, n in outside.items()]
    if app.display_session:
        rows.append(("Display", app.display_session))
    return rows


# ---------------------------------------------------------------------------
# Together
# ---------------------------------------------------------------------------
def _table(rows: Rows) -> list[str]:
    width = max(len(name) for name, _ in rows) + 2
    return [f"{name:<{width}}{value}" for name, value in rows]


def _part(make: Callable[..., list], *args: Any, red: Redactor) -> list[str]:
    """One part of the report. One that fails says so, instead of taking the others with it."""
    try:
        lines = make(*args)
    except Exception as exc:  # noqa: BLE001 - a report about a problem has to survive it
        what = make.__name__.strip("_").removesuffix("_rows").replace("_", " ")
        return [f"({what}: {type(exc).__name__}: {red.text(str(exc))})"]
    return _table(lines) if lines and isinstance(lines[0], tuple) else lines


def make(
    status: dict[str, Any], app: DesktopApp | None = None, profiles: dict[str, AppArmorProfile] | None = None
) -> str:
    """The report. `status` is `status.status_report()`, `app` the app that has the problem."""
    now = time.time()
    red = Redactor(names_of(app) if app is not None else ())
    parts = [_part(_system_rows, status, red, red=red)]
    if app is not None:
        profiles = profiles or {}
        parts += [
            _part(_app_rows, app, profiles, red, red=red),
            _part(_policy_rows, app, red, red=red),
            _part(_denied, app, profiles, red, now, red=red),
            _part(_selinux, app, red, now, red=red),
            _part(_missed, app, red, red=red),
            _part(_sandbox_test, app, red, red=red),
            _part(_history, app, red, red=red),
        ]
    head = [f"Blocker report, {time.strftime('%Y-%m-%d', time.localtime(now))}", INTRO]
    text = "\n\n".join("\n".join(p) for p in [head, *parts] if p) + "\n"
    return red.names(text)  # once more over all of it, for a name in a place nobody thought of


def write(text: str, target: str) -> None:
    path = Path(target).expanduser()
    path.write_text(text, encoding="utf-8")
    sys.stderr.write(f"Saved in {path}. Nothing was sent anywhere: read it, then add it to {NEW_ISSUE}\n")
