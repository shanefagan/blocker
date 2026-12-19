"""Complain-to-Enforce promotion advisor using AppArmor's log, profile age, and observed runs."""

from __future__ import annotations

import contextlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from blocker.backends.apparmor import label_profile
from blocker.i18n import count
from blocker.models import AppArmorMode, AppArmorProfile

PROFILE_SEEN_PATH = Path.home() / ".local" / "share" / "blocker" / "profile_seen.json"
# What Blocker has seen of AppArmor's log: when it watched, and each profile's last complaint.
# auditd rotates its log by size (on a busy desktop about a day's worth), so a 7-day quiet
# check only holds if Blocker read the log often enough to see every part of those 7 days.
LEDGER_PATH = Path.home() / ".local" / "share" / "blocker" / "complaint_ledger.json"
MIN_USE_DAYS = 3  # separate days Blocker must see an app in use under its profile before Enforce
DAYS_KEY = "@confined_days"  # in PROFILE_SEEN_PATH: {profile: [YYYY-MM-DD, ...]} seen applied by the kernel
LEDGER_GAP = 3600.0  # reads this far apart still count as watching continuously
LEDGER_KEEP_DAYS = 30

_AA_ALLOWED_RE = re.compile(
    r"^(\d+(?:\.\d+)?)\s+.*apparmor=\"ALLOWED\""
    r"(?:.*?operation=\"([^\"]+)\")?"
    r"(?:.*?profile=\"([^\"]+)\")?"
    r"(?:.*?(?:name|family)=\"([^\"]+)\")?"
)


@dataclass
class ProfileComplaintStats:
    profile: str
    complaint_count: int = 0
    last_complaint_ts: float = 0.0
    samples: list[str] = field(default_factory=list)


class ComplaintActivity(dict):
    """{profile: ProfileComplaintStats}, plus since when Blocker has watched the log without a gap."""

    watched_since: float | None = None


@dataclass
class PromotionAssessment:
    ready: bool
    complaint_count: int
    window_days: int
    summary: str
    samples: list[str] = field(default_factory=list)
    age_days: float = 0.0
    observed_recently: bool = False


def load_observed_profile_runs(path: Path | None = None) -> dict[str, float]:
    """Load `{profile_name: last_seen_unix_ts}` ledger of profiles observed running."""
    path = path or PROFILE_SEEN_PATH
    if not path.is_file():
        return {}
    with contextlib.suppress(OSError, json.JSONDecodeError, TypeError, ValueError):
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {str(k): float(v) for k, v in data.items() if isinstance(v, (int, float))}
    return {}


_days_cache: dict[Path, tuple[int, dict[str, list[str]]]] = {}


def load_confined_days(path: Path | None = None) -> dict[str, list[str]]:
    """{profile: [day, ...]}: days Blocker saw a process the kernel had put under the profile."""
    path = path or PROFILE_SEEN_PATH
    try:
        stamp = path.stat().st_mtime_ns
    except OSError:
        return {}
    hit = _days_cache.get(path)
    if hit is not None and hit[0] == stamp:
        return hit[1]
    days: dict[str, list[str]] = {}
    with contextlib.suppress(OSError, ValueError):
        data = json.loads(path.read_text(encoding="utf-8"))
        raw = data.get(DAYS_KEY, {}) if isinstance(data, dict) else {}
        days = {str(k): [str(d) for d in v] for k, v in raw.items() if isinstance(v, list)}
    _days_cache[path] = (stamp, days)
    return days


def update_observed_profile_runs(
    running_by_exe: dict[str, list[tuple[int, str]]],
    profiles: list[AppArmorProfile],
    *,
    now: float | None = None,
    path: Path | None = None,
) -> dict[str, float]:
    """Record timestamps for any AppArmor profile whose binary is currently running in /proc."""
    ts = time.time() if now is None else now
    path = path or PROFILE_SEEN_PATH
    seen = load_observed_profile_runs(path)
    days = load_confined_days(path)
    today = time.strftime("%Y-%m-%d", time.localtime(ts))
    oldest = time.strftime("%Y-%m-%d", time.localtime(ts - 30 * 86400))
    changed = False

    running_basenames = {Path(exe).name.lower() for exe in running_by_exe if exe}
    running_exes_low = {exe.lower() for exe in running_by_exe if exe}
    # The kernel's label names the profile that applies, whatever the binary or attachment says
    applied = {label_profile(label) for procs in running_by_exe.values() for _pid, label in procs} - {""}

    for p in profiles:
        pname = p.profile_name.lower()
        fname = p.filename.lower().removesuffix(".apparmor.d")
        att = p.attachment.lower()
        is_running = (
            p.profile_name in applied
            or pname in running_basenames
            or fname in running_basenames
            or any(exe in att for exe in running_exes_low if len(exe) >= 6)
        )
        if is_running:
            seen[p.profile_name] = ts
            seen[p.filename] = ts
            changed = True
        if p.profile_name in applied:  # use that AppArmor actually watched, not just a running binary
            for key in (p.profile_name, p.filename):
                days[key] = sorted({d for d in days.get(key, []) if d >= oldest} | {today})

    if changed:
        with contextlib.suppress(OSError):
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp = path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({**seen, DAYS_KEY: days}, fh, indent=2)
                fh.write("\n")
            tmp.replace(path)
    return seen


def parse_allowed_journal_lines(lines: list[str]) -> dict[str, ProfileComplaintStats]:
    """Parse `journalctl -o short-unix` lines containing `apparmor=\"ALLOWED\"`."""
    by_prof: dict[str, ProfileComplaintStats] = {}
    for line in lines:
        m = _AA_ALLOWED_RE.match(line.strip())
        if not m:
            continue
        ts_s, op, prof, target = m.groups()
        if not prof:
            continue
        base = prof.split("//", 1)[0]
        ts = float(ts_s)
        rec = by_prof.setdefault(base, ProfileComplaintStats(profile=base))
        rec.complaint_count += 1
        rec.last_complaint_ts = max(rec.last_complaint_ts, ts)
        if len(rec.samples) < 5:
            ts_fmt = time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
            rec.samples.append(f"[{ts_fmt}] {op or 'access'} -> {target or 'resource'}")
    return by_prof


def _load_ledger(path: Path) -> dict:
    with contextlib.suppress(OSError, ValueError):
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {"watched": list(data.get("watched", [])), "last": dict(data.get("last", {}))}
    return {"watched": [], "last": {}}


def update_ledger(
    activity: dict[str, ProfileComplaintStats], covered_from: float, now: float, path: Path | None = None
) -> tuple[float, dict[str, list]]:
    """Record this read of the log; returns (watched without a gap since, {profile: [last ts, sample]})."""
    path = path or LEDGER_PATH
    ledger = _load_ledger(path)
    spans = sorted([*ledger["watched"], [covered_from, now]])
    merged: list[list[float]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1] + LEDGER_GAP:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    keep_after = now - LEDGER_KEEP_DAYS * 86400
    ledger["watched"] = [s for s in merged if s[1] >= keep_after]
    for prof, st in activity.items():
        old = ledger["last"].get(prof)
        if not old or st.last_complaint_ts > old[0]:
            ledger["last"][prof] = [st.last_complaint_ts, st.samples[-1] if st.samples else ""]
    ledger["last"] = {k: v for k, v in ledger["last"].items() if v[0] >= keep_after}
    with contextlib.suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(ledger, fh)
        tmp.replace(path)
    current = ledger["watched"][-1] if ledger["watched"] else [now, now]
    watched_since = current[0] if current[1] >= now - LEDGER_GAP else now
    return watched_since, ledger["last"]


def scan_complain_activity(window_days: int = 7) -> ComplaintActivity:
    """AppArmor ALLOWED events over the last `window_days` days, from the journal and auditd's log,
    plus complaints Blocker noted earlier that auditd has since rotated away."""
    from blocker.backends.audit_log import apparmor_log_lines, log_coverage

    now = time.time()
    found = parse_allowed_journal_lines(apparmor_log_lines(window_days, ("ALLOWED",)))
    watched_since, last = update_ledger(found, log_coverage(window_days, ("ALLOWED",)), now)
    out = ComplaintActivity(found)
    out.watched_since = watched_since
    cutoff = now - window_days * 86400
    for prof, (ts, sample) in last.items():
        if prof not in out and ts >= cutoff:
            note = f"{sample} (noted earlier; auditd has since rotated it out of its log)".strip()
            out[prof] = ProfileComplaintStats(profile=prof, complaint_count=1, last_complaint_ts=ts, samples=[note])
    return out


def _span(seconds: float) -> str:
    hours = max(0.0, seconds) / 3600
    return f"{hours:.0f} hours" if hours < 48 else f"{hours / 24:.1f} days"


def assess_promotion(
    profile: AppArmorProfile,
    activity: dict[str, ProfileComplaintStats],
    window_days: int = 7,
    *,
    observed_runs: dict[str, float] | None = None,
    now: float | None = None,
    profile_mtime: float | None = None,
    log_blind: bool | None = None,
    confined_days: dict[str, list[str]] | None = None,
) -> PromotionAssessment:
    """Evaluate whether a Complain-mode profile has soaked >= window_days AND been observed running quietly."""
    if profile.mode != AppArmorMode.COMPLAIN:
        return PromotionAssessment(
            ready=False,
            complaint_count=0,
            window_days=window_days,
            summary="Not in Complain mode.",
        )
    if not profile.is_healthy:
        return PromotionAssessment(
            ready=False,
            complaint_count=0,
            window_days=window_days,
            summary="Resolve missing include files before enforcing.",
        )

    cur_ts = time.time() if now is None else now
    candidates = {
        profile.profile_name,
        profile.filename,
        profile.filename.removesuffix(".apparmor.d"),
    }
    matched: ProfileComplaintStats | None = None
    for c in candidates:
        if c in activity:
            matched = activity[c]
            break

    # If the profile has active ALLOWED complaints, keep it in Complain mode immediately
    if matched is not None and matched.complaint_count > 0:
        return PromotionAssessment(
            ready=False,
            complaint_count=matched.complaint_count,
            window_days=window_days,
            summary=(
                f"{count(matched.complaint_count, 'ALLOWED complaint')} logged in the last {window_days} days: "
                "keep it in Complain mode until they are resolved."
            ),
            samples=list(matched.samples),
        )

    if log_blind is None:
        from blocker.backends.audit_log import audit_log_state

        log_blind = audit_log_state().blind
    if log_blind:
        return PromotionAssessment(
            ready=False,
            complaint_count=0,
            window_days=window_days,
            summary=(
                "Blocker can't read AppArmor's log: auditd keeps it in /var/log/audit, which only root can "
                "read, so no complaints here proves nothing. Let your admin group read it from the AppArmor "
                "page before enforcing."
            ),
        )

    watched = getattr(activity, "watched_since", None)
    if watched is not None and watched > cur_ts - window_days * 86400 + LEDGER_GAP:
        return PromotionAssessment(
            ready=False,
            complaint_count=0,
            window_days=window_days,
            summary=(
                f"No complaints in the {_span(cur_ts - watched)} of AppArmor's log Blocker has watched; it wants "
                f"{window_days} days. auditd keeps only the newest part of its log, so open Blocker (or run "
                "blockerctl --status) at least daily until then."
            ),
        )

    # The soak starts when AppArmor was first seen applying the profile to the app (a running
    # binary proves nothing while AppArmor is off), or when the profile last changed if later
    days_map = confined_days if confined_days is not None else load_confined_days()
    use_days = sorted({d for c in candidates for d in days_map.get(c, [])})
    if not use_days:
        return PromotionAssessment(
            ready=False,
            complaint_count=0,
            window_days=window_days,
            summary=(
                "0 complaints, but Blocker hasn't seen this app running under the profile yet (it counts only "
                "while AppArmor applies it): use the app in Complain mode before enforcing."
            ),
        )
    mtime = profile_mtime
    if mtime is None and profile.file_path:
        with contextlib.suppress(OSError):
            mtime = Path(profile.file_path).stat().st_mtime
    first_use = time.mktime(time.strptime(use_days[0], "%Y-%m-%d"))
    soak_start = max(first_use, mtime) if mtime is not None else first_use
    age_days = max(0.0, (cur_ts - soak_start) / 86400.0)

    # Determine if the app has actually been observed running within the window
    seen_map = observed_runs if observed_runs is not None else load_observed_profile_runs()
    last_seen = 0.0
    for c in candidates:
        last_seen = max(last_seen, seen_map.get(c, 0.0))
    observed_recently = last_seen > 0.0 and (cur_ts - last_seen) <= (window_days * 86400.0)

    if age_days < float(window_days):
        rem = max(0.1, float(window_days) - age_days)
        return PromotionAssessment(
            ready=False,
            complaint_count=0,
            window_days=window_days,
            age_days=age_days,
            observed_recently=observed_recently,
            summary=(
                f"In use under this profile in Complain mode for {age_days:.1f} of {window_days} days with no "
                f"complaints so far; Enforce is suggested in {rem:.1f} more days."
            ),
        )

    if len(use_days) < MIN_USE_DAYS:
        return PromotionAssessment(
            ready=False,
            complaint_count=0,
            window_days=window_days,
            age_days=age_days,
            observed_recently=observed_recently,
            summary=(
                f"0 complaints, but Blocker has seen the app in use under this profile on "
                f"{count(len(use_days), 'day')}; it wants {MIN_USE_DAYS} separate days of use before enforcing."
            ),
        )

    if not observed_recently:
        return PromotionAssessment(
            ready=False,
            complaint_count=0,
            window_days=window_days,
            age_days=age_days,
            observed_recently=False,
            summary=(
                f"0 complaints, but this app has not been observed running in the last {window_days} days — "
                "launch and use it in Complain mode before enforcing."
            ),
        )

    return PromotionAssessment(
        ready=True,
        complaint_count=0,
        window_days=window_days,
        age_days=age_days,
        observed_recently=True,
        summary=(
            f"Observed running with 0 ALLOWED complaints over {age_days:.0f}+ days in Complain mode — "
            "ready to promote to Enforce (Block + Audit Log)."
        ),
    )
