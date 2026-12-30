"""Blocker's own rollup of AppArmor's log: per day and profile, what was complained about and denied.

auditd rotates its log by size and deletes the oldest file, so on a busy desktop the log may hold
less than an hour around a system update. Blocker therefore reads only what's new each time (by
inode and offset for auditd's files, by cursor for the journal) and keeps a compact summary in
~/.local/share/blocker/apparmor_digest.json: counts, a few samples and the rule it would suggest,
per profile and day, for 30 days. It also records which stretches of log it read and where auditd
deleted log before Blocker got to it, so "no complaints for 7 days" means Blocker saw those 7 days.

The summary is updated whenever Blocker or `blockerctl status` reads the log, and by the optional
background job (`blockerctl digest` from a systemd user timer and path unit).
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import shutil
import subprocess
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from blocker.backends import audit_log

DIGEST_PATH = Path.home() / ".local" / "share" / "blocker" / "apparmor_digest.json"
KEEP_DAYS = 30
GAP = 3600.0  # reads this far apart still count as watching without a break
MAX_RULES = 200  # per profile and day
LOUD_DAYS = 2  # a loud profile: in the last LOUD_DAYS days ...
LOUD_SHARE = 0.25  # ... at least this share of AppArmor's messages ...
LOUD_PER_DAY = 5000  # ... and at least this many a day
MAX_SAMPLES = 5
RECENT_IDS = 5000  # events remembered to drop the same message read from journal and audit log
_EVENT_RE = re.compile(r'audit\((\d+(?:\.\d+)?):(\d+)\):.*?apparmor="(ALLOWED|DENIED)"(.*)$')
_cache: dict[str, tuple[float, dict]] = {}
_CACHE_SECONDS = 30.0


@dataclass
class ReadResult:
    events: int = 0
    covered_from: float | None = None  # this read saw everything from here to now (None: blind)
    lost: tuple[float, float] | None = None  # auditd deleted this stretch before Blocker read it


@dataclass
class Digest:
    data: dict[str, Any] = field(default_factory=dict)
    full: set[tuple[str, str]] = field(default_factory=set)  # days and profiles without room for more rules

    @property
    def days(self) -> dict[str, dict]:
        return self.data.setdefault("days", {})

    @property
    def watched(self) -> list[list[float]]:
        return self.data.setdefault("watched", [])

    @property
    def lost(self) -> list[list[float]]:
        return self.data.setdefault("lost", [])

    def watched_since(self, now: float | None = None) -> float | None:
        """Start of the unbroken stretch of log Blocker has read up to now (None: nothing yet)."""
        now = time.time() if now is None else now
        if not self.watched or self.watched[-1][1] < now - GAP:
            return None
        return self.watched[-1][0]

    def recent_loss(self, since: float) -> tuple[float, float] | None:
        hits = [s for s in self.lost if s[1] >= since]
        return (hits[-1][0], hits[-1][1]) if hits else None


def _day(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def load(path: Path | None = None) -> Digest:
    with contextlib.suppress(OSError, ValueError):
        data = json.loads((path or DIGEST_PATH).read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("version") == 1:
            return Digest(data)
    return Digest({"version": 1})


def _save(digest: Digest, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(digest.data, fh, separators=(",", ":"))
    tmp.replace(path)


# ---------------------------------------------------------------------------
# Reading what's new
# ---------------------------------------------------------------------------
def _first_ts(path: Path) -> float | None:
    with contextlib.suppress(OSError), path.open("rb") as fh:
        m = re.search(rb"audit\((\d+(?:\.\d+)?):", fh.readline(8192))
        return float(m.group(1)) if m else None
    return None


def _read_audit(digest: Digest, since: float) -> tuple[list[str], ReadResult]:
    """New AppArmor lines from auditd's files, oldest first. Offsets are kept per inode, since
    rotation only renames files; a file older than the window is skipped whole."""
    offsets: dict[str, list] = digest.data.get("offsets", {})
    fresh: dict[str, list] = {}
    lines: list[str] = []
    oldest_first: float | None = None
    for f in reversed(audit_log._audit_files()):  # oldest first
        try:
            st = f.stat()
        except OSError:
            continue
        ino = str(st.st_ino)
        offset, first = offsets.get(ino, [0, None])
        actual = _first_ts(f)
        if first != actual or offset > st.st_size:  # a new file on a reused inode
            offset, first = 0, actual
        if oldest_first is None:
            oldest_first = first
        if st.st_mtime < since:
            offset = st.st_size
        elif offset < st.st_size:
            try:
                with f.open("rb") as fh:
                    fh.seek(offset)
                    data = fh.read(st.st_size - offset)
            except OSError:
                data = b""
            cut = data.rfind(b"\n") + 1  # the current file may end mid-line
            lines += [ln.decode("utf-8", errors="replace") for ln in data[:cut].splitlines() if b'apparmor="' in ln]
            offset += cut
        fresh[ino] = [offset, first]
    digest.data["offsets"] = fresh

    res = ReadResult()
    last = digest.data.get("last_read")
    if last is None:  # the first read covers whatever auditd still holds
        res.covered_from = max(since, oldest_first) if oldest_first is not None else time.time()
    elif oldest_first is not None and oldest_first > last + 1:
        res.lost = (last, oldest_first)  # a file holding log after the last read was deleted unread
        res.covered_from = oldest_first
    else:
        res.covered_from = last
    return lines, res


def _read_journal(digest: Digest, since_days: int) -> list[str]:
    if not shutil.which("journalctl"):
        return []
    cursor = digest.data.get("journal_cursor", "")
    where = ["--after-cursor", cursor] if cursor else ["--since", f"{since_days} days ago"]
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        res = subprocess.run(
            [
                "journalctl",
                *where,
                "-g",
                'apparmor="(ALLOWED|DENIED)"',
                "--no-pager",
                "-o",
                "short-unix",
                "--show-cursor",
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        out = res.stdout.splitlines()
        if out and out[-1].startswith("-- cursor: "):
            digest.data["journal_cursor"] = out.pop()[len("-- cursor: ") :]
        return out
    return []


def _compact(rules: dict[str, list]) -> None:
    """Fold a full day's rules (FOLD_AT files in one folder -> folder/*) to make room."""
    from blocker.backends.rule_shapes import fold_map

    for rule, target in fold_map(list(rules)).items():
        entry = rules.pop(rule)
        cur = rules.get(target)
        if cur is None:
            rules[target] = [entry[0], entry[1], f"{entry[2]} (and more)", *entry[3:]]
            continue
        cur[0] = "DENIED" if "DENIED" in (cur[0], entry[0]) else cur[0]
        cur[3] += entry[3]
        cur[4] = max(cur[4], entry[4])
        cur[5] = cur[5] or entry[5]


def _add_event(digest: Digest, ts: float, verdict: str, tail: str) -> None:
    from blocker.backends.log_tuner import parse_audit_kv, suggest_rule_from_kv
    from blocker.backends.rule_shapes import folded_into, generalise

    kv = parse_audit_kv(tail)
    profile = kv.get("profile", "").split("//", 1)[0].strip()
    if not profile:
        return
    day = _day(ts)
    rec = digest.days.setdefault(day, {}).setdefault(
        profile, {"allowed": 0, "denied": 0, "last": 0.0, "samples": [], "rules": {}}
    )
    rec["allowed" if verdict == "ALLOWED" else "denied"] += 1
    rec["last"] = max(rec["last"], ts)
    target_disp, rule, warn = suggest_rule_from_kv(kv)
    op = kv.get("operation", "access")
    if verdict == "ALLOWED" and len(rec["samples"]) < MAX_SAMPLES:
        rec["samples"].append(
            f"[{time.strftime('%Y-%m-%d %H:%M', time.localtime(ts))}] {op} -> {target_disp or 'resource'}"
        )
    if not rule:
        return
    rule = generalise(rule)
    rules = rec["rules"]
    hit = rules.get(rule)
    if hit is None and (into := folded_into(rule, rules)) is not None:
        hit = rules[into]
    if hit is None and len(rules) >= MAX_RULES and (day, profile) not in digest.full:
        _compact(rules)
        hit = rules.get(rule)
        if hit is None and (into := folded_into(rule, rules)) is not None:
            hit = rules[into]
    if hit is None:
        if len(rules) >= MAX_RULES:
            digest.full.add((day, profile))  # no rule comes or goes any more, so there is nothing new to fold
            return
        rules[rule] = [verdict, op, target_disp, 1, ts, warn]
    else:
        hit[0] = "DENIED" if "DENIED" in (hit[0], verdict) else hit[0]
        hit[3] += 1
        hit[4] = max(hit[4], ts)


def _ingest(digest: Digest, lines: list[str]) -> int:
    recent = digest.data.get("recent_ids", [])
    seen = set(recent)
    added = 0
    for line in lines:
        m = _EVENT_RE.search(line.partition("\x1d")[0])  # auditd adds names after it, which the journal hasn't
        if m is None:
            continue
        # One system call can have several messages under the same number: a rename has two
        event_id = f"{m.group(1)}:{m.group(2)}:{zlib.crc32(m.group(4).strip().encode()):x}"
        if event_id in seen:
            continue
        seen.add(event_id)
        recent.append(event_id)
        _add_event(digest, float(m.group(1)), m.group(3), m.group(4))
        added += 1
    digest.data["recent_ids"] = recent[-RECENT_IDS:]
    return added


def _note_watched(digest: Digest, start: float, end: float, *, after_loss: bool = False) -> None:
    if after_loss:  # never bridge log auditd deleted unread, however short the gap
        digest.data["watched"] = [*digest.watched, [start, end]]
        return
    spans = sorted([*digest.watched, [start, end]])
    merged: list[list[float]] = []
    for s, e in spans:
        if merged and s <= merged[-1][1] + GAP:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    digest.data["watched"] = merged


def _prune(digest: Digest, now: float) -> None:
    keep_after = now - KEEP_DAYS * 86400
    oldest_day = _day(keep_after)
    digest.data["days"] = {d: v for d, v in digest.days.items() if d >= oldest_day}
    digest.data["watched"] = [s for s in digest.watched if s[1] >= keep_after]
    digest.data["lost"] = [s for s in digest.lost if s[1] >= keep_after]


def update(path: Path | None = None, *, force: bool = False) -> Digest:
    """Read what's new in AppArmor's log into the summary, and return it."""
    path = path or DIGEST_PATH
    key = str(path)
    hit = _cache.get(key)
    if hit is not None and not force and time.monotonic() - hit[0] < _CACHE_SECONDS:
        return Digest(hit[1])
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.with_suffix(".lock").open("w") as lock:  # the background job and the app may overlap
        fcntl.flock(lock, fcntl.LOCK_EX)
        digest = load(path)
        now = time.time()
        since = now - KEEP_DAYS * 86400
        state = audit_log.audit_log_state()
        lines = _read_journal(digest, KEEP_DAYS)
        res = ReadResult()
        if state.running and state.readable:
            audit_lines, res = _read_audit(digest, since)
            lines += audit_lines
        elif not state.running:
            last = digest.data.get("last_read")
            res.covered_from = last if last is not None else since  # the journal keeps everything
        res.events = _ingest(digest, lines)
        if res.covered_from is not None:
            _note_watched(digest, res.covered_from, now, after_loss=res.lost is not None)
            digest.data["last_read"] = now
        if res.lost is not None:
            digest.lost.append(list(res.lost))
        _prune(digest, now)
        with contextlib.suppress(OSError):
            _save(digest, path)
    _cache[key] = (time.monotonic(), digest.data)
    return digest


# ---------------------------------------------------------------------------
# Questions the rest of Blocker asks
# ---------------------------------------------------------------------------
def _window_days(window_days: int, now: float) -> list[str]:
    return [_day(now - i * 86400) for i in range(window_days + 1)]


def complaint_activity(digest: Digest, window_days: int = 7, now: float | None = None):
    """{profile: ProfileComplaintStats} of ALLOWED messages in the window, with watched_since."""
    from blocker.backends.enforce_advisor import ComplaintActivity, ProfileComplaintStats

    now = time.time() if now is None else now
    cutoff = now - window_days * 86400
    out = ComplaintActivity()
    out.watched_since = digest.watched_since(now)
    for day in _window_days(window_days, now):
        for prof, rec in digest.days.get(day, {}).items():
            if not rec["allowed"] or rec["last"] < cutoff:
                continue
            st = out.setdefault(prof, ProfileComplaintStats(profile=prof))
            st.complaint_count += rec["allowed"]
            st.last_complaint_ts = max(st.last_complaint_ts, rec["last"])
            st.samples = (st.samples + rec["samples"])[:MAX_SAMPLES]
    return out


def suggestions(digest: Digest, window_days: int = 7, now: float | None = None):
    """{profile: [AppArmorLogSuggestion]} merged over the window, denials first."""
    from blocker.backends.log_tuner import AppArmorLogSuggestion

    now = time.time() if now is None else now
    cutoff = now - window_days * 86400
    grouped: dict[tuple[str, str], AppArmorLogSuggestion] = {}
    for day in _window_days(window_days, now):
        for prof, rec in digest.days.get(day, {}).items():
            for rule, (verdict, op, target, n, last, warn) in rec["rules"].items():
                if last < cutoff:
                    continue
                cur = grouped.get((prof, rule))
                if cur is None:
                    grouped[(prof, rule)] = AppArmorLogSuggestion(
                        profile=prof,
                        event_type=verdict,
                        operation=op,
                        target_display=target,
                        suggested_rule=rule,
                        count=n,
                        last_ts=last,
                        sensitive_warning=warn,
                    )
                else:
                    cur.count += n
                    cur.last_ts = max(cur.last_ts, last)
                    if verdict == "DENIED":
                        cur.event_type = "DENIED"
    from blocker.backends.rule_shapes import shape

    by_prof: dict[str, list[AppArmorLogSuggestion]] = {}
    for item in grouped.values():
        by_prof.setdefault(item.profile, []).append(item)
    return {prof: shape(lst) for prof, lst in by_prof.items()}


def loud_profiles(digest: Digest, now: float | None = None) -> list[tuple[str, float, float]]:
    """[(profile, messages a day, share of all)] for profiles that fill most of AppArmor's log, loudest
    first. One noisy profile (a terminal in Complain runs everything you type under its profile)
    pushes every other profile's messages out of auditd's log before Blocker can read them."""
    now = time.time() if now is None else now
    totals: dict[str, int] = {}
    for day in _window_days(LOUD_DAYS - 1, now):  # today and the days before it
        for prof, rec in digest.days.get(day, {}).items():
            totals[prof] = totals.get(prof, 0) + rec.get("allowed", 0) + rec.get("denied", 0)
    everything = sum(totals.values())
    if not everything:
        return []
    out = [
        (prof, n / LOUD_DAYS, n / everything)
        for prof, n in totals.items()
        if n / everything >= LOUD_SHARE and n / LOUD_DAYS >= LOUD_PER_DAY
    ]
    return sorted(out, key=lambda x: -x[2])


def growth_per_day() -> float | None:
    """How many MB auditd writes a day here, from the files it keeps (None when unknown)."""
    files = audit_log._audit_files()
    if not files:
        return None
    oldest = _first_ts(files[-1])
    total = 0
    for f in files:
        with contextlib.suppress(OSError):
            total += f.stat().st_size
    if oldest is None or time.time() - oldest < 3600:
        return None
    return total / 1e6 / ((time.time() - oldest) / 86400)


# ---------------------------------------------------------------------------
# The optional background job (systemd user units shipped in the package)
# ---------------------------------------------------------------------------
BACKGROUND_UNITS = ("blocker-log-digest.timer", "blocker-log-digest.path")


def _systemctl_user(*args: str) -> tuple[bool, str]:
    if not shutil.which("systemctl"):
        return False, "systemctl not found"
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        res = subprocess.run(["systemctl", "--user", *args], capture_output=True, text=True, timeout=15, check=False)
        return res.returncode == 0, (res.stdout + res.stderr).strip()
    return False, "systemctl --user did not answer"


def background_enabled() -> bool:
    """Both the hourly timer and the on-rotation path unit are enabled for this user."""
    return all(_systemctl_user("is-enabled", "--quiet", unit)[0] for unit in BACKGROUND_UNITS)


def set_background(on: bool) -> tuple[bool, str]:
    """Turn the background summary on (enable and start the units) or off; (ok, message)."""
    ok, msg = _systemctl_user("enable" if on else "disable", "--now", *BACKGROUND_UNITS)
    if ok:
        return True, "on" if on else "off"
    return False, msg.splitlines()[-1] if msg else "systemctl --user failed"
