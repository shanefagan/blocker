"""Complain-to-Enforce promotion advisor using journalctl AppArmor ALLOWED logs."""

from __future__ import annotations

import contextlib
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field

from blocker.models import AppArmorMode, AppArmorProfile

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


@dataclass
class PromotionAssessment:
    ready: bool
    complaint_count: int
    window_days: int
    summary: str
    samples: list[str] = field(default_factory=list)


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


def scan_complain_activity(window_days: int = 7) -> dict[str, ProfileComplaintStats]:
    """Scan systemd journal for AppArmor ALLOWED events over the last `window_days` days."""
    if not shutil.which("journalctl"):
        return {}
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        res = subprocess.run(
            [
                "journalctl",
                "--since",
                f"{window_days} days ago",
                "-g",
                'apparmor="ALLOWED"',
                "-n",
                "400",
                "--no-pager",
                "-o",
                "short-unix",
            ],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        return parse_allowed_journal_lines(res.stdout.splitlines())
    return {}


def assess_promotion(
    profile: AppArmorProfile,
    activity: dict[str, ProfileComplaintStats],
    window_days: int = 7,
) -> PromotionAssessment:
    """Evaluate whether a Complain-mode profile has been quiet long enough to promote to Enforce."""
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

    if matched is None or matched.complaint_count == 0:
        return PromotionAssessment(
            ready=True,
            complaint_count=0,
            window_days=window_days,
            summary=(
                f"Quiet in Complain mode (0 ALLOWED complaints in the last {window_days} days) — "
                "ready to promote to Enforce (Block + Audit Log)."
            ),
        )

    return PromotionAssessment(
        ready=False,
        complaint_count=matched.complaint_count,
        window_days=window_days,
        summary=(
            f"{matched.complaint_count} ALLOWED complaint(s) logged in the last {window_days} days — "
            "keep in Complain mode until resolved."
        ),
        samples=list(matched.samples),
    )
