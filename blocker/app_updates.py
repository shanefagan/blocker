"""Whether an app was updated since you set its permissions, or since it last worked in its sandbox.

A new version may need something that the one before didn't. So when an app stops working, an update that
came after it last worked is a likelier reason than a change from before. Nobody is told about updates by
themselves: on most systems, there are some every day.

The package database knows the version that is installed and since when. Blocker keeps the ones it saw,
to name the version from before. The launcher keeps when an app last ran well in its sandbox. No Qt.
"""

from __future__ import annotations

import contextlib
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path

from blocker.i18n import tr
from blocker.models import DesktopApp

VERSIONS_PATH = Path.home() / ".local" / "share" / "blocker" / "app_versions.json"
WORKED_DIR = Path.home() / ".local" / "share" / "blocker" / "worked"
KEEP = 5  # versions of one app
OWN_PLACES = ("/opt/", "/usr/local/", f"{Path.home()}/")  # where apps are that no package manager knows


@dataclass(frozen=True)
class Update:
    when: float
    version: str = ""  # "" if nothing knows it
    before: str = ""

    def versions(self) -> str:
        """ "1.2 → 1.3, yesterday" """
        from blocker.problems import ago

        known = f"{self.before} → {self.version}" if self.before and self.version else self.version
        return f"{known}, {ago(self.when)}" if known else ago(self.when)


# ---------------------------------------------------------------------------
# What is kept
# ---------------------------------------------------------------------------
def _load() -> dict[str, list]:
    with contextlib.suppress(OSError, ValueError):
        data = json.loads(VERSIONS_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if isinstance(v, list)}
    return {}


def _seen(kept: list) -> list[tuple[str, float]]:
    """(version, since when), the newest last."""
    out = []
    for entry in kept:
        with contextlib.suppress(TypeError, ValueError):
            version, since = entry
            out.append((str(version), float(since)))
    return out


def _installed(apps: list[DesktopApp]) -> dict[str, tuple[str, float]]:
    """The version of each app and when it came, as far as anything knows."""
    from blocker.backends.unused_apps import _desktop_appimage_info, lookup_packages_for_apps

    out = {aid: (p.version, p.install_date) for aid, p in lookup_packages_for_apps(apps).items() if p.version}
    for app in apps:
        if app.app_id in out:
            continue
        image, version = _desktop_appimage_info(app)
        path = os.path.realpath(image or app.binary_path or "/")
        if path.startswith(OWN_PLACES):
            with contextlib.suppress(OSError):
                out[app.app_id] = version, Path(path).stat().st_ctime  # (the other times can be the packager's)
    return out


def note(apps: list[DesktopApp]) -> None:
    """Keep the versions that are installed now."""
    kept = _load()
    new = {}
    for aid, (version, since) in _installed(apps).items():
        seen = _seen(kept.get(aid, []))
        last = seen[-1] if seen else None
        if last is None or version != last[0] or (not version and since > last[1]):
            seen.append((version, since or (time.time() if last else 0.0)))
        new[aid] = [list(x) for x in seen[-KEEP:]]
    if new == kept:
        return
    with contextlib.suppress(OSError):  # it is only told less
        VERSIONS_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = VERSIONS_PATH.with_suffix(f".{os.getpid()}.tmp")
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as fh:
            json.dump(new, fh, separators=(",", ":"))
        tmp.replace(VERSIONS_PATH)


def _worked_file(app_id: str) -> Path:
    from blocker.backends.bwrap import _sanitize_app_id

    return WORKED_DIR / _sanitize_app_id(app_id)


def note_worked(app_id: str) -> None:
    """It ran well in its sandbox just now."""
    with contextlib.suppress(OSError, ValueError):
        WORKED_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        _worked_file(app_id).touch(mode=0o600)
        os.utime(_worked_file(app_id))


def worked(app_id: str) -> float:
    """When it last ran well in its sandbox, 0 if that isn't known."""
    with contextlib.suppress(OSError, ValueError):
        return _worked_file(app_id).stat().st_mtime
    return 0.0


# ---------------------------------------------------------------------------
# What follows from it
# ---------------------------------------------------------------------------
def since(app_id: str, then: float) -> Update | None:
    """The update after `then`, None if there was none."""
    seen = _seen(_load().get(app_id, []))
    if not seen or seen[-1][1] <= then:
        return None
    before = next((version for version, when in reversed(seen[:-1]) if when <= then), "")
    return Update(seen[-1][1], seen[-1][0], before)


def since_set(app_id: str) -> Update | None:
    """The update since you last changed what this app may do."""
    from blocker.policy_render import user_policy_path

    try:
        return since(app_id, user_policy_path(app_id).stat().st_mtime)
    except OSError:
        return None  # nothing was set


def ran_since(app_id: str, update: Update) -> bool | None:
    """Whether it ran well in its sandbox after the update. None if it never did while Blocker kept count."""
    last = worked(app_id)
    return last > update.when if last else None


def in_words(app_id: str, *, sandboxed: bool) -> str:
    """For a list of the app's permissions, "" when there is nothing to say."""
    update = since_set(app_id)
    if update is None:
        return ""
    text = tr("Updated since you set this ({versions}).").format(versions=update.versions())
    ran = ran_since(app_id, update) if sandboxed else None
    if ran is not None:
        text += " " + (tr("It ran well in its sandbox since.") if ran else tr("It hasn't run in its sandbox since."))
    return text


def as_dict(app_id: str) -> dict[str, str | bool | None] | None:
    """The same for programs; None when it wasn't updated since you set its permissions, or you set none."""
    update = since_set(app_id)
    if update is None:
        return None
    return {
        "when": time.strftime("%Y-%m-%d %H:%M", time.localtime(update.when)),
        "version": update.version,
        "before": update.before,
        "ran_since": ran_since(app_id, update),
    }


def suspect(app_id: str, changed: float, failed: float) -> str:
    """Whether an update is a likely reason for what went wrong at `failed`, after a change at `changed`."""
    last = worked(app_id)
    last = last if changed < last < failed else 0.0
    update = since(app_id, last or changed)
    if update is None or update.when > failed:
        return ""
    if last:
        return tr("It worked until it was updated ({versions}), so the new version may need more.").format(
            versions=update.versions()
        )
    return tr("It was also updated since then ({versions}), so the new version may be the reason.").format(
        versions=update.versions()
    )
