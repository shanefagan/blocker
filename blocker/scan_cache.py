"""Answers from slow checks, kept between starts in ~/.cache/blocker.

Each answer is stored with a stamp of what it depends on: Blocker's own version, and for instance
the package database or the files a profile includes. When the stamp differs, the answer is worked
out again, so an update never shows what was true for the version before it. Deleting the folder is
always safe.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import tempfile
import threading
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from blocker import __version__

CACHE_DIR = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "blocker"
MAX_ENTRIES = 400  # per file; the oldest go first
# Changes whenever a package is installed, updated or removed
PACKAGE_DBS = (
    Path("/var/lib/pacman/local"),
    Path("/var/lib/dpkg/status"),
    Path("/usr/lib/sysimage/rpm/rpmdb.sqlite"),
    Path("/usr/lib/sysimage/rpm/rpmdb.sqlite-wal"),
    Path("/var/lib/rpm/rpmdb.sqlite"),
    Path("/var/lib/rpm/rpmdb.sqlite-wal"),
)
_lock = threading.Lock()


def file_stamp(paths: Iterable[Path]) -> str:
    """Differs when one of these files or folders was changed, added or removed."""
    digest = hashlib.sha256()
    for path in paths:
        try:
            st = path.stat()
            digest.update(f"{path}\0{st.st_ino}\0{st.st_mtime_ns}\0{st.st_size}\n".encode())
        except OSError:
            digest.update(f"{path}\0-\n".encode())
    return digest.hexdigest()


def packages_stamp() -> str:
    """Differs after any package was installed, updated or removed; '' when there is no database to go by."""
    present = [p for p in PACKAGE_DBS if p.exists()]
    return file_stamp(present) if present else ""


def _read(name: str) -> dict[str, list]:
    with contextlib.suppress(OSError, ValueError):
        data = json.loads((CACHE_DIR / f"{name}.json").read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("blocker") == __version__ and isinstance(data.get("answers"), dict):
            return data["answers"]
    return {}


def get(name: str, key: str, stamp: str) -> Any | None:
    """The kept answer, or None when there is none for this stamp and this version of Blocker."""
    hit = _read(name).get(key)
    return hit[1] if isinstance(hit, list) and len(hit) == 2 and hit[0] == stamp else None


def put(name: str, key: str, stamp: str, value: Any) -> None:
    """Keep an answer. Not being able to is no error: it is worked out again next time."""
    with _lock, contextlib.suppress(OSError):
        answers = _read(name)
        answers.pop(key, None)
        answers[key] = [stamp, value]
        for old in list(answers)[:-MAX_ENTRIES]:
            del answers[old]
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=CACHE_DIR, prefix=f".{name}.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"blocker": __version__, "answers": answers}, fh, separators=(",", ":"))
            Path(tmp).replace(CACHE_DIR / f"{name}.json")
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise


def remember(name: str, key: str, stamp: str, work_out: Callable[[], Any]) -> Any:
    """The kept answer for this stamp, else work it out and keep it. Falsy answers (often a failed
    command) and an empty stamp are never kept."""
    if stamp and (hit := get(name, key, stamp)) is not None:
        return hit
    value = work_out()
    if stamp and value:
        put(name, key, stamp, value)
    return value
