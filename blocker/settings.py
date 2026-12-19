"""Blocker's own preferences: ~/.config/blocker/settings.json (small, per user, never root's)."""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
from typing import Any

SETTINGS_PATH = Path.home() / ".config" / "blocker" / "settings.json"


def load(path: Path | None = None) -> dict[str, Any]:
    with contextlib.suppress(OSError, ValueError):
        data = json.loads((path or SETTINGS_PATH).read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    return {}


def get(key: str, default: Any = None, path: Path | None = None) -> Any:
    return load(path).get(key, default)


def put(key: str, value: Any, path: Path | None = None) -> None:
    path = path or SETTINGS_PATH
    data = load(path)
    data[key] = value
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")
    tmp.replace(path)
