"""Blocker: per-app permissions for native Linux apps (Bubblewrap, AppArmor, firewall)."""

import re
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path


def _read_version() -> str:
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    if pyproject.is_file():
        m = re.search(r'^version = "([^"]+)"', pyproject.read_text(encoding="utf-8"), re.MULTILINE)
        if m:
            return m.group(1)
    try:
        return version("blocker")
    except PackageNotFoundError:
        return "0.5.0"


__version__ = _read_version()
APP_ID = "blocker"
APP_NAME = "Blocker"
