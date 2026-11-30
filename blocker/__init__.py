"""Blocker — Linux application confinement, network radar, and firewall workbench."""

import re
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path


def _read_version() -> str:
    try:
        return version("blocker")
    except PackageNotFoundError:
        pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
        if pyproject.is_file():
            m = re.search(r'^version = "([^"]+)"', pyproject.read_text(encoding="utf-8"), re.MULTILINE)
            if m:
                return m.group(1)
        return "0.1.0"


__version__ = _read_version()
APP_ID = "blocker"
APP_NAME = "Blocker"
