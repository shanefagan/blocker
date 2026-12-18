"""Localized XDG user directories (`~/.config/user-dirs.dirs`), e.g. Downloads -> Téléchargements."""

from __future__ import annotations

import os
import re
from pathlib import Path

# Blocker's logical folder names -> xdg-user-dirs keys / AppArmor tunables (tunables/xdg-user-dirs)
XDG_KEYS: dict[str, str] = {
    "Desktop": "DESKTOP",
    "Downloads": "DOWNLOAD",
    "Documents": "DOCUMENTS",
    "Music": "MUSIC",
    "Pictures": "PICTURES",
    "Videos": "VIDEOS",
}
_LINE_RE = re.compile(r'^\s*XDG_([A-Z]+)_DIR\s*=\s*"(.*)"\s*$')


def _config_home(home: Path) -> Path:
    raw = os.environ.get("XDG_CONFIG_HOME", "").strip()
    return Path(raw) if raw.startswith("/") else home / ".config"


def read_user_dirs(home: Path | None = None) -> dict[str, Path]:
    """Return {KEY: absolute path} parsed from user-dirs.dirs (missing file -> {})."""
    home = home or Path.home()
    cfg = _config_home(home) / "user-dirs.dirs"
    out: dict[str, Path] = {}
    try:
        text = cfg.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    for line in text.splitlines():
        m = _LINE_RE.match(line)
        if not m:
            continue
        raw = m.group(2).replace("$HOME", str(home))
        if raw.startswith("/"):
            out[m.group(1)] = Path(raw)
    return out


def user_dir(folder: str, home: Path | None = None) -> Path:
    """Absolute path of a logical folder ("Downloads"), honouring the user's localized names."""
    home = home or Path.home()
    key = XDG_KEYS.get(folder)
    if key:
        found = read_user_dirs(home).get(key)
        if found is not None and found != home:
            return found
    return home / folder


def apparmor_dir_expr(folder: str) -> str:
    """AppArmor expression for a folder using the stock tunables (`@{HOME}/@{XDG_DOWNLOAD_DIR}`)."""
    key = XDG_KEYS.get(folder)
    return f"@{{HOME}}/@{{XDG_{key}_DIR}}" if key else f"@{{HOME}}/{folder}"
