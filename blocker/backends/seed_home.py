"""Copy an app's own settings into its sandbox home, once, so it doesn't start from scratch."""

from __future__ import annotations

import contextlib
import os
import shutil
from pathlib import Path

from blocker.backends import bwrap
from blocker.models import DesktopApp

MAX_BYTES = 200 * 1024**2  # settings, not a game library


def _names(app: DesktopApp) -> list[str]:
    last = app.app_id.rsplit(".", 1)[-1]
    names = [app.app_id, app.desktop_filename.removesuffix(".desktop"), app.binary_name, last, last.lower()]
    return [n for n in dict.fromkeys(names) if n and "/" not in n and n not in (".", "..")]


def sandbox_home(app_id: str) -> Path:
    return bwrap.SANDBOX_HOMES_DIR / bwrap._sanitize_app_id(app_id)


def is_fresh(app_id: str) -> bool:
    """The app hasn't run in its sandbox home yet (a folder without files counts as new)."""
    home = sandbox_home(app_id)
    return not any(files for _d, _s, files in os.walk(home)) if home.is_dir() else True


def _size(path: Path) -> int:
    if path.is_file():
        return path.stat().st_size
    total = 0
    for folder, _dirs, files in os.walk(path):
        for name in files:
            with contextlib.suppress(OSError):
                total += (Path(folder) / name).lstat().st_size
    return total


def own_settings(app: DesktopApp) -> list[Path]:
    """The app's settings and data in your real home, by the names apps use for them."""
    home, found = Path.home(), []
    for name in _names(app):
        for rel in (f".config/{name}", f".config/{name}rc", f".config/{name}.conf", f".local/share/{name}"):
            path = home / rel
            if path not in found and path.exists() and not path.is_symlink():
                found.append(path)
    total = 0
    for path in list(found):
        size = _size(path)
        if total + size > MAX_BYTES:
            found.remove(path)
        else:
            total += size
    return found


def offer(app: DesktopApp, home_mode: str) -> list[Path]:
    """What there is to copy, when the app is about to start with an empty home of its own."""
    return own_settings(app) if home_mode == "sandbox" and is_fresh(app.app_id) else []


def copy_settings(app: DesktopApp) -> list[Path]:
    """Copy them in. Nothing already in the sandbox home is replaced, and links aren't followed."""
    home, target, done = Path.home(), sandbox_home(app.app_id), []
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    for source in own_settings(app):
        dest = target / source.relative_to(home)
        if dest.exists():
            continue
        dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if source.is_dir():
            shutil.copytree(source, dest, symlinks=True, ignore=_skip_special)
        else:
            shutil.copy2(source, dest)
        done.append(source)
    return done


def _skip_special(folder: str, names: list[str]) -> list[str]:
    """Sockets and pipes: copying one would fail or hang."""
    paths = ((n, Path(folder) / n) for n in names)
    return [n for n, p in paths if not (p.is_symlink() or p.is_file() or p.is_dir())]
