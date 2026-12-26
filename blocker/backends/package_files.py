"""The package an app came in: its name, its version and its files. And what tagalong follows. No Qt."""

from __future__ import annotations

import contextlib
import itertools
import os
import shutil
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path

from blocker import scan_cache
from blocker.models import DesktopApp

TAGALONG = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "tagalong" / "repos.toml"
PACMAN_DB = Path("/var/lib/pacman/local")
MAX_PARTS = 30  # packages built from one source


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    files: tuple[str, ...]


def _run(*argv: str) -> str:
    env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        res = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=20, check=False)
        return res.stdout
    return ""


def _sources() -> dict[str, str]:
    """Which source each installed package was built from. An app's plug-ins are often packages of their own."""
    if shutil.which("pacman"):
        out = {}
        for desc in PACMAN_DB.glob("*/desc"):
            with contextlib.suppress(OSError):
                lines = desc.read_text(encoding="utf-8", errors="replace").splitlines()
                fields = {k: v for k, v in itertools.pairwise(lines) if k in ("%NAME%", "%BASE%")}
                if name := fields.get("%NAME%"):
                    out[name] = fields.get("%BASE%", name)
        return out
    if shutil.which("dpkg-query"):
        text = _run("dpkg-query", "-W", "-f", "${Package}\t${source:Package}\n")
    elif shutil.which("rpm"):
        text = _run("rpm", "-qa", "--qf", "%{NAME}\t%{SOURCERPM}\n")
    else:
        return {}
    return dict(line.split("\t", 1) for line in text.splitlines() if "\t" in line)


def _files(names: list[str]) -> list[str]:
    if shutil.which("pacman"):
        text = _run("pacman", "-Qlq", *names)
    elif shutil.which("dpkg-query"):
        text = _run("dpkg-query", "-L", *names)
    else:
        text = _run("rpm", "-ql", *names)
    return [line for line in text.splitlines() if line.startswith("/") and not line.endswith("/")]


def package_of(app: DesktopApp) -> Package | None:
    """The app's package, with the files of those that were built with it."""
    from blocker.backends.unused_apps import lookup_packages_for_apps

    meta = lookup_packages_for_apps([app]).get(app.app_id)
    if meta is None or not meta.version:
        return None

    def ask() -> list[str]:
        sources = _sources()
        source = sources.get(meta.name)
        parts = [n for n, s in sources.items() if s == source and n != meta.name] if source else []
        return _files([meta.name, *(sorted(parts) if len(parts) < MAX_PARTS else [])])

    files = scan_cache.remember("package-files", meta.name, scan_cache.packages_stamp(), ask)
    return Package(meta.name, meta.version, tuple(files))


def from_tagalong(path: Path | None = None) -> dict[str, str]:
    """Packages that tagalong follows, and the repository of each."""
    with contextlib.suppress(OSError, ValueError):
        data = tomllib.loads((path or TAGALONG).read_text(encoding="utf-8"))
        repos = data.get("repo", [])
        if isinstance(repos, list):
            return {
                str(name): str(r.get("repo", ""))
                for r in repos
                if isinstance(r, dict) and isinstance(r.get("packages"), list)
                for name in r["packages"]
            }
    return {}
