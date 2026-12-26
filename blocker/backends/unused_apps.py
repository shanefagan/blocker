"""Unused app & package detection: combine desktop launch history with package ownership.

Combines Blocker's own running-process ledger (`app_seen.json`), KDE's Activity Manager SQLite
cache (read-only), systemd user session unit launches in the journal, and Blocker's existing
AppArmor/network observation caches. Filesystem `atime` is deliberately not used because modern
setups (including Btrfs defaults) mount with `noatime`.

Everything here is read-only apart from Blocker's own `app_seen.json` ledger, and Qt-free so
`blockerctl unused` works without Qt installed.
"""

from __future__ import annotations

import configparser
import contextlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import time
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from blocker import scan_cache, settings
from blocker.backends import autostart_intel, coverage
from blocker.models import DesktopApp

if TYPE_CHECKING:
    from blocker.backends.risk import Risk

APP_SEEN_PATH = Path.home() / ".local" / "share" / "blocker" / "app_seen.json"
KAM_DB_PATH = Path.home() / ".local" / "share" / "kactivitymanagerd" / "resources" / "database"
IGNORED_SETTINGS_KEY = "unused_ignored_groups"
APPIMAGE_DIRS: tuple[Path, ...] = (Path.home() / "Applications", Path.home() / ".local" / "bin")
FLATPAK_SYSTEM_DIR = Path("/var/lib/flatpak")
FLATPAK_USER_DIR = Path.home() / ".local" / "share" / "flatpak"
MOUNTS_PATH = Path("/proc/mounts")

_SKIP_PACKAGES = frozenset({"blocker", "blocker-core"})
_CORE_DESKTOP_GROUPS = frozenset(
    {
        "base",
        "base-devel",
        "budgie",
        "cinnamon",
        "deepin",
        "gnome",
        "lxqt",
        "mate",
        "metapackages",
        "plasma",
        "xfce4",
    }
)
_DE_SUITE_GROUPS = frozenset(
    {
        "cachyos",
        "endeavouros",
        "fedora",
        "garuda",
        "gnome-extra",
        "kde-applications",
        "kde-graphics",
        "kde-multimedia",
        "kde-network",
        "kde-system",
        "kde-utilities",
        "manjaro",
        "mate-extra",
        "ubuntu",
        "xfce4-goodies",
    }
)
_CORE_SHELL_PACKAGES = frozenset(
    {
        "cinnamon",
        "cinnamon-desktop-environment",
        "fedora-release",
        "fedora-workstation-repositories",
        "gdm",
        "gnome-control-center",
        "gnome-core",
        "gnome-session",
        "gnome-shell",
        "kubuntu-desktop",
        "lightdm",
        "lxqt-session",
        "mate-session-manager",
        "plasma-desktop",
        "plasma-meta",
        "plasma-workspace",
        "sddm",
        "systemsettings",
        "ubuntu-desktop",
        "ubuntu-desktop-minimal",
        "xfce4-session",
        "xubuntu-desktop",
    }
)
_OS_BRAND_PREFIXES = (
    "cachyos-",
    "endeavouros-",
    "fedora-",
    "garuda-",
    "kubuntu-",
    "linuxmint-",
    "lubuntu-",
    "manjaro-",
    "nobara-",
    "pop-",
    "ubuntu-",
    "xubuntu-",
)
_BOOT_INFRA_PREFIXES = (
    "btrfs-assistant",
    "dracut",
    "efibootmgr",
    "fwupd",
    "grub",
    "kernel-install",
    "limine",
    "mkinitcpio",
    "plymouth",
    "refind",
    "snapper",
    "systemd-boot",
    "timeshift",
)
_INTERPRETER_BINS = frozenset(
    {
        "bash",
        "bun",
        "bwrap",
        "dash",
        "deno",
        "electron",
        "env",
        "fish",
        "java",
        "node",
        "perl",
        "python",
        "python3",
        "ruby",
        "sh",
        "zsh",
    }
)
_META_KEYWORDS = ("meta", "desktop", "-applications", "-standard", "-minimal", "task-", "workspace")
_UNINSTALL_TEMPLATES = {
    "pacman": "sudo pacman -Rns {name}",
    "dpkg": "sudo apt remove {name}",
    "rpm": "sudo dnf remove {name}",
}
_SIZE_MULTIPLIERS = {
    "B": 1,
    "KB": 1000,
    "KIB": 1024,
    "K": 1024,
    "MB": 1000**2,
    "MIB": 1024**2,
    "M": 1024**2,
    "GB": 1000**3,
    "GIB": 1024**3,
    "G": 1024**3,
}
_JOURNAL_UNIT_RE = re.compile(
    r"^(\d+(?:\.\d+)?)\s+.*?:\s*(?:Started\s+(\S+\.(?:scope|service))|(\S+\.(?:scope|service)):\s+Consumed\b)"
)
_SIZE_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]+)$")


@dataclass(frozen=True)
class PackageMeta:
    """Distribution package owning one or more desktop entries."""

    name: str
    manager: str  # pacman | dpkg | rpm
    version: str = ""
    installed_size_bytes: int = 0
    install_date: float = 0.0
    install_reason: str = ""
    required_by: tuple[str, ...] = ()
    optional_for: tuple[str, ...] = ()
    description: str = ""
    groups: tuple[str, ...] = ()
    essential: bool = False
    binaries: tuple[str, ...] = ()
    user_services: tuple[str, ...] = ()
    has_system_service: bool = False
    uninstall_override: str = ""

    @property
    def is_core_shell(self) -> bool:
        low = self.name.lower()
        return low in _CORE_SHELL_PACKAGES or low.endswith("-meta") or low.startswith("task-")

    @property
    def is_boot_or_infra(self) -> bool:
        low = self.name.lower()
        if low.startswith(_BOOT_INFRA_PREFIXES):
            return True
        return self.has_system_service and any(
            kw in low for kw in ("boot", "snapper", "limine", "grub", "kernel", "initramfs", "dracut")
        )

    @property
    def is_protected(self) -> bool:
        return bool(self.required_by or self.essential or self.is_core_shell or self.is_boot_or_infra)

    @property
    def is_distro_default(self) -> bool:
        if self.is_protected:
            return True
        low = self.name.lower()
        if low.startswith(_OS_BRAND_PREFIXES) or self.optional_for:
            return True
        if any(g.lower() in _CORE_DESKTOP_GROUPS or g.lower() in _DE_SUITE_GROUPS for g in self.groups):
            return True
        return any(any(kw in req.lower() for kw in _META_KEYWORDS) for req in self.required_by)

    @property
    def protection_reason(self) -> str:
        if self.essential:
            return "Essential system package (not safe to remove)"
        if self.is_core_shell:
            return "Core desktop environment / meta package (removing would break the session)"
        if self.is_boot_or_infra:
            return "Bootloader / snapshot / kernel recovery package (runs during boot or upgrades)"
        if self.required_by:
            sample = ", ".join(self.required_by[:4])
            more = f" (+{len(self.required_by) - 4} more)" if len(self.required_by) > 4 else ""
            return f"Required by installed package/meta-package: {sample}{more}"
        reasons: list[str] = []
        grps = [g for g in self.groups if g.lower() in _CORE_DESKTOP_GROUPS or g.lower() in _DE_SUITE_GROUPS]
        if grps:
            reasons.append(f"Part of desktop/OS group: {', '.join(grps)}")
        elif self.name.lower().startswith(_OS_BRAND_PREFIXES):
            reasons.append("Default OS utility package")
        if self.optional_for:
            sample = ", ".join(self.optional_for[:4])
            reasons.append(f"Optional integration for: {sample}")
        if not reasons and self.install_reason == "dependency":
            reasons.append("Installed as a dependency of another package")
        return " · ".join(reasons)

    @property
    def uninstall_cmd(self) -> str:
        if self.is_protected:
            return ""
        if self.uninstall_override:
            return self.uninstall_override
        tpl = _UNINSTALL_TEMPLATES.get(self.manager, "")
        return tpl.format(name=self.name) if tpl else ""


@dataclass
class UnusedGroup:
    """A package (grouping all its desktop apps) or a standalone local launcher."""

    key: str
    title: str
    apps: list[DesktopApp]
    package: PackageMeta | None
    risk: Risk
    last_seen: float = 0.0
    first_seen: float = 0.0
    sources: tuple[str, ...] = ()
    ignored: bool = False
    kind: str = "unused"  # or what blocker.backends.leftovers found: end-of-life, duplicate, old-revision
    note: str = ""

    @property
    def primary_app(self) -> DesktopApp:
        return self.apps[0]

    @property
    def removable(self) -> bool:
        return self.package is not None and not self.package.is_protected

    @property
    def is_dependency_locked(self) -> bool:
        return self.package is not None and self.package.is_protected

    @property
    def is_distro_default(self) -> bool:
        return self.package is not None and self.package.is_distro_default

    @property
    def protection_reason(self) -> str:
        return self.package.protection_reason if self.package is not None else ""

    @property
    def is_standalone(self) -> bool:
        return self.package is None

    @property
    def size_bytes(self) -> int:
        return self.package.installed_size_bytes if self.package is not None else 0

    @property
    def uninstall_cmd(self) -> str:
        return self.package.uninstall_cmd if self.package is not None else ""

    def idle_days(self, now: float | None = None) -> float | None:
        if self.last_seen <= 0.0:
            return None
        cur = time.time() if now is None else now
        return max(0.0, (cur - self.last_seen) / 86400.0)

    def matches_threshold(self, days: int | None, now: float | None = None) -> bool:
        """True when unseen, or idle at least `days` days (`days=None` means never opened)."""
        if days is None:
            return self.last_seen <= 0.0
        idle = self.idle_days(now)
        return idle is None or idle >= float(days)

    def as_dict(self, now: float | None = None) -> dict[str, Any]:
        idle = self.idle_days(now)
        return {
            "key": self.key,
            "kind": self.kind,
            "title": self.title,
            "app_ids": [a.app_id for a in self.apps],
            "package": (
                {
                    "name": self.package.name,
                    "manager": self.package.manager,
                    "version": self.package.version,
                    "installed_size_bytes": self.package.installed_size_bytes,
                    "required_by": list(self.package.required_by),
                    "install_reason": self.package.install_reason,
                    "uninstall_cmd": self.uninstall_cmd,
                }
                if self.package is not None
                else None
            ),
            "removable": self.removable,
            "is_distro_default": self.is_distro_default,
            "protection_reason": self.protection_reason,
            "ignored": self.ignored,
            "risk": self.risk.as_dict(),
            "last_seen": self.last_seen or None,
            "idle_days": round(idle, 1) if idle is not None else None,
            "sources": list(self.sources),
        }


@dataclass
class UnusedReport:
    """Usage and package ownership rollup across every discovered app."""

    groups: list[UnusedGroup] = field(default_factory=list)
    watched_since: float | None = None
    sources_used: list[str] = field(default_factory=list)
    total_apps: int = 0
    leftovers: list[UnusedGroup] = field(default_factory=list)

    def cleanup(self) -> list[UnusedGroup]:
        """End-of-life runtimes and duplicates you haven't chosen to ignore."""
        return [g for g in self.leftovers if not g.ignored]

    def unused(
        self,
        threshold_days: int | None = 30,
        now: float | None = None,
        *,
        include_ignored: bool = False,
    ) -> list[UnusedGroup]:
        """Groups matching the inactivity window, highest-impact removable targets first."""
        hits = [
            g
            for g in self.groups
            if (include_ignored or not g.ignored) and g.matches_threshold(threshold_days, now=now)
        ]
        hits.sort(key=lambda g: (not g.removable, g.is_distro_default, -g.risk.score, -g.size_bytes, g.title.lower()))
        return hits

    def ignored_groups(self) -> list[UnusedGroup]:
        """Groups the user explicitly chose to ignore."""
        hits = [g for g in (*self.groups, *self.leftovers) if g.ignored]
        hits.sort(key=lambda g: (-g.risk.score, g.title.lower()))
        return hits

    def active(
        self,
        threshold_days: int | None = 30,
        now: float | None = None,
        *,
        include_ignored: bool = False,
    ) -> list[UnusedGroup]:
        """Groups observed within `threshold_days` (or ever observed when `threshold_days is None`)."""
        hits = [
            g
            for g in self.groups
            if (include_ignored or not g.ignored) and not g.matches_threshold(threshold_days, now=now)
        ]
        hits.sort(key=lambda g: (-g.last_seen, g.title.lower()))
        return hits


def load_ignored_keys(settings_path: Path | None = None) -> set[str]:
    """Load user-ignored unused-app group keys from settings.json."""
    raw = settings.get(IGNORED_SETTINGS_KEY, [], path=settings_path)
    if not isinstance(raw, list):
        return set()
    return {str(k) for k in raw if isinstance(k, str) and k.strip()}


def set_group_ignored(key: str, ignored: bool, settings_path: Path | None = None) -> set[str]:
    """Add or remove a group key in the persistent unused-apps ignore list."""
    current = load_ignored_keys(settings_path)
    if ignored:
        current.add(key)
    else:
        current.discard(key)
    settings.put(IGNORED_SETTINGS_KEY, sorted(current), path=settings_path)
    return current


def format_size(size_bytes: int) -> str:
    if size_bytes <= 0:
        return "—"
    if size_bytes >= 1024**3:
        return f"{size_bytes / 1024**3:.1f} GiB"
    if size_bytes >= 1024**2:
        return f"{size_bytes / 1024**2:.1f} MiB"
    if size_bytes >= 1024:
        return f"{size_bytes / 1024:.0f} KiB"
    return f"{size_bytes} B"


def _parse_human_bytes(raw: str) -> int:
    m = _SIZE_RE.match(raw.replace("\xa0", " ").strip())
    if not m:
        return 0
    mult = _SIZE_MULTIPLIERS.get(m.group(2).upper(), 0)
    return int(float(m.group(1)) * mult) if mult else 0


def _parse_pkg_date(raw: str) -> float:
    s = raw.strip()
    if not s or s.lower() == "none":
        return 0.0
    for fmt in ("%a %b %d %H:%M:%S %Y", "%a %d %b %Y %I:%M:%S %p %Z", "%a %d %b %Y %I:%M:%S %p", "%Y-%m-%d"):
        with contextlib.suppress(ValueError):
            return datetime.strptime(s, fmt).timestamp()
    return 0.0


# ---------------------------------------------------------------------------
# App activity ledger & desktop history collectors
# ---------------------------------------------------------------------------
def load_app_seen(path: Path | None = None) -> tuple[float | None, dict[str, dict[str, Any]]]:
    p = path or APP_SEEN_PATH
    if not p.is_file():
        return None, {}
    with contextlib.suppress(OSError, json.JSONDecodeError, TypeError, ValueError):
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            ws = data.get("watched_since")
            watched = float(ws) if isinstance(ws, (int, float)) and ws > 0 else None
            raw_apps = data.get("apps", {})
            if isinstance(raw_apps, dict):
                clean = {str(k): v for k, v in raw_apps.items() if isinstance(v, dict)}
                return watched, clean
    return None, {}


def update_app_seen(
    apps: list[DesktopApp],
    *,
    now: float | None = None,
    path: Path | None = None,
    active_ids: set[str] | None = None,
) -> tuple[float, dict[str, dict[str, Any]]]:
    """Record timestamps for running/active apps in `app_seen.json`; initialize `watched_since` once."""
    ts = time.time() if now is None else now
    target = path or APP_SEEN_PATH
    watched, ledger = load_app_seen(target)
    changed = watched is None
    if watched is None:
        watched = ts

    extra = active_ids or set()
    for app in apps:
        if not app.running_pids and app.app_id not in extra:
            continue
        cur = ledger.get(app.app_id)
        first = float(cur["first_seen"]) if cur and isinstance(cur.get("first_seen"), (int, float)) else ts
        sources = sorted({*(cur.get("sources", []) if cur else []), "proc"})
        ledger[app.app_id] = {"first_seen": min(first, ts), "last_seen": ts, "sources": sources}
        changed = True

    if changed:
        with contextlib.suppress(OSError):
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp = target.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"version": 1, "watched_since": watched, "apps": ledger}, fh, separators=(",", ":"))
            tmp.replace(target)
    return watched, ledger


def scan_running_proc_names() -> set[str]:
    """Return lowercased active process names (`comm`, `exe`, and script argv targets) from `/proc`."""
    names: set[str] = set()
    proc = Path("/proc")
    if not proc.is_dir():
        return names
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        with contextlib.suppress(OSError):
            comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip().lower()
            if comm and not comm.startswith("kworker"):
                names.add(comm)
        with contextlib.suppress(OSError):
            exe = Path(str((entry / "exe").readlink()).removesuffix(" (deleted)")).name.lower()
            if exe and not any(exe == i or exe.startswith("python") for i in _INTERPRETER_BINS):
                names.add(exe)
        with contextlib.suppress(OSError):
            raw = (entry / "cmdline").read_bytes()
            if raw:
                argv = [a.decode("utf-8", errors="replace") for a in raw.split(b"\x00")[:4] if a]
                for tok in argv:
                    if tok.startswith("-") or ("=" in tok and not tok.startswith("/")):
                        continue
                    base = Path(tok).name.lower()
                    if base and not any(base == i or base.startswith("python") for i in _INTERPRETER_BINS):
                        names.add(base)
                        break
    return names


def scan_active_user_units() -> set[str]:
    """Return active systemd `--user` unit names (`service` / `scope`) without root."""
    if not shutil.which("systemctl"):
        return set()
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        res = subprocess.run(
            [
                "systemctl",
                "--user",
                "list-units",
                "--type=service,scope",
                "--state=active",
                "--no-pager",
                "--no-legend",
                "--plain",
            ],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode == 0:
            return {line.split()[0].strip() for line in res.stdout.splitlines() if line.strip()}
    return set()


def _merge_obs(
    obs: dict[str, tuple[float, float, set[str]]],
    app_id: str,
    last_ts: float,
    first_ts: float,
    source: str,
) -> None:
    if last_ts <= 0:
        return
    prev = obs.get(app_id)
    if prev is None:
        obs[app_id] = (last_ts, first_ts or last_ts, {source})
    else:
        p_last, p_first, p_srcs = prev
        cand_first = first_ts or last_ts
        obs[app_id] = (max(p_last, last_ts), min(p_first, cand_first), p_srcs | {source})


def scan_kactivitymanagerd(
    apps: list[DesktopApp],
    db_path: Path | None = None,
) -> tuple[dict[str, tuple[float, float, set[str]]], float | None]:
    """Read KDE Activity Manager's launch/activity cache without locking or mutating it."""
    path = db_path or KAM_DB_PATH
    if not path.is_file():
        return {}, None

    by_desktop = {a.app_id.lower(): a.app_id for a in apps}
    by_desktop.update({a.desktop_filename.removesuffix(".desktop").lower(): a.app_id for a in apps})
    by_bin: dict[str, list[str]] = {}
    for a in apps:
        if a.binary_name:
            by_bin.setdefault(a.binary_name.lower(), []).append(a.app_id)

    obs: dict[str, tuple[float, float, set[str]]] = {}
    earliest: float | None = None
    with contextlib.suppress(sqlite3.Error, OSError):
        conn = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True, timeout=0.5)
        try:
            row = conn.execute("SELECT MIN(firstUpdate) FROM ResourceScoreCache WHERE firstUpdate > 0").fetchone()
            if row and row[0]:
                earliest = float(row[0])
            rows = conn.execute(
                "SELECT targettedResource, initiatingAgent, firstUpdate, lastUpdate "
                "FROM ResourceScoreCache WHERE lastUpdate > 0"
            ).fetchall()
        finally:
            conn.close()

        for target, agent, first_u, last_u in rows:
            first_ts = float(first_u or 0.0)
            last_ts = float(last_u or 0.0)
            matched: list[str] = []
            if isinstance(target, str) and target.startswith("applications:"):
                stem = target[len("applications:") :].removesuffix(".desktop").lower()
                if stem in by_desktop:
                    matched.append(by_desktop[stem])
            if isinstance(agent, str) and agent:
                ag = Path(agent).name.lower()
                if ag in by_desktop:
                    matched.append(by_desktop[ag])
                matched.extend(by_bin.get(ag, ()))
            for aid in set(matched):
                _merge_obs(obs, aid, last_ts, first_ts, "kde")
    return obs, earliest


def _build_match_index(
    apps: list[DesktopApp],
    pkg_map: dict[str, PackageMeta] | None = None,
) -> tuple[dict[str, str], dict[str, list[str]], dict[str, list[str]]]:
    """Build lookups from desktop ID, binary/companion executable, and service stem -> app_ids."""
    by_id = {a.app_id.lower(): a.app_id for a in apps}
    by_bin: dict[str, list[str]] = {}
    by_unit: dict[str, list[str]] = {}

    def _add_bin(token: str, aid: str) -> None:
        t = token.strip().lower()
        if len(t) >= 3:
            by_bin.setdefault(t, []).append(aid)

    def _add_unit(unit_stem: str, aid: str) -> None:
        u = unit_stem.strip().lower().removesuffix(".service").removesuffix(".scope")
        if len(u) >= 3:
            by_unit.setdefault(u, []).append(aid)

    for a in apps:
        stem = a.desktop_filename.removesuffix(".desktop").lower()
        if stem:
            by_id.setdefault(stem, a.app_id)
        if a.binary_name:
            _add_bin(a.binary_name, a.app_id)
        for bg in a.background_helpers:
            if not bg.enabled:
                continue
            bg_bin, _ = autostart_intel._extract_exec_tokens(bg.exec_line)
            if bg_bin:
                _add_bin(bg_bin, a.app_id)
            _add_unit(bg.name.removesuffix(".desktop"), a.app_id)
        pkg = (pkg_map or {}).get(a.app_id)
        if pkg is not None:
            for b in pkg.binaries:
                _add_bin(b, a.app_id)
            for us in pkg.user_services:
                _add_unit(us, a.app_id)
            _add_unit(pkg.name, a.app_id)
    return by_id, by_bin, by_unit


def _match_unit_name(
    unit: str,
    by_id: dict[str, str],
    by_bin: dict[str, list[str]],
    by_unit: dict[str, list[str]],
) -> set[str]:
    clean = unit.replace("\\x2d", "-").strip()
    sm = coverage._SCOPE_RE.match(clean)
    stem = clean.removesuffix(".service").removesuffix(".scope").lower()
    slug = sm["id"].replace("\\x2d", "-").lower() if sm else stem
    # Also handle dbus-:<bus>-<dbus.name>@0.service
    if slug.startswith("dbus-:"):
        parts = slug.split("-", 2)
        if len(parts) == 3:
            slug = parts[2].split("@", 1)[0]

    targets: set[str] = set()
    if slug in by_id:
        targets.add(by_id[slug])
    for cand in (slug, stem.split("@", 1)[0]):
        targets.update(by_unit.get(cand, ()))
        for bname, aids in by_bin.items():
            if cand == bname or cand.startswith(f"{bname}-") or f".{bname}" in cand:
                targets.update(aids)
    return targets


def scan_systemd_user_journal(
    apps: list[DesktopApp],
    *,
    lines: list[str] | None = None,
    window_days: int = 90,
    pkg_map: dict[str, PackageMeta] | None = None,
) -> dict[str, tuple[float, float, set[str]]]:
    """Extract `Started`/`Consumed` unit timestamps from the user systemd journal."""
    if lines is None:
        if not shutil.which("journalctl"):
            return {}
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            res = subprocess.run(
                [
                    "journalctl",
                    "--user",
                    "--since",
                    f"{window_days} days ago",
                    "-o",
                    "short-unix",
                    "--no-pager",
                    "SYSLOG_IDENTIFIER=systemd",
                    "-g",
                    "Started |Consumed ",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            lines = res.stdout.splitlines() if res.returncode == 0 else []
        if lines is None:
            return {}

    by_id, by_bin, by_unit = _build_match_index(apps, pkg_map=pkg_map)
    obs: dict[str, tuple[float, float, set[str]]] = {}
    for line in lines:
        m = _JOURNAL_UNIT_RE.match(line.strip())
        if not m:
            continue
        ts = float(m.group(1))
        unit = m.group(2) or m.group(3)
        for aid in _match_unit_name(unit, by_id, by_bin, by_unit):
            _merge_obs(obs, aid, ts, ts, "systemd")
    return obs


def _scan_blocker_ledgers(apps: list[DesktopApp]) -> dict[str, tuple[float, float, set[str]]]:
    """Merge AppArmor profile_seen and network_observed ledgers cleanly."""
    from blocker.backends import enforce_advisor, net_intel

    obs: dict[str, tuple[float, float, set[str]]] = {}
    seen_profs = enforce_advisor.load_observed_profile_runs()
    if seen_profs:
        for app in apps:
            for pname in app.matched_apparmor:
                stem = pname.removesuffix(".apparmor.d")
                ts = max(seen_profs.get(pname, 0.0), seen_profs.get(stem, 0.0))
                if ts > 0:
                    _merge_obs(obs, app.app_id, ts, ts, "apparmor")

    net_hist = net_intel.load_observed_history()
    if net_hist:
        for app in apps:
            for k in (app.binary_path, app.binary_name):
                rec = net_hist.get(k) if k else None
                if isinstance(rec, dict) and isinstance(rec.get("last_seen"), (int, float)):
                    _merge_obs(obs, app.app_id, float(rec["last_seen"]), float(rec["last_seen"]), "network")

    from blocker.backends.netmon_client import recent_traffic

    for app in apps if (counted := recent_traffic()) else []:
        if app.binary_path and (rec := counted.get(app.binary_path)):
            _merge_obs(obs, app.app_id, rec["last_seen"], rec["last_seen"], "network")
    return obs


# ---------------------------------------------------------------------------
# Distribution package lookup (pacman / dpkg / rpm)
# ---------------------------------------------------------------------------
def _package_probe_path(app: DesktopApp) -> Path | None:
    """Resolve system `.desktop` or binary path so Blocker-wrapped user launchers still match packages."""
    from blocker.backends import bwrap, desktop_apps

    if app.desktop_path:
        dp = Path(app.desktop_path)
        try:
            in_user = dp.resolve().is_relative_to(bwrap.USER_APPS_DIR.resolve())
        except OSError:
            in_user = str(dp).startswith(str(bwrap.USER_APPS_DIR))
        if not in_user and dp.is_file():
            return dp
        for sys_dir in desktop_apps.SYSTEM_APPS_DIRS:
            cand = sys_dir / app.desktop_filename
            if cand.is_file():
                return cand
    if app.binary_path and Path(app.binary_path).is_file():
        return Path(app.binary_path)
    if app.desktop_path and Path(app.desktop_path).is_file():
        return Path(app.desktop_path)
    return None


def parse_pacman_owners(stdout: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in stdout.splitlines():
        if " is owned by " in line:
            path_part, _, rest = line.partition(" is owned by ")
            pkg = rest.strip().split()[0] if rest.strip() else ""
            if pkg:
                out[path_part.strip()] = pkg
    return out


def _extract_pkg_assets(paths: list[str]) -> tuple[tuple[str, ...], tuple[str, ...], bool]:
    """Extract companion binary names, user systemd unit stems, and system-service presence."""
    bins: set[str] = set()
    user_svcs: set[str] = set()
    has_sys = False
    for raw in paths:
        p = raw.strip()
        if not p or p.endswith("/"):
            continue
        if "/bin/" in p or "/sbin/" in p or "/libexec/" in p:
            base = Path(p).name.lower()
            if base and ".so" not in base:
                bins.add(base)
        elif "/systemd/user/" in p and p.endswith(".service"):
            user_svcs.add(Path(p).name.removesuffix(".service").lower())
        elif "/systemd/system/" in p and p.endswith(".service"):
            has_sys = True
    return tuple(sorted(bins)), tuple(sorted(user_svcs)), has_sys


def parse_pacman_ql(stdout: str) -> dict[str, tuple[tuple[str, ...], tuple[str, ...], bool]]:
    by_pkg: dict[str, list[str]] = {}
    for line in stdout.splitlines():
        if " " not in line:
            continue
        pkg, _, path = line.partition(" ")
        pkg = pkg.strip()
        if pkg:
            by_pkg.setdefault(pkg, []).append(path.strip())
    return {pkg: _extract_pkg_assets(plist) for pkg, plist in by_pkg.items()}


def parse_pacman_qi(stdout: str) -> dict[str, PackageMeta]:
    pkgs: dict[str, PackageMeta] = {}
    for stanza in re.split(r"\n\s*\n", stdout.strip()):
        if not stanza.strip():
            continue
        fields: dict[str, str] = {}
        last_key = ""
        for line in stanza.splitlines():
            m = re.match(r"^([A-Za-z][A-Za-z ]+?)\s*:\s*(.*)$", line)
            if m:
                last_key = m.group(1).strip()
                fields[last_key] = m.group(2).strip()
            elif last_key and line.startswith(" "):
                fields[last_key] = f"{fields[last_key]} {line.strip()}".strip()
        name = fields.get("Name", "")
        if not name:
            continue
        req_raw = fields.get("Required By", "None")
        req = () if req_raw in ("", "None") else tuple(req_raw.split())
        opt_raw = fields.get("Optional For", "None")
        opt_for = () if opt_raw in ("", "None") else tuple(opt_raw.split())
        grp_raw = fields.get("Groups", "None")
        grps = () if grp_raw in ("", "None") else tuple(grp_raw.split())
        reason_raw = fields.get("Install Reason", "").lower()
        reason = "explicit" if "explicit" in reason_raw else ("dependency" if "dependency" in reason_raw else "")
        pkgs[name] = PackageMeta(
            name=name,
            manager="pacman",
            version=fields.get("Version", ""),
            installed_size_bytes=_parse_human_bytes(fields.get("Installed Size", "")),
            install_date=_parse_pkg_date(fields.get("Install Date", "")),
            install_reason=reason,
            required_by=req,
            optional_for=opt_for,
            description=fields.get("Description", ""),
            groups=grps,
        )
    return pkgs


def _pacman_lookup(paths: list[Path]) -> dict[str, PackageMeta]:
    env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    owners: dict[str, str] = {}
    for idx in range(0, len(paths), 120):
        chunk = [str(p) for p in paths[idx : idx + 120]]
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            r = subprocess.run(
                ["pacman", "-Qo", *chunk], capture_output=True, text=True, env=env, timeout=10, check=False
            )
            owners.update(parse_pacman_owners(r.stdout))
    if not owners:
        return {}
    metas: dict[str, PackageMeta] = {}
    unique_pkgs = sorted(set(owners.values()))
    for idx in range(0, len(unique_pkgs), 120):
        chunk = unique_pkgs[idx : idx + 120]
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            r = subprocess.run(
                ["pacman", "-Qi", *chunk], capture_output=True, text=True, env=env, timeout=10, check=False
            )
            metas.update(parse_pacman_qi(r.stdout))
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            ql = subprocess.run(
                ["pacman", "-Ql", *chunk], capture_output=True, text=True, env=env, timeout=10, check=False
            )
            if ql.returncode == 0 and ql.stdout:
                for pkg_name, (bins, usvcs, has_sys) in parse_pacman_ql(ql.stdout).items():
                    if pkg_name in metas:
                        metas[pkg_name] = replace(
                            metas[pkg_name], binaries=bins, user_services=usvcs, has_system_service=has_sys
                        )
    return {p: metas[pkg] for p, pkg in owners.items() if pkg in metas}


def parse_dpkg_owners(stdout: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in stdout.splitlines():
        if ": " in line:
            pkg_part, _, path_part = line.partition(": ")
            pkg = pkg_part.split(",")[0].split(":")[0].strip()
            if pkg:
                out[path_part.strip()] = pkg
    return out


def _extract_deb_dep_name(alt: str) -> str:
    token = alt.strip().split("(", 1)[0].strip()
    return token.split(":", 1)[0].strip()


def parse_dpkg_reverse_deps(stdout: str, targets: set[str]) -> dict[str, set[str]]:
    """Find installed Debian/Ubuntu packages (or meta-packages) strictly depending on `targets`."""
    rev: dict[str, set[str]] = {}
    if not targets:
        return rev
    for line in stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        pkg, status, deps, pre_deps = parts[0].strip(), parts[1].strip(), parts[2], parts[3]
        if not pkg or "installed" not in status.lower():
            continue
        for field_val in (deps, pre_deps):
            if not field_val:
                continue
            for clause in field_val.split(","):
                if "|" in clause:
                    # OR alternatives: removing one satisfies/falls back unless all missing; skip strict block
                    continue
                dep_name = _extract_deb_dep_name(clause)
                if dep_name in targets and dep_name != pkg:
                    rev.setdefault(dep_name, set()).add(pkg)
    return rev


def parse_dpkg_status(stdout: str) -> dict[str, PackageMeta]:
    pkgs: dict[str, PackageMeta] = {}
    for line in stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        name, ver, size_kb, desc = parts[0].strip(), parts[1].strip(), parts[2].strip(), parts[3].strip()
        if not name:
            continue
        section = parts[4].strip() if len(parts) > 4 else ""
        essential_raw = parts[5].strip().lower() if len(parts) > 5 else ""
        priority = parts[6].strip().lower() if len(parts) > 6 else ""
        size_b = int(size_kb) * 1024 if size_kb.isdigit() else 0
        pkgs[name] = PackageMeta(
            name=name,
            manager="dpkg",
            version=ver,
            installed_size_bytes=size_b,
            description=desc,
            groups=(section,) if section else (),
            essential=(essential_raw == "yes" or priority == "required"),
        )
    return pkgs


def _dpkg_lookup(paths: list[Path]) -> dict[str, PackageMeta]:
    owners: dict[str, str] = {}
    for idx in range(0, len(paths), 120):
        chunk = [str(p) for p in paths[idx : idx + 120]]
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            r = subprocess.run(["dpkg-query", "-S", *chunk], capture_output=True, text=True, timeout=10, check=False)
            owners.update(parse_dpkg_owners(r.stdout))
    if not owners:
        return {}
    metas: dict[str, PackageMeta] = {}
    unique_pkgs = sorted(set(owners.values()))
    fmt = "${Package}\\t${Version}\\t${Installed-Size}\\t${binary:Summary}\\t${Section}\\t${Essential}\\t${Priority}\\n"
    for idx in range(0, len(unique_pkgs), 120):
        chunk = unique_pkgs[idx : idx + 120]
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            r = subprocess.run(
                ["dpkg-query", "-W", f"-f={fmt}", *chunk], capture_output=True, text=True, timeout=10, check=False
            )
            metas.update(parse_dpkg_status(r.stdout))
    target_set = set(metas)
    if target_set:
        rev_fmt = "${Package}\\t${db:Status-Status}\\t${Depends}\\t${Pre-Depends}\\n"
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            r = subprocess.run(
                ["dpkg-query", "-W", f"-f={rev_fmt}"], capture_output=True, text=True, timeout=15, check=False
            )
            if r.returncode == 0 and r.stdout:
                rev_map = parse_dpkg_reverse_deps(r.stdout, target_set)
                for pkg_name, deps in rev_map.items():
                    if pkg_name in metas:
                        metas[pkg_name] = replace(metas[pkg_name], required_by=tuple(sorted(deps)))
    dpkg_info_dir = Path("/var/lib/dpkg/info")
    if dpkg_info_dir.is_dir():
        for pkg_name in list(metas):
            list_file = dpkg_info_dir / f"{pkg_name}.list"
            if not list_file.is_file():
                for cand in dpkg_info_dir.glob(f"{pkg_name}:*.list"):
                    list_file = cand
                    break
            if list_file.is_file():
                with contextlib.suppress(OSError):
                    bins, usvcs, has_sys = _extract_pkg_assets(
                        list_file.read_text(encoding="utf-8", errors="replace").splitlines()
                    )
                    metas[pkg_name] = replace(
                        metas[pkg_name],
                        install_date=list_file.stat().st_mtime,  # dpkg writes it with every version
                        binaries=bins,
                        user_services=usvcs,
                        has_system_service=has_sys,
                    )
    return {p: metas[pkg] for p, pkg in owners.items() if pkg in metas}


def parse_rpm_q(stdout: str) -> tuple[dict[str, PackageMeta], dict[str, set[str]]]:
    """Parse batched `rpm -q` metadata + provides (`capability -> provider package names`)."""
    metas: dict[str, PackageMeta] = {}
    provides: dict[str, set[str]] = {}
    for line in stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        name, ver, sz, inst, grp = (p.strip() for p in parts[:5])
        prov_raw = parts[5].strip() if len(parts) > 5 else ""
        desc = parts[6].strip() if len(parts) > 6 else ""
        if not name:
            continue
        grps = (grp,) if grp and grp.lower() not in ("unspecified", "(none)") else ()
        metas[name] = PackageMeta(
            name=name,
            manager="rpm",
            version=ver,
            installed_size_bytes=int(sz) if sz.isdigit() else 0,
            install_date=float(inst) if inst.isdigit() else 0.0,
            description=desc,
            groups=grps,
        )
        provides.setdefault(name, set()).add(name)
        for cap in prov_raw.split(","):
            c = cap.strip()
            if c and not c.startswith("rpmlib(") and ".so" not in c:
                provides.setdefault(c, set()).add(name)
    return metas, provides


def parse_rpm_reverse_deps(stdout: str, provides: dict[str, set[str]]) -> dict[str, set[str]]:
    """Map target RPM package name -> installed packages requiring it (direct or non-lib provide)."""
    rev: dict[str, set[str]] = {}
    if not provides:
        return rev
    for line in stdout.splitlines():
        if "\t" not in line:
            continue
        pkg, _, reqs_raw = line.partition("\t")
        pkg = pkg.strip()
        if not pkg:
            continue
        for req in reqs_raw.split(","):
            r = req.strip()
            if r in provides:
                for target in provides[r]:
                    if target != pkg:
                        rev.setdefault(target, set()).add(pkg)
    return rev


def _rpm_lookup(paths: list[Path]) -> dict[str, PackageMeta]:
    owners: dict[str, str] = {}
    for p in paths:
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            r = subprocess.run(
                ["rpm", "-qf", "--qf", "%{NAME}\\n", str(p)],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if r.returncode == 0 and r.stdout.strip():
                owners[str(p)] = r.stdout.splitlines()[0].strip()
    if not owners:
        return {}
    metas: dict[str, PackageMeta] = {}
    provides: dict[str, set[str]] = {}
    unique_pkgs = sorted(set(owners.values()))
    fmt = (
        "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{SIZE}\\t%{INSTALLTIME}\\t%{GROUP}\\t"
        "[%{PROVIDENAME},]\\t%{SUMMARY}\\t[%{FILENAMES},]\\n"
    )
    for idx in range(0, len(unique_pkgs), 120):
        chunk = unique_pkgs[idx : idx + 120]
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            r = subprocess.run(
                ["rpm", "-q", "--qf", fmt, *chunk], capture_output=True, text=True, timeout=10, check=False
            )
            if r.returncode == 0 and r.stdout:
                m_part, p_part = parse_rpm_q(r.stdout)
                for line in r.stdout.splitlines():
                    parts = line.split("\t")
                    if len(parts) >= 8 and parts[0].strip() in m_part:
                        bins, usvcs, has_sys = _extract_pkg_assets(parts[7].split(","))
                        m_part[parts[0].strip()] = replace(
                            m_part[parts[0].strip()],
                            binaries=bins,
                            user_services=usvcs,
                            has_system_service=has_sys,
                        )
                metas.update(m_part)
                for cap, holders in p_part.items():
                    provides.setdefault(cap, set()).update(holders)
    if provides:
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            r = subprocess.run(
                ["rpm", "-qa", "--qf", "%{NAME}\\t[%{REQUIRENAME},]\\n"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if r.returncode == 0 and r.stdout:
                rev_map = parse_rpm_reverse_deps(r.stdout, provides)
                for pkg_name, deps in rev_map.items():
                    if pkg_name in metas:
                        metas[pkg_name] = replace(metas[pkg_name], required_by=tuple(sorted(deps)))
    return {p: metas[pkg] for p, pkg in owners.items() if pkg in metas}


def lookup_packages_for_apps(apps: list[DesktopApp]) -> dict[str, PackageMeta]:
    """Map `app.app_id -> PackageMeta` using one batched query when a distro tool exists."""
    probe_paths: dict[str, Path] = {}
    for app in apps:
        if (p := _package_probe_path(app)) is not None:
            probe_paths[app.app_id] = p
    if not probe_paths:
        return {}

    unique_paths = sorted(set(probe_paths.values()), key=str)

    def ask() -> dict[str, dict]:
        found: dict[str, PackageMeta] = {}
        if shutil.which("pacman"):
            found = _pacman_lookup(unique_paths)
        elif shutil.which("dpkg-query"):
            found = _dpkg_lookup(unique_paths)
        elif shutil.which("rpm"):
            found = _rpm_lookup(unique_paths)
        return {path: asdict(meta) for path, meta in found.items()}

    # Same programs, same package database: same answer
    stamp = scan_cache.packages_stamp()
    stamp = stamp and f"{stamp} {scan_cache.file_stamp(unique_paths)}"
    key = "apps" if len(apps) != 1 else f"app {apps[0].app_id}"  # (one app mustn't push out the answer for all)
    by_path = {
        path: PackageMeta(**{k: tuple(v) if isinstance(v, list) else v for k, v in meta.items()})
        for path, meta in scan_cache.remember("packages", key, stamp, ask).items()
    }
    return {aid: by_path[str(p)] for aid, p in probe_paths.items() if str(p) in by_path}


# ---------------------------------------------------------------------------
# Flatpak & AppImage collectors
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FlatpakEntry:
    """Installed Flatpak application with parsed metadata & permission hints."""

    app_id: str
    name: str
    version: str = ""
    branch: str = "stable"
    installation: str = "system"
    size_bytes: int = 0
    command: str = ""
    shared: tuple[str, ...] = ()
    sockets: tuple[str, ...] = ()
    filesystems: tuple[str, ...] = ()


def parse_flatpak_list(stdout: str) -> list[FlatpakEntry]:
    """Parse `flatpak list --app --columns=application:f,name:f,version:f,branch:f,installation:f,size:f`."""
    out: list[FlatpakEntry] = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        app_id = parts[0].strip()
        if not app_id or app_id == "Application ID":
            continue
        name = parts[1].strip() or app_id
        version = parts[2].strip()
        branch = parts[3].strip() or "stable"
        installation = parts[4].strip() or "system"
        size_b = _parse_human_bytes(parts[5]) if len(parts) > 5 else 0
        out.append(
            FlatpakEntry(
                app_id=app_id,
                name=name,
                version=version,
                branch=branch,
                installation=installation,
                size_bytes=size_b,
            )
        )
    return out


def _read_flatpak_metadata(entry: FlatpakEntry) -> FlatpakEntry:
    root = FLATPAK_USER_DIR if entry.installation == "user" else FLATPAK_SYSTEM_DIR
    app_dir = root / "app" / entry.app_id
    if not app_dir.is_dir():
        return entry
    candidates = [p for p in app_dir.glob(f"*/{entry.branch}/active/metadata") if p.is_file()]
    fallback = app_dir / "current" / "active" / "metadata"
    if fallback.is_file():
        candidates.append(fallback)
    if not candidates:
        return entry
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    with contextlib.suppress(OSError, configparser.Error):
        cp.read(candidates[0], encoding="utf-8")
        app_sec = cp["Application"] if cp.has_section("Application") else {}
        ctx_sec = cp["Context"] if cp.has_section("Context") else {}
        cmd = Path(str(app_sec.get("command", "")).strip()).name.lower()
        shared = tuple(x.strip().lower() for x in str(ctx_sec.get("shared", "")).split(";") if x.strip())
        sockets = tuple(x.strip().lower() for x in str(ctx_sec.get("sockets", "")).split(";") if x.strip())
        fs = tuple(x.strip().lower() for x in str(ctx_sec.get("filesystems", "")).split(";") if x.strip())
        return replace(entry, command=cmd, shared=shared, sockets=sockets, filesystems=fs)
    return entry


def discover_flatpaks() -> list[FlatpakEntry]:
    if not shutil.which("flatpak"):
        return []
    env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        r = subprocess.run(
            [
                "flatpak",
                "list",
                "--app",
                "--columns=application:f,name:f,version:f,branch:f,installation:f,size:f",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        if r.returncode == 0 and r.stdout:
            return [_read_flatpak_metadata(e) for e in parse_flatpak_list(r.stdout)]
    return []


def scan_active_flatpaks() -> set[str]:
    if not shutil.which("flatpak"):
        return set()
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        r = subprocess.run(
            ["flatpak", "ps", "--columns=application:f"],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if r.returncode == 0 and r.stdout:
            return {ln.strip().lower() for ln in r.stdout.splitlines() if ln.strip() and ln.strip() != "Application"}
    return set()


def _flatpak_risk(entry: FlatpakEntry) -> Risk:
    from blocker.backends.risk import HIGH_FROM, LEVELS, MEDIUM_FROM, Reason, Risk
    from blocker.i18n import N_

    parts: list[Reason] = []
    if "network" in entry.shared:
        parts.append(Reason(1, N_("reaches the network (Flatpak permission)")))
    if any(f.startswith(("host", "home")) for f in entry.filesystems):
        parts.append(Reason(2, N_("Flatpak has broad host or home filesystem access")))
    if "x11" in entry.sockets and "wayland" not in entry.sockets:
        parts.append(Reason(1, N_("uses X11 (window input isolation weaker)")))
    score = sum(p.points for p in parts)
    level = LEVELS[2] if score >= HIGH_FROM else (LEVELS[1] if score >= MEDIUM_FROM else LEVELS[0])
    parts.sort(key=lambda r: -r.points)
    return Risk(level=level, score=score, parts=parts)


def _desktop_appimage_info(app: DesktopApp) -> tuple[Path | None, str]:
    """Return (resolved AppImage path, X-AppImage-Version) if a DesktopApp launches an AppImage."""
    ver = ""
    extra_img = ""
    if app.desktop_path:
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        with contextlib.suppress(OSError, configparser.Error):
            cp.read(app.desktop_path, encoding="utf-8")
            if "Desktop Entry" in cp:
                sec = cp["Desktop Entry"]
                ver = sec.get("X-AppImage-Version", "").strip()
                extra_img = sec.get("X-CachyOS-PI-AppImage", "").strip()
    for raw in (app.binary_path, extra_img):
        if raw and raw.lower().endswith(".appimage"):
            p = Path(raw).expanduser()
            if p.is_file():
                return p, ver
    return None, ver


def _enrich_appimage_packages(apps: list[DesktopApp], pkg_map: dict[str, PackageMeta]) -> None:
    """Attach `appimage` package metadata, real disk size, and clean `rm` command to integrated AppImages."""
    from blocker.backends import bwrap

    try:
        user_apps_root = bwrap.USER_APPS_DIR.resolve()
    except OSError:
        user_apps_root = bwrap.USER_APPS_DIR
    for app in apps:
        if app.app_id in pkg_map:
            continue
        img_path, ver = _desktop_appimage_info(app)
        if img_path is None:
            continue
        try:
            sz = img_path.stat().st_size
        except OSError:
            sz = 0
        targets = [shlex.quote(str(img_path))]
        if app.desktop_path:
            dp = Path(app.desktop_path)
            try:
                in_user = dp.is_file() and dp.resolve().is_relative_to(user_apps_root)
            except OSError:
                in_user = str(dp).startswith(str(bwrap.USER_APPS_DIR))
            if in_user:
                targets.append(shlex.quote(str(dp)))
        bins = tuple(sorted({b for b in (img_path.name.lower(), img_path.stem.lower(), app.binary_name.lower()) if b}))
        pkg_map[app.app_id] = PackageMeta(
            name=img_path.name,
            manager="appimage",
            version=ver,
            installed_size_bytes=sz,
            description=str(img_path),
            binaries=bins,
            uninstall_override="rm -f " + " ".join(targets),
        )


def scan_standalone_appimages(
    dirs: tuple[Path, ...],
    integrated_paths: set[Path],
) -> list[tuple[DesktopApp, PackageMeta]]:
    """Find `.AppImage` executables not already linked via `.desktop` launchers (skipping hidden updater dirs)."""
    found: list[tuple[DesktopApp, PackageMeta]] = []
    seen_real: set[Path] = set(integrated_paths)

    for root in dirs:
        if not root.is_dir():
            continue
        candidates: list[Path] = []
        with contextlib.suppress(OSError):
            for child in sorted(root.iterdir()):
                if child.name.startswith("."):
                    continue
                if child.is_file() and child.name.lower().endswith(".appimage"):
                    candidates.append(child)
                elif child.is_dir():
                    for sub in sorted(child.iterdir()):
                        if not sub.name.startswith(".") and sub.is_file() and sub.name.lower().endswith(".appimage"):
                            candidates.append(sub)
        for p in candidates:
            try:
                real = p.resolve()
                sz = p.stat().st_size
            except OSError:
                continue
            if real in seen_real:
                continue
            seen_real.add(real)
            aid = f"appimage:{p.name}"
            app = DesktopApp(
                app_id=aid,
                desktop_filename="",
                desktop_path="",
                name=p.stem,
                binary_path=str(p),
                binary_name=p.name,
            )
            meta = PackageMeta(
                name=p.name,
                manager="appimage",
                installed_size_bytes=sz,
                description=str(p),
                binaries=tuple(sorted({p.name.lower(), p.stem.lower()})),
                uninstall_override=f"rm -f {shlex.quote(str(p))}",
            )
            found.append((app, meta))
    return found


def scan_mounted_appimages(mounts_text: str | None = None) -> set[str]:
    """Extract active AppImage names/stems from `/proc/mounts` (`fuse.<name>.appimage`)."""
    raw = mounts_text
    if raw is None:
        try:
            raw = MOUNTS_PATH.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return set()
    active: set[str] = set()
    for line in raw.splitlines():
        cols = line.split()
        if len(cols) < 3:
            continue
        src = cols[0].strip()
        if src.lower().endswith(".appimage"):
            name = Path(src).name.lower()
            active.add(name)
            active.add(name.removesuffix(".appimage"))
    return active


# ---------------------------------------------------------------------------
# Report builder
# ---------------------------------------------------------------------------
def analyze_unused_apps(
    apps: list[DesktopApp],
    risks: dict[str, Risk] | None = None,
    *,
    now: float | None = None,
    seen_path: Path | None = None,
    kam_db_path: Path | None = None,
    journal_lines: list[str] | None = None,
    pkg_map: dict[str, PackageMeta] | None = None,
    ignored_keys: set[str] | None = None,
    settings_path: Path | None = None,
    running_names: set[str] | None = None,
    active_units: set[str] | None = None,
    flatpak_apps: list[FlatpakEntry] | None = None,
    flatpak_ps_ids: set[str] | None = None,
    appimage_dirs: tuple[Path, ...] | None = None,
    mounts_text: str | None = None,
) -> UnusedReport:
    """Join package ownership, risk scores, and usage signals into `UnusedReport`."""
    from blocker.backends.inbound import FirewallView
    from blocker.backends.risk import app_risk

    cur = time.time() if now is None else now
    synthetic = journal_lines is not None

    all_apps = list(apps)
    risk_map = dict(risks or {})
    work_pkg_map = dict(lookup_packages_for_apps(all_apps) if pkg_map is None else pkg_map)
    _enrich_appimage_packages(all_apps, work_pkg_map)

    # Standalone AppImages not linked via any .desktop entry
    integrated_imgs: set[Path] = set()
    for a in all_apps:
        p = work_pkg_map.get(a.app_id)
        if p is not None and p.manager == "appimage" and p.description:
            with contextlib.suppress(OSError):
                integrated_imgs.add(Path(p.description).resolve())
    scan_dirs = (
        () if (appimage_dirs is None and synthetic) else (APPIMAGE_DIRS if appimage_dirs is None else appimage_dirs)
    )
    for sa_app, sa_meta in scan_standalone_appimages(scan_dirs, integrated_imgs):
        all_apps.append(sa_app)
        work_pkg_map[sa_app.app_id] = sa_meta

    # Flatpaks (discovered separately from `desktop_apps` since Blocker doesn't bwrap-confine them)
    fp_list = ([] if synthetic else discover_flatpaks()) if flatpak_apps is None else flatpak_apps
    branch_counts: dict[str, int] = {}
    for fp in fp_list:
        branch_counts[fp.app_id] = branch_counts.get(fp.app_id, 0) + 1
    for fp in fp_list:
        multi = branch_counts.get(fp.app_id, 0) > 1
        synth_id = f"{fp.app_id}//{fp.branch}" if multi else fp.app_id
        user_flag = "--user " if fp.installation == "user" else ""
        ref = f"{fp.app_id}//{fp.branch}" if multi else fp.app_id
        fp_bins = tuple(sorted({b for b in (fp.command, fp.app_id.lower()) if b}))
        fp_app = DesktopApp(
            app_id=synth_id,
            desktop_filename=f"{fp.app_id}.desktop",
            desktop_path="",
            name=f"{fp.name} ({fp.branch})" if multi else fp.name,
            binary_name=fp.command or fp.app_id,
        )
        all_apps.append(fp_app)
        work_pkg_map[synth_id] = PackageMeta(
            name=ref,
            manager="flatpak",
            version=fp.version,
            installed_size_bytes=fp.size_bytes,
            description=f"{fp.installation} installation ({fp.branch} branch)",
            binaries=fp_bins,
            uninstall_override=f"flatpak uninstall {user_flag}{ref}",
        )
        risk_map.setdefault(synth_id, _flatpak_risk(fp))

    # Synthetic unit tests pass `journal_lines=[...]`; avoid picking up live host processes/units there
    live_procs = scan_running_proc_names() if (running_names is None and not synthetic) else set(running_names or ())
    live_units = scan_active_user_units() if (active_units is None and not synthetic) else set(active_units or ())
    live_flatpaks = (
        scan_active_flatpaks()
        if (flatpak_ps_ids is None and not synthetic)
        else {s.lower() for s in (flatpak_ps_ids or ())}
    )
    live_procs |= scan_mounted_appimages("" if (mounts_text is None and synthetic) else mounts_text)
    if fp_list:
        for fp in fp_list:
            if fp.app_id.lower() in live_flatpaks and fp.command:
                live_procs.add(fp.command.lower())

    by_id, by_bin, by_unit = _build_match_index(all_apps, pkg_map=work_pkg_map)
    active_ids: set[str] = {a.app_id for a in all_apps if a.running_pids}
    for fp_id in live_flatpaks:
        for a in all_apps:
            if a.app_id.lower() == fp_id or a.desktop_filename.removesuffix(".desktop").lower() == fp_id:
                active_ids.add(a.app_id)
    for pname in live_procs:
        active_ids.update(by_bin.get(pname, ()))
    for unit_name in live_units:
        active_ids.update(_match_unit_name(unit_name, by_id, by_bin, by_unit))

    watched, ledger = update_app_seen(all_apps, now=cur, path=seen_path, active_ids=active_ids)
    obs: dict[str, tuple[float, float, set[str]]] = {}
    for aid, rec in ledger.items():
        for src in rec.get("sources") or ("proc",):
            _merge_obs(
                obs,
                aid,
                float(rec.get("last_seen", 0.0)),
                float(rec.get("first_seen", 0.0)),
                str(src),
            )
    for unit_name in live_units:
        for aid in _match_unit_name(unit_name, by_id, by_bin, by_unit):
            _merge_obs(obs, aid, cur, cur, "systemd")

    sources_used = ["Blocker"]
    kde_obs, kde_earliest = scan_kactivitymanagerd(all_apps, db_path=kam_db_path)
    if kde_obs or kde_earliest is not None:
        sources_used.append("KDE Activity")
        for aid, (ls, fs, srcs) in kde_obs.items():
            for src in srcs:
                _merge_obs(obs, aid, ls, fs, src)
        if kde_earliest is not None:
            watched = min(watched, kde_earliest)

    sd_obs = scan_systemd_user_journal(all_apps, lines=journal_lines, pkg_map=work_pkg_map)
    if sd_obs or live_units:
        sources_used.append("systemd")
        for aid, (ls, fs, srcs) in sd_obs.items():
            for src in srcs:
                _merge_obs(obs, aid, ls, fs, src)
            watched = min(watched, fs)

    for aid, (ls, fs, srcs) in _scan_blocker_ledgers(all_apps).items():
        for src in srcs:
            _merge_obs(obs, aid, ls, fs, src)

    if len(risk_map) < len(all_apps):
        empty_view = FirewallView()
        for app in all_apps:
            if app.app_id not in risk_map:
                risk_map[app.app_id] = app_risk(app, {}, empty_view, apparmor=False)[0]

    grouped: dict[str, list[DesktopApp]] = {}
    group_pkg: dict[str, PackageMeta | None] = {}
    for app in all_apps:
        pkg = work_pkg_map.get(app.app_id)
        if pkg is not None and pkg.name in _SKIP_PACKAGES:
            continue
        if pkg is None and app.app_id in _SKIP_PACKAGES:
            continue
        if pkg is not None and pkg.manager == "flatpak":
            key = f"flatpak:{pkg.name}:{pkg.description}"
        elif pkg is not None:
            key = f"{pkg.manager}:{pkg.name}"
        else:
            key = f"local:{app.app_id}"
        grouped.setdefault(key, []).append(app)
        group_pkg[key] = pkg

    ignored_set = load_ignored_keys(settings_path) if ignored_keys is None else set(ignored_keys)

    groups: list[UnusedGroup] = []
    for key, grp_apps in grouped.items():
        pkg = group_pkg[key]
        grp_apps.sort(key=lambda a: (-risk_map[a.app_id].score, a.name.lower()))
        top_risk = max((risk_map[a.app_id] for a in grp_apps), key=lambda r: r.score)
        last_seen = 0.0
        first_seen = 0.0
        srcs: set[str] = set()
        for a in grp_apps:
            if a.app_id in obs:
                ls, fs, s = obs[a.app_id]
                last_seen = max(last_seen, ls)
                first_seen = fs if first_seen == 0.0 else min(first_seen, fs)
                srcs |= s
        if len(grp_apps) == 1:
            title = grp_apps[0].name
        elif pkg is not None:
            title = f"{pkg.name} ({len(grp_apps)} apps)"
        else:
            title = grp_apps[0].name
        groups.append(
            UnusedGroup(
                key=key,
                title=title,
                apps=grp_apps,
                package=pkg,
                risk=top_risk,
                last_seen=last_seen,
                first_seen=first_seen,
                sources=tuple(sorted(srcs)),
                ignored=(key in ignored_set),
            )
        )

    groups.sort(
        key=lambda g: (g.ignored, not g.removable, g.is_distro_default, -g.risk.score, -g.size_bytes, g.title.lower())
    )
    report = UnusedReport(groups=groups, watched_since=watched, sources_used=sources_used, total_apps=len(all_apps))
    if not synthetic:
        from blocker.backends import leftovers

        report.leftovers = leftovers.find(groups)
        for g in report.leftovers:
            g.ignored = g.key in ignored_set
    return report
