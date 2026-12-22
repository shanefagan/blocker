"""Leftovers: Flatpak runtimes past their end of life, apps installed twice, old Snap revisions.

Flatpak keeps a runtime for as long as an app uses it or it is pinned, and installing a runtime or
SDK yourself pins it. `flatpak uninstall --unused` then skips it for good, even once it stops getting
security fixes. Apps installed as a package and again as a Flatpak or Snap are easy to lose track
of too: one of the two is usually out of date or never opened.

Blocker only says what it found and gives the command. It never removes anything.
"""

from __future__ import annotations

import configparser
import contextlib
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field, replace
from pathlib import Path

from blocker.backends import unused_apps as ua
from blocker.i18n import tr
from blocker.models import DesktopApp

SNAP_BLOBS = Path("/var/lib/snapd/snaps")
SNAP_LAUNCHERS = Path("/var/lib/snapd/desktop/applications")
FLATPAK_COLUMNS = "ref:f,name:f,installation:f,options:f,size:f,runtime:f"


@dataclass(frozen=True)
class FlatpakRef:
    """One installed app or runtime, from `flatpak list`."""

    ref: str  # org.kde.Platform/x86_64/6.9
    name: str
    installation: str
    options: str
    size_bytes: int
    runtime: str = ""
    extension: bool = False

    @property
    def app_id(self) -> str:
        return self.ref.split("/", 1)[0]

    @property
    def is_runtime(self) -> bool:
        return "runtime" in self.options.split("eol=", 1)[0].split(",")

    @property
    def end_of_life(self) -> bool:
        return "eol=" in self.options or "eol-rebase=" in self.options

    @property
    def replacement(self) -> str:
        m = re.search(r"eol-rebase=([^,\s]+)", self.options)
        return m[1] if m else ""

    @property
    def flag(self) -> str:
        known = self.installation in ("user", "system")
        return f"--{self.installation}" if known else f"--installation={self.installation}"


@dataclass(frozen=True)
class SnapRevision:
    name: str
    revision: str
    disabled: bool = False
    title: str = ""  # what its launcher is called
    size_bytes: int = 0


@dataclass
class Inventory:
    """What the scanners found; tests pass their own."""

    flatpaks: list[FlatpakRef] = field(default_factory=list)
    pinned: dict[str, set[str]] = field(default_factory=dict)  # installation -> refs
    snaps: list[SnapRevision] = field(default_factory=list)


# --- reading ---------------------------------------------------------------------------------------
def _run(*cmd: str) -> str:
    env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(Path.home())}
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        res = subprocess.run(
            cmd, capture_output=True, text=True, env=env, timeout=15, check=False, stdin=subprocess.DEVNULL
        )
        if res.returncode == 0:
            return res.stdout
    return ""


def parse_refs(stdout: str) -> list[FlatpakRef]:
    out = []
    for line in stdout.splitlines():
        parts = [p.strip() for p in line.split("\t")]
        if len(parts) >= 5 and parts[0].count("/") == 2:
            runtime = parts[5] if len(parts) > 5 else ""
            out.append(FlatpakRef(parts[0], parts[1], parts[2], parts[3], ua._parse_human_bytes(parts[4]), runtime))
    return out


def _is_extension(ref: FlatpakRef) -> bool:
    root = ua.FLATPAK_USER_DIR if ref.installation == "user" else ua.FLATPAK_SYSTEM_DIR
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    with contextlib.suppress(OSError, configparser.Error):
        cp.read(root / "runtime" / ref.ref / "active" / "metadata", encoding="utf-8")
    return cp.has_section("ExtensionOf")


def parse_pins(stdout: str) -> set[str]:
    return {ln.strip().removeprefix("runtime/") for ln in stdout.splitlines() if ln.strip().startswith("runtime/")}


def parse_snaps(stdout: str) -> list[SnapRevision]:
    """`snap list --all`: Name Version Rev Tracking Publisher Notes."""
    out = []
    for line in stdout.splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 6 and cols[2].lstrip("x").isdigit():
            out.append(SnapRevision(cols[0], cols[2], "disabled" in cols[-1].split(",")))
    return out


def _snap_details(snap: SnapRevision) -> SnapRevision:
    size, title = 0, ""
    with contextlib.suppress(OSError):
        size = (SNAP_BLOBS / f"{snap.name}_{snap.revision}.snap").stat().st_size
    for launcher in sorted(SNAP_LAUNCHERS.glob(f"{snap.name}_*.desktop")) if not snap.disabled else []:
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        with contextlib.suppress(OSError, configparser.Error, UnicodeDecodeError):
            cp.read(launcher, encoding="utf-8")
            title = title or cp.get("Desktop Entry", "Name", fallback="")
    return SnapRevision(snap.name, snap.revision, snap.disabled, title, size)


def scan() -> Inventory:
    inv = Inventory()
    if shutil.which("flatpak"):
        for ref in parse_refs(_run("flatpak", "list", f"--columns={FLATPAK_COLUMNS}")):
            ext = ref.is_runtime and _is_extension(ref)
            inv.flatpaks.append(
                FlatpakRef(ref.ref, ref.name, ref.installation, ref.options, ref.size_bytes, ref.runtime, ext)
            )
        for where in ("system", "user"):
            inv.pinned[where] = parse_pins(_run("flatpak", "pin", f"--{where}"))
    if shutil.which("snap"):
        inv.snaps = [_snap_details(s) for s in parse_snaps(_run("snap", "list", "--all"))]
    return inv


# --- end of life -----------------------------------------------------------------------------------
def _row(kind: str, key: str, title: str, name: str, manager: str, **kw) -> ua.UnusedGroup:
    from blocker.backends.risk import LEVELS, Risk

    pkg = ua.PackageMeta(
        name=name,
        manager=manager,
        installed_size_bytes=kw.pop("size", 0),
        uninstall_override=kw.pop("command", ""),
    )
    app = DesktopApp(app_id=name, desktop_filename="", desktop_path="", name=title)
    risk = kw.pop("risk", None) or Risk(level=LEVELS[0], score=0, parts=[])
    return ua.UnusedGroup(key=key, title=title, apps=[app], package=pkg, risk=risk, kind=kind, **kw)


def end_of_life(inv: Inventory) -> list[ua.UnusedGroup]:
    from blocker.backends.risk import LEVELS, MEDIUM_FROM, Reason, Risk
    from blocker.i18n import N_

    rows = []
    apps = [f for f in inv.flatpaks if not f.is_runtime]
    for f in inv.flatpaks:
        if not f.end_of_life:
            continue
        branch = f.ref.rsplit("/", 1)[1]
        title = f"{f.name} {branch}" if f.is_runtime else f.name
        # Only an app that runs on it is exposed; an unused one takes up space
        users = sorted({a.name for a in apps if a.runtime == f.ref}) if f.is_runtime else [f.name]
        parts = [Reason(MEDIUM_FROM, N_("no longer gets security fixes, and something uses it"))] if users else []
        risk = Risk(level=LEVELS[1] if users else LEVELS[0], score=MEDIUM_FROM if users else 0, parts=parts)
        remove = f"flatpak uninstall {f.flag} {f.ref}"
        if not f.is_runtime:
            note = tr("Its publisher has stopped updating it.")
            if f.replacement:
                note += " " + tr("It continues as {name}.").format(name=f.replacement)
            command = remove
        elif users:
            note = tr("Used by {apps}. Update them first; if they stay on it, their publisher hasn't moved on yet.")
            note = note.format(apps=", ".join(users))
            command = "flatpak update"
        elif f.extension:
            note = tr("Part of another runtime. Flatpak removes it once the runtimes that use it are gone.")
            command = "flatpak uninstall --unused"
        elif f.ref in inv.pinned.get(f.installation, set()):
            note = tr(
                "No app uses it. It was installed by hand or for building, which pins it, so Flatpak's own "
                "clean-up skips it. Remove it unless you build something with it."
            )
            command = remove
        else:
            note = tr("No app uses it.")
            command = remove
        rows.append(
            _row(
                "end-of-life",
                f"eol:{f.installation}:{f.ref}",
                title,
                f.ref,
                "flatpak",
                size=f.size_bytes,
                command=command,
                risk=risk,
                note=note,
            )
        )
    # What you can remove first, parts that follow last
    rows.sort(key=lambda g: (g.uninstall_cmd == "flatpak uninstall --unused", -g.size_bytes, g.title))
    return rows


def copies(inv: Inventory) -> list[ua.UnusedGroup]:
    """The same runtime, SDK or app installed for the system and again for the user, where one can go.

    Flatpak keeps a runtime that an app of the same installation needs, even when the other
    installation has it too (tried with 1.14 and 1.18). So only a copy without such an app is offered.
    """
    have = {(f.installation, f.ref) for f in inv.flatpaks}
    users: dict[tuple[str, str], list[str]] = {}
    for f in inv.flatpaks:
        if f.runtime:
            users.setdefault((f.installation, f.runtime), []).append(f.name)
    rows = []
    for f in inv.flatpaks:
        if f.installation != "user" or ("system", f.ref) not in have or f.end_of_life:
            continue
        if f.extension and f.ref not in inv.pinned.get("user", set()):
            continue  # comes and goes with the runtime it belongs to
        mine, systems = users.get(("user", f.ref), []), users.get(("system", f.ref), [])
        where = "user"
        if not f.is_runtime:
            note = tr("Installed for the system and again for you. They are updated separately.")
        elif not mine:
            note = tr("Installed for the system and again for you. None of your own Flatpaks needs your copy.")
        elif not systems:
            where = "system"
            note = tr(
                "Installed for the system and again for you. Only your own Flatpaks use it, and they need your "
                "copy ({apps}), so the system's can go."
            ).format(apps=", ".join(sorted(mine)))
        else:
            continue  # both are needed
        size = next(x.size_bytes for x in inv.flatpaks if (x.installation, x.ref) == (where, f.ref))
        rows.append(
            _row(
                "duplicate",
                f"copy:{f.ref}",
                f"{f.name} {f.ref.rsplit('/', 1)[1]}" if f.is_runtime else f.name,
                f.ref,
                "flatpak",
                size=size,
                command=f"flatpak uninstall --{where} {f.ref}",
                note=note,
            )
        )
    return rows


# --- installed twice -------------------------------------------------------------------------------
_GENERIC = frozenset(
    {"", "org", "com", "io", "net", "app", "desktop", "gnome", "kde", "github", "client", "bin", "linux"}
)


def _words(name: str) -> set[str]:
    return set(re.split(r"[^a-z0-9]+", name.lower())) - _GENERIC


def same_app(ids: set[str], title: str, other_id: str, other_title: str) -> bool:
    """A package's app (its desktop IDs and programs) and a Flatpak or Snap are the same app.

    Careful rather than complete: a shared name such as "Files" isn't enough by itself.
    """
    other = other_id.lower()
    low = {i.lower() for i in ids if i}
    if other in low:
        return True
    from blocker import policy, policy_render

    for pf in policy_render.get_store().presets.values():
        names = {str(n).lower() for n in policy._as_list(pf.doc.get("for", []))}
        if other in names and names & low:
            return True
    words = _words(other)
    if title.casefold() == other_title.casefold() and any(_words(i) & words for i in low):
        return True
    return any(len(_words(i)) >= 2 and _words(i) <= words for i in low)


def installed_twice(groups: list[ua.UnusedGroup], inv: Inventory) -> list[ua.UnusedGroup]:
    """Apps present as a distribution package (or AppImage) and as a Flatpak or Snap."""
    flatpaks = [g for g in groups if g.package is not None and g.package.manager == "flatpak"]
    native = [g for g in groups if g.package is not None and g.package.manager != "flatpak"]
    others = [(g.package.name.split("//")[0], g.title, g) for g in flatpaks]
    for s in inv.snaps:
        if s.title and not s.disabled:
            row = _row("", f"snap:{s.name}", s.title, s.name, "snap", size=s.size_bytes)
            row.package = replace(row.package, uninstall_override=f"sudo snap remove {s.name}")
            others.append((s.name, s.title, row))
    rows = []
    for g in native:
        for app in g.apps:
            if app.app_id.startswith("waydroid."):
                continue
            ids = {app.app_id, app.desktop_filename.removesuffix(".desktop"), app.binary_name}
            for other_id, other_title, other in others:
                if same_app(ids, app.name, other_id, other_title):
                    rows.append(_pair(app, g, other))
    return rows


def _pair(app: DesktopApp, native: ua.UnusedGroup, other: ua.UnusedGroup) -> ua.UnusedGroup:
    """One row for the two copies, suggesting the one you use less (the packaged one can be locked)."""
    known = max(native.last_seen, other.last_seen) > 0 and other.package.manager == "flatpak"
    drop_native = known and other.last_seen > native.last_seen and native.removable
    drop, keep = (native, other) if drop_native else (other, native)
    kinds = {"flatpak": "Flatpak", "snap": "Snap", "appimage": "AppImage"}

    def label(g: ua.UnusedGroup) -> str:
        return kinds.get(g.package.manager) or tr("package {name}").format(name=g.package.name)

    note = tr("Installed as {a} and as {b}. Each has its own settings and updates.")
    note = note.format(a=label(native), b=label(other))
    if known:
        note += " " + tr("You used the {kept} more recently.").format(kept=label(keep))
    if keep.uninstall_cmd:
        note += " " + tr("To keep the other one instead: {command}").format(command=keep.uninstall_cmd)
    return _row(
        "duplicate",
        f"twice:{app.app_id}:{other.key}",
        app.name,
        drop.package.name,
        drop.package.manager,
        size=drop.size_bytes,
        command=drop.uninstall_cmd,
        risk=drop.risk,
        note=note,
        last_seen=drop.last_seen,
        sources=drop.sources,
    )


def old_snaps(inv: Inventory) -> list[ua.UnusedGroup]:
    return [
        _row(
            "old-revision",
            f"snaprev:{s.name}:{s.revision}",
            f"{s.name} ({s.revision})",
            s.name,
            "snap",
            size=s.size_bytes,
            command=f"sudo snap remove {s.name} --revision={s.revision}",
            note=tr("An older revision Snap keeps to go back to."),
        )
        for s in inv.snaps
        if s.disabled
    ]


def find(groups: list[ua.UnusedGroup], inv: Inventory | None = None) -> list[ua.UnusedGroup]:
    inv = scan() if inv is None else inv
    return [*installed_twice(groups, inv), *end_of_life(inv), *copies(inv), *old_snaps(inv)]
