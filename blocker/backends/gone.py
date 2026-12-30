"""What is left of apps that aren't installed any more: rules that nobody needs, and what they still do.

Most of it does nothing. A sandbox only takes away, so whatever comes under the same name later gets less than it
would without, never more; and if the app itself comes back, it is in its sandbox at once. Its menu entry hides by
itself while the program is gone (see `launcher_exec`). Three things are different:

- a port that was opened for the app stays open, for whatever listens there next;
- an AppArmor profile that Blocker wrote goes by the program's path, and would hold another program there, too;
- its separate home folder still has the app's data.

Blocker finds these by its own marks: its keys in menu entries, `blocker APP_ID` as the comment of a firewall rule,
and its header in a profile. A separate home is never deleted, since there may be files of yours in it.
"""

from __future__ import annotations

import configparser
import contextlib
import json
import os
import re
import shutil
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from blocker.i18n import tr, trn
from blocker.models import AppArmorProfile, PrivilegedAction, ProfileOrigin

if TYPE_CHECKING:
    from blocker.backends.history_db import HistoryDB
    from blocker.backends.inbound import FirewallView

COMMENT = "blocker "  # what the plan writes to a firewall rule, before the app's ID
DRIVES = ("/media", "/mnt", "/run/media")
MOST_FILES = 200_000  # enough to know that it is a lot


@dataclass
class Port:
    spec: str  # 6881/tcp
    action: PrivilegedAction


@dataclass
class Gone:
    app_id: str
    name: str
    entries: list[Path] = field(default_factory=list)  # in the menu and at login
    permissions: bool = False
    ports: list[Port] = field(default_factory=list)
    profile: AppArmorProfile | None = None
    home: Path | None = None
    home_bytes: int = 0

    @property
    def matters(self) -> bool:
        """Something of it still has an effect, on whatever comes next."""
        return bool(self.ports or self.profile)

    @property
    def parts(self) -> list[str]:
        from blocker.backends.unused_apps import format_size

        out = []
        if self.ports:
            ports = ", ".join(p.spec for p in self.ports)
            out.append(trn("port {ports} is open for it", "ports {ports} are open for it", len(self.ports)))
            out[-1] = out[-1].format(ports=ports)
        if self.profile is not None:
            out.append(tr("AppArmor still has a profile for it"))
        if self.home is not None and self.home_bytes:
            out.append(tr("its separate home has {size}").format(size=format_size(self.home_bytes)))
        if self.permissions:
            out.append(tr("its permissions"))
        if self.entries:
            out.append(tr("its menu entry"))
        return out

    @property
    def actions(self) -> list[PrivilegedAction]:
        """The part that needs an administrator."""
        actions = [p.action for p in self.ports]
        if self.profile is not None:
            for kind, word in (("unload_apparmor", "Unload"), ("delete_file", "Remove")):
                text = self.profile.raw_content if kind == "delete_file" else ""
                actions.append(
                    PrivilegedAction(
                        kind=kind,
                        description=f"{word} {self.profile.filename}",
                        target_path=self.profile.file_path,
                        old_content=text,
                    )
                )
        return actions

    @property
    def note(self) -> str:
        """What stays, since it may be yours."""
        from blocker.backends.unused_apps import format_size

        if self.home is None or not self.home_bytes:
            return ""
        text = tr("The files of {app} are still in {folder} ({size}). Delete that folder if you don't need them.")
        return text.format(app=self.name, folder=self.home, size=format_size(self.home_bytes))

    def as_dict(self) -> dict[str, Any]:
        return {
            "app_id": self.app_id,
            "name": self.name,
            "entries": [str(p) for p in self.entries],
            "permissions": self.permissions,
            "ports": [p.spec for p in self.ports],
            "apparmor": self.profile.filename if self.profile is not None else None,
            "home": str(self.home) if self.home is not None else None,
            "home_bytes": self.home_bytes,
            "matters": self.matters,
        }


# --- is it there? ----------------------------------------------------------------------------------
def _runs(program: str) -> bool:
    """Whether a program is there, or on a drive that isn't."""
    if not program.startswith("/"):
        return bool(program) and shutil.which(program) is not None
    path = Path(program)
    try:
        path.stat()
        return True
    except (FileNotFoundError, NotADirectoryError):
        pass
    except OSError:  # not for Blocker to see, which doesn't mean that it isn't there
        return True
    drive = next((d for d in DRIVES if program.startswith(f"{d}/")), None)
    if drive is None:
        return False
    depth = 2 if drive == "/run/media" else 1  # /run/media/you/disk
    return not Path(drive, *path.relative_to(drive).parts[:depth]).is_dir()


def _entry(path: Path) -> tuple[str, str]:
    """(name, program) of a desktop entry; the app's own command where Blocker wrapped it."""
    from blocker.backends.launcher_exec import ORIG_KEY, program_of

    cp = configparser.ConfigParser(interpolation=None, strict=False)
    with contextlib.suppress(OSError, UnicodeDecodeError, configparser.Error):
        cp.read(path, encoding="utf-8")
    if "Desktop Entry" not in cp:
        return "", ""
    keys = cp["Desktop Entry"]
    return keys.get("Name", "").strip(), program_of(keys.get(ORIG_KEY, "") or keys.get("Exec", ""))


def is_there(app_id: str, programs: Iterable[str] = ()) -> bool:
    """Whether an app is installed: a menu entry of its name starts something that exists, or a program
    of that name does. `programs` are others that its rules are for."""
    from blocker.backends import desktop_apps

    for folder in (desktop_apps.USER_APPS_DIR, *desktop_apps.SYSTEM_APPS_DIRS):
        path = folder / f"{app_id}.desktop"
        if path.is_file() and _runs(_entry(path)[1]):
            return True
    return any(_runs(p) for p in (app_id, *programs))


# --- what is left ----------------------------------------------------------------------------------
def _size(folder: Path) -> int:
    total = files = 0
    for where, _folders, names in os.walk(folder):
        for name in names:
            files += 1
            with contextlib.suppress(OSError):
                total += Path(where, name).lstat().st_blocks * 512
        if files > MOST_FILES:
            break
    return total


def _saved(path: Path) -> tuple[str, str, str]:
    """(app ID, name, program) of a saved sandbox."""
    from blocker.backends.launcher_exec import program_of

    with contextlib.suppress(OSError, ValueError, AttributeError):
        data = json.loads(path.read_text(encoding="utf-8"))
        app_id = str(data.get("app_id") or path.stem)
        return app_id, str(data.get("app_name") or ""), program_of(str(data.get("exec_cmd") or ""))
    return path.stem, "", ""


def _own_ports(view: FirewallView | None) -> dict[str, list[Port]]:
    """App ID -> the ports that were opened for it. ufw's rules carry its name; firewalld's can't."""
    from blocker.backends.ufw import build_ufw_delete_argv

    found: dict[str, list[Port]] = {}
    for rule in view.ufw.rules if view is not None and view.backend == "ufw" and view.ufw is not None else []:
        app_id = rule.comment.removeprefix(COMMENT).strip()
        if not rule.comment.startswith(COMMENT) or not app_id or rule.action != "allow":
            continue
        spec = rule.dst_port if rule.protocol == "any" else f"{rule.dst_port}/{rule.protocol}"
        action = PrivilegedAction(
            kind="ufw_cmd",
            description=f"Close {spec}, which was open for {app_id}",
            argv=build_ufw_delete_argv(rule),
        )
        found.setdefault(app_id, []).append(Port(spec, action))
    return found


def _used_elsewhere(store: Any, gone: set[str]) -> set[str]:
    """Ports that the policy of an app that is there asks for."""
    from blocker import policy

    ports = set()
    for pf in store.files:
        wanted = (pf.doc.get("permissions") or {}).get("inbound")
        if wanted is None or pf.doc.get("app") in gone:
            continue
        with contextlib.suppress(policy.PolicyError):
            for entry in policy._check_inbound(wanted, ""):
                port = str(entry["port"]).replace("-", ":")  # as ufw writes a range
                ports |= {f"{port}/{p}" for p in (("tcp", "udp") if entry["proto"] == "both" else (entry["proto"],))}
    return ports


def _dead_profiles(profiles: Iterable[AppArmorProfile]) -> dict[str, AppArmorProfile]:
    """Name of the program -> the profile that Blocker wrote for it, for programs that are gone."""
    return {
        Path(p.attachment).name: p
        for p in profiles
        if p.origin == ProfileOrigin.BLOCKER
        and not p.copy_of
        and not p.is_disabled
        and re.fullmatch(r"/[^*?{}\[\]@]+", p.attachment or "")
        and not _runs(p.attachment)
    }


def find(profiles: Iterable[AppArmorProfile] = (), view: FirewallView | None = None) -> list[Gone]:
    """Every app that Blocker has something for and that isn't there, those that matter first."""
    from blocker import policy, policy_render, undo_all
    from blocker.backends import autostart_intel, bwrap

    store = policy_render.get_store()
    names: dict[str, str] = {}
    programs: dict[str, set[str]] = {}
    entries: dict[str, list[Path]] = {}
    known: set[str] = set()

    for path, app_id in {
        **undo_all._wrapped(bwrap.USER_APPS_DIR),
        **undo_all._wrapped(autostart_intel.USER_AUTOSTART_DIR),
    }.items():
        entries.setdefault(app_id, []).append(path)
        name, program = _entry(path)
        names.setdefault(app_id, name)
        programs.setdefault(app_id, set()).add(program)
    with contextlib.suppress(OSError):
        for path in bwrap.CONFIG_DIR.glob("*.json"):
            app_id, name, program = _saved(path)
            known.add(app_id)
            names[app_id] = names.get(app_id) or name
            programs.setdefault(app_id, set()).add(program)
    for pf in store.files:
        app = pf.doc.get("app")
        if pf.layer == "user" and isinstance(app, str) and app != "*":
            known.add(app)
            match = pf.doc.get("match") or {}
            programs.setdefault(app, set()).update(str(b) for b in policy._as_list(match.get("binaries", [])))
    homes = {}
    with contextlib.suppress(OSError):
        homes = {p.name: p for p in bwrap.SANDBOX_HOMES_DIR.iterdir() if p.is_dir() and not p.is_symlink()}
    ports = _own_ports(view)

    dead = _dead_profiles(profiles)

    candidates = known | set(entries) | set(homes) | set(ports)
    missing = {a for a in candidates if not is_there(a, filter(None, programs.get(a, ())))}
    elsewhere = _used_elsewhere(store, missing) if ports else set()
    out = []
    for app_id in missing:
        home = homes.get(bwrap._sanitize_app_id(app_id))
        own = {app_id, *(Path(p).name for p in programs.get(app_id, ()) if p)}
        gone = Gone(
            app_id,
            names.get(app_id) or app_id,
            sorted(entries.get(app_id, [])),
            app_id in known,
            [p for p in ports.get(app_id, []) if p.spec not in elsewhere],
            next((dead.pop(name) for name in sorted(own) if name in dead), None),
            home,
            _size(home) if home is not None else 0,
        )
        if gone.parts:
            out.append(gone)
    # What is left of these is a profile and nothing else
    out += [Gone(name, name, profile=p) for name, p in dead.items() if not is_there(name)]
    return sorted(out, key=lambda g: (not g.matters, g.name.lower()))


def forget(gone: Gone, db: HistoryDB | None = None) -> None:
    """Take away what this user has of it: permissions, saved sandbox, and entries. Undo brings them back.
    The system's part is `actions`, and its home folder stays."""
    from blocker.backends import autostart_wrap, bwrap

    autostart_wrap.unwrap_autostart(gone.app_id, db=db)
    bwrap.delete_bwrap_profile(gone.app_id, f"{gone.app_id}.desktop", db=db)


def apply(chosen: list[Gone], db: HistoryDB | None = None) -> tuple[bool, str]:
    """Take away what is left of these: the system's part first, all of it or nothing."""
    from blocker.backends.polkit import ChangeQueue

    if actions := [a for g in chosen for a in g.actions]:
        queue = ChangeQueue(db)
        for action in actions:
            queue.stage(action)
        ok, message, _results = queue.apply_via_pkexec()
        if not ok:
            return False, tr("Nothing was changed: {why}").format(why=message)
    for g in chosen:
        forget(g, db)
    return True, "\n".join([tr("Done. Undo brings it back."), *filter(None, (g.note for g in chosen))])
