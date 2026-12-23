"""Apps that D-Bus starts: in their sandbox too.

GNOME apps in particular can be started by a call to their bus name, without their menu entry: when
you click a notification of an app that isn't running, or another program asks for it. The session
bus looks for how in `dbus-1/services`, in your own folder before the system's. For an app that always
starts in its sandbox, Blocker puts a copy there that starts it in it.

The copies belong to the wrapped menu entry: `sync()` makes them for every app that has one and takes
them away for the others, so there is nothing to undo separately. Only a service that runs the app's
own program under a name its sandbox may have is copied, and never over a file of yours.
"""

from __future__ import annotations

import contextlib
import os
import shlex
from pathlib import Path

from blocker.backends import launcher_exec

USER_DIR = Path.home() / ".local" / "share" / "dbus-1" / "services"
GROUP = "[D-BUS Service]"
MARK = f"{launcher_exec.WRAP_KEY}=true"


def system_dirs() -> list[Path]:
    raw = os.environ.get("XDG_DATA_DIRS", "").strip() or "/usr/local/share:/usr/share"
    parts = [
        p for p in [*raw.split(":"), "/usr/share"] if p.startswith("/") and "flatpak" not in p and "/snapd/" not in p
    ]
    return [Path(p) / "dbus-1" / "services" for p in dict.fromkeys(parts)]


def _read(path: Path) -> dict[str, str]:
    """Name and Exec of a service file."""
    keys: dict[str, str] = {}
    with contextlib.suppress(OSError):
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                keys.setdefault(key.strip(), value.strip())
    return keys


def _system_services() -> dict[str, tuple[Path, str]]:
    """Bus name -> its file and command; the first folder wins, as for the bus."""
    found: dict[str, tuple[Path, str]] = {}
    for folder in system_dirs():
        with contextlib.suppress(OSError):
            for path in sorted(folder.glob("*.service")):
                keys = _read(path)
                if "Name" in keys and "Exec" in keys:
                    found.setdefault(keys["Name"], (path, keys["Exec"]))
    return found


def _wrapped_apps() -> dict[str, tuple[str, str]]:
    """App ID -> (its own command, the runner), for each app whose menu entry starts it in its sandbox."""
    from blocker.backends import bwrap

    apps = {}
    with contextlib.suppress(OSError):
        for path in bwrap.USER_APPS_DIR.glob("*.desktop"):
            with contextlib.suppress(OSError):
                text = path.read_text(encoding="utf-8", errors="replace")
                if MARK in text and launcher_exec.is_wrapped(text):
                    keys = launcher_exec.main_keys(text)
                    command = keys.get("Exec", "")
                    if app_id := launcher_exec.app_of(command):
                        apps[app_id] = (keys.get(launcher_exec.ORIG_KEY, ""), launcher_exec.runner_of(command))
    return apps


def _service(name: str, app_id: str, own: str, runner: str, command: str) -> str | None:
    args = launcher_exec.own_program_args(own, command)
    if args is None:
        return None
    sandbox = shlex.join([runner, "--app-id", app_id, "--", *args])
    script = f"[ -x {shlex.quote(runner)} ] && exec {sandbox}; exec {command}"
    if "'" in script or "\\" in script or "\n" in script:
        return None  # the bus daemons don't agree on how to read quotes inside quotes
    return f"{GROUP}\n{MARK}\nName={name}\nExec=/bin/sh -c '{script}'\n"


def _expected() -> dict[Path, str]:
    apps = _wrapped_apps()
    if not apps:
        return {}
    files = {}
    for name, (_path, command) in _system_services().items():
        app_id = next((a for a in apps if name == a or name.startswith(f"{a}.")), None)
        if app_id is not None and (text := _service(name, app_id, *apps[app_id], command)):
            files[USER_DIR / f"{name}.service"] = text
    return files


def ours() -> list[Path]:
    """The copies Blocker made."""
    found = []
    with contextlib.suppress(OSError):
        for path in sorted(USER_DIR.glob("*.service")):
            with contextlib.suppress(OSError):
                if MARK in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    found.append(path)
    return found


def sync() -> bool:
    """Bring the copies in line with the wrapped menu entries. Cheap when they are. True if any changed."""
    expected, changed = _expected(), False
    mine = ours()
    for path in mine:
        if path not in expected:
            with contextlib.suppress(OSError):
                path.unlink()
                changed = True
    taken = {_read(p).get("Name") for p in _user_files() if p not in mine}
    for path, text in expected.items():
        if (_read(path) and path not in mine) or _name(text) in taken:
            continue  # yours
        with contextlib.suppress(OSError):
            if not path.is_file() or path.read_text(encoding="utf-8") != text:
                path.parent.mkdir(parents=True, exist_ok=True)
                launcher_exec.write(path, text)
                changed = True
    if changed:
        _reload()
    return changed


def _user_files() -> list[Path]:
    with contextlib.suppress(OSError):
        return sorted(USER_DIR.glob("*.service"))
    return []


def _name(text: str) -> str:
    return next(line[5:] for line in text.splitlines() if line.startswith("Name="))


def _reload() -> None:
    """The bus notices new files itself, but not in a folder that wasn't there when it started."""
    from jeepney import message_bus, new_method_call
    from jeepney.io.blocking import open_dbus_connection

    with contextlib.suppress(Exception), open_dbus_connection(bus="SESSION") as conn:  # no bus: nothing to tell
        conn.send_and_get_reply(new_method_call(message_bus, "ReloadConfig"), timeout=3)
