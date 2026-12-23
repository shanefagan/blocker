"""Settings that a GNOME app in a sandbox can save.

GNOME apps keep their settings in one database for the whole desktop, dconf. Who may write there may
change every app's settings, and commands the desktop runs, so a sandbox can't have it. GLib has
another way, made for sandboxes: a file per app. Blocker gives an app that has settings of its own
such a file, which starts with what dconf holds for it now. How the desktop looks and reads (fonts,
clock, contrast) is copied anew at every start, since the app only knows it from there.
"""

from __future__ import annotations

import contextlib
import re
import shutil
import subprocess
from pathlib import Path

from blocker.models import BwrapProfile

SCHEMAS = Path("/usr/share/glib-2.0/schemas")
STORE = Path.home() / ".local" / "share" / "blocker" / "gsettings"
FILE = Path(".config/glib-2.0/settings/keyfile")  # where GLib looks, in the home folder the app sees
DCONF = "ca.desrt.dconf"
# The desktop's settings an app reads itself; each group is replaced at every start
DESKTOP = {
    "org.gnome.desktop.interface": "org/gnome/desktop/interface",
    "org.gnome.desktop.a11y": "org/gnome/desktop/a11y",
    "org.gnome.desktop.a11y.interface": "org/gnome/desktop/a11y/interface",
    "org.gnome.desktop.privacy": "org/gnome/desktop/privacy",
    "org.gnome.desktop.wm.preferences": "org/gnome/desktop/wm/preferences",
    "org.gnome.desktop.peripherals.mouse": "org/gnome/desktop/peripherals/mouse",
}
_SCHEMA = re.compile(r"<schema\b[^>]*>")
_ATTR = re.compile(r"\b(id|path)\s*=\s*[\"']([^\"']+)[\"']")

Groups = dict[str, dict[str, str]]  # path without the slashes at its ends -> key -> value as GVariant text


def own_schemas(app_id: str) -> dict[str, str]:
    """The app's own settings: schema -> path. {} for an app that keeps none in GSettings."""
    found = {}
    name = app_id.lower()
    with contextlib.suppress(OSError):
        for file in SCHEMAS.glob("*.gschema.xml"):
            if file.name.lower().removesuffix(".gschema.xml") != name and not file.name.lower().startswith(f"{name}."):
                continue
            for tag in _SCHEMA.findall(file.read_text(encoding="utf-8", errors="replace")):
                attrs = dict(_ATTR.findall(tag))
                if "id" in attrs and attrs.get("path", "").strip("/"):
                    found[attrs["id"]] = attrs["path"].strip("/")
    return found


def wanted(profile: BwrapProfile) -> bool:
    """Whether the sandbox gives the app a settings file. Not when its policy lets it talk to dconf."""
    return DCONF not in profile.dbus_talk and profile.home_mode != "tmpfs" and bool(own_schemas(profile.app_id))


def parse(text: str) -> Groups:
    groups: Groups = {}
    group: dict[str, str] | None = None
    for line in text.splitlines():
        if line.startswith("[") and line.rstrip().endswith("]"):
            group = groups.setdefault(line.strip()[1:-1].strip("/"), {})
        elif group is not None and "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            group[key.strip()] = value.strip()
    return groups


def render(groups: Groups) -> str:
    return "\n".join(
        f"[{name}]\n" + "".join(f"{k}={v}\n" for k, v in keys.items()) for name, keys in groups.items() if keys
    )


def _output(*argv: str) -> str:
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        return subprocess.run(argv, capture_output=True, text=True, timeout=5, check=False).stdout
    return ""


def current(schemas: dict[str, str]) -> Groups:
    """What the desktop has for these now: only what was changed (dconf), or everything (gsettings)."""
    paths = set(schemas.values())
    if dconf := shutil.which("dconf"):
        everything = parse(_output(dconf, "dump", "/"))
        return {g: keys for g, keys in everything.items() if any(g == p or g.startswith(f"{p}/") for p in paths)}
    if gsettings := shutil.which("gsettings"):
        groups: Groups = {}
        for schema, path in schemas.items():
            for line in _output(gsettings, "list-recursively", schema).splitlines():
                parts = line.split(" ", 2)
                if len(parts) == 3 and parts[0] == schema:
                    groups.setdefault(path, {})[parts[1]] = parts[2]
        return groups
    return {}


def keyfile(profile: BwrapProfile, sandbox_home: Path) -> Path:
    if profile.home_mode == "sandbox":
        return sandbox_home / FILE
    return STORE / re.sub(r"[^A-Za-z0-9_.-]", "_", profile.app_id) / FILE.name


def prepare(profile: BwrapProfile, sandbox_home: Path) -> Path | None:
    """The app's settings file, up to date, or None when it gets none."""
    if not wanted(profile):
        return None
    file = keyfile(profile, sandbox_home)
    try:
        old = file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        old = None
    groups = parse(old or "")
    if old is None:
        groups.update(current(own_schemas(profile.app_id)))
    for path in DESKTOP.values():
        groups.pop(path, None)
    groups.update(current(DESKTOP))
    _write(file, groups, old)
    return file


def _write(file: Path, groups: Groups, old: str | None) -> None:
    text = render(groups)
    if text == old:
        return
    file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = file.with_suffix(".blocker-tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(file)
