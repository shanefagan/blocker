"""Write blocker/data/apps/*.yaml from what Flathub grants the same apps.

    python tools/flathub_recommend.py target/flathub.json          # rewrite the recommendations
    python tools/flathub_recommend.py --fetch target/flathub.json  # refresh the metadata first

The JSON maps a Flathub app ID to its metadata file (`flatpak remote-info --show-metadata`). This
is for native packages: it reads what the Flatpak needs and writes that down as a Blocker preset,
tighter where Blocker can be. Flatpaks themselves are not touched. What isn't carried over, and
why, is in DROPPED, SKIP and DEVICES below; read the diff before you commit a refresh.
"""

from __future__ import annotations

import configparser
import json
import subprocess
import sys
from pathlib import Path

import yaml

OUT = Path(__file__).resolve().parent.parent / "blocker" / "data" / "apps"
DEFAULT_TALK = [
    "org.freedesktop.portal.*",
    "org.freedesktop.Notifications",
    "org.kde.StatusNotifierWatcher",
    "org.freedesktop.ScreenSaver",
    "org.a11y.Bus",
]
# "Show in file manager" opens the desktop's own instead of one inside the sandbox
BASE_TALK = [*DEFAULT_TALK, "org.freedesktop.FileManager1"]
KDE_TALK = [*BASE_TALK, "com.canonical.AppMenu.Registrar", "org.kde.kconfig.notify", "org.kde.KGlobalSettings"]

# Names that lead out of the sandbox, or to things the app has no business with
DROPPED = {
    "org.freedesktop.Flatpak": "starts programs outside the sandbox",
    "org.gtk.vfs.*": "reads files and network shares on the app's behalf",
    "org.kde.kpasswdserver": "hands out stored network passwords",
    "org.kde.kglobalaccel": "can trigger other apps' shortcuts",
    "org.gnome.OnlineAccounts": "hands out account tokens",
    "org.gnome.ControlCenter": "opens system settings",
    "org.gnome.Settings": "opens system settings",
}
# Not recommended: the Flatpak needs something Blocker's sandbox doesn't have, or shouldn't
_WEB = "brings its own sandbox for web pages, which can't start inside this one"
SKIP = {
    **dict.fromkeys(
        (
            "org.mozilla.firefox", "org.mozilla.Thunderbird", "org.gnome.Epiphany", "org.gnome.Evolution",
            "org.gnome.Geary", "org.kde.falkon", "org.kde.kontact", "org.kde.digikam", "org.kde.marble",
            "org.kde.neochat", "org.kde.tokodon", "com.calibre_ebook.calibre", "org.signal.Signal",
            "com.discordapp.Discord",
        ),
        _WEB,
    ),
    "com.valvesoftware.Steam": "starts its own containers",
    "org.gnome.Builder": "builds and starts Flatpaks",
    "org.gnome.Boxes": "needs KVM and libvirt",
    "org.kde.isoimagewriter": "writes to disks as root",
    "org.gnome.baobab": "has to see the whole disk",
    "org.kde.filelight": "has to see the whole disk",
    "org.gnome.Contacts": "needs the address book service",
    "org.gnome.Calendar": "needs the calendar service",
    "org.keepassxc.KeePassXC": "talks to browsers and the SSH agent",
}  # fmt: skip
# "devices=all" is every device; these are the apps that need more than the GPU, and what
DEVICES = {
    "com.obsproject.Studio": ("camera",),
    "org.gnome.Cheese": ("camera",),
    "org.kde.kamoso": ("camera",),
    "org.gnome.SimpleScan": ("usb",),
    "org.kde.skanpage": ("usb",),
    "org.gnome.Shotwell": ("usb",),
    "org.kde.kstars": ("usb", "camera"),
}
# Desktop IDs and programs the distribution packages use, where they differ from the Flatpak's
ALSO = {
    "org.gimp.GIMP": ["gimp"],
    "io.mpv.Mpv": ["mpv"],
    "org.videolan.VLC": ["vlc"],
    "org.blender.Blender": ["blender"],
    "org.audacityteam.Audacity": ["audacity"],
    "org.libreoffice.LibreOffice": [
        *(f"libreoffice-{x}" for x in ("startcenter", "writer", "calc", "impress", "draw", "base", "math")),
        "soffice",
    ],
    "org.telegram.desktop": ["telegram-desktop"],
    "com.transmissionbt.Transmission": ["transmission-gtk"],
    "org.openscad.OpenSCAD": ["openscad"],
    "org.freecad.FreeCAD": ["org.freecadweb.FreeCAD"],
    "org.localsend.localsend_app": ["localsend"],
    "org.gnome.Rhythmbox3": ["org.gnome.Rhythmbox"],
}
FOLDERS = {
    "xdg-download": "downloads",
    "xdg-documents": "documents",
    "xdg-pictures": "pictures",
    "xdg-music": "music",
    "xdg-videos": "videos",
    "xdg-desktop": "desktop",
}
MOUNTS = ("/media", "/run/media", "/mnt")
LIBRARIES = ("xdg-music", "xdg-download")  # folders that people keep on another drive as well


def base_presets() -> dict[str, dict]:
    strict = {
        "for": [],
        "description": "What every recommended sandbox starts from",
        "permissions": {
            "network": "block",
            "display": {"wayland": "allow"},
            "audio": "block",
            "camera": "block",
            "gpu": "allow",
            "usb": "block",
            "system-bus": "block",
            "files": {
                "home": "sandbox",
                **dict.fromkeys(FOLDERS.values(), "hidden"),
                "keys": "hidden",
                "private": "own",
                "drives": "hidden",
                "startup": "read-only",
            },
            "session-bus": {"mode": "filtered", "talk": BASE_TALK},
            "isolation": {"processes": "hidden", "groups": "drop", "secrets": "remove", "syscalls": "block"},
        },
        "launcher": {"isolate-ipc": True, "isolate-uts": True, "landlock": True},
    }
    return {
        "recommended-base": strict,
        "recommended-kde": {
            "for": [],
            "description": "The recommended base with the names KDE apps use for the global menu and settings changes",
            "extends": "recommended-base",
            "permissions": {"session-bus": {"talk": KDE_TALK}},
        },
    }


def parse(text: str) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str
    cp.read_string(text)
    return cp


def _list(cp: configparser.ConfigParser, key: str) -> list[str]:
    return [x for x in cp.get("Context", key, fallback="").split(";") if x and not x.startswith("!")]


def _files(entries: list[str]) -> dict:
    """The relaxed level: what Flathub grants, and the other drives for apps that work with files.

    A library or a project on a second disk is the usual reason a sandboxed app "doesn't work", and
    `private: own` keeps the hidden folders on it, and game libraries, out of reach."""
    split = [(p, "ro" if mode == "ro" else "rw") for p, _, mode in (e.partition(":") for e in entries)]
    out: dict = {}
    whole = [mode for path, mode in split if path in ("host", "home")]
    elsewhere = []
    if whole:
        best = "rw" if "rw" in whole else "ro"
        out["home"] = "allow" if best == "rw" else "read-only"
        out.update(dict.fromkeys(FOLDERS.values(), best))
    for path, mode in split:
        if path in FOLDERS:
            out[FOLDERS[path]] = mode
        elif path in MOUNTS or path in ("host", "home"):
            elsewhere.append(mode)
        if path in LIBRARIES:
            elsewhere.append(mode)
    if elsewhere:
        out["drives"] = "rw" if "rw" in elsewhere else "ro"
    return out


def _names(cp: configparser.ConfigParser, policy: str) -> list[str]:
    if not cp.has_section("Session Bus Policy"):
        return []
    return [n for n, p in cp["Session Bus Policy"].items() if p == policy and n not in DROPPED]


def recommend(app_id: str, text: str) -> dict:
    cp = parse(text)
    command = cp.get("Application", "command", fallback="")
    sockets, shared, devices = _list(cp, "sockets"), _list(cp, "shared"), _list(cp, "devices")
    kde = app_id.startswith("org.kde.")
    perms: dict = {}
    if "network" in shared:
        perms["network"] = "allow"
    if "x11" in sockets and "wayland" not in sockets:  # X11 lets an app read every key press
        perms["display"] = {"x11": "allow"}
    audio = "pulseaudio" in sockets or any(f.startswith("xdg-run/pipewire-0") for f in _list(cp, "filesystems"))
    if audio:
        perms["audio"] = "allow"
    if not {"dri", "all"} & set(devices):
        perms["gpu"] = "block"
    perms.update(dict.fromkeys(DEVICES.get(app_id, ()), "allow"))
    if files := _files(_list(cp, "filesystems")):
        perms["files"] = files
    bus: dict = {}
    base = KDE_TALK if kde else BASE_TALK
    if more := sorted(set(_names(cp, "talk")) - set(base)):
        bus["talk"] = [*base, *more]
    # Flatpak lets an app own its ID and media controls under it; distribution packages use the
    # program's name for those
    own = {f"{app_id}.*", *_names(cp, "own")}
    if audio:
        own |= {f"org.mpris.MediaPlayer2.{n}.*" for n in (app_id, command) if n and "wrapper" not in n}
    bus["own"] = sorted(own)
    perms["session-bus"] = bus
    fresh = files.get("home") is None
    where = "its own home, so it starts with fresh settings" if fresh else "your files, not other apps' hidden folders"
    net = "Network" if "network" in shared else "No network"
    doc = {
        "blocker": 1,
        "for": [app_id, *ALSO.get(app_id, [])],
        "description": f"{net}, {where}",
        "extends": "recommended-kde" if kde else "recommended-base",
        "permissions": perms,
    }
    if (
        command
        and "." not in command
        and "wrapper" not in command
        and command.lower() not in map(str.lower, doc["for"])
    ):
        doc["for"].append(command)
    return doc


def write(name: str, doc: dict) -> None:
    origin = f"Based on https://flathub.org/apps/{name}. " if doc["for"] else ""
    text = yaml.safe_dump(doc, sort_keys=False, default_flow_style=None, width=110)
    (OUT / f"{name}.yaml").write_text(f"# {origin}Written by tools/flathub_recommend.py\n{text}", encoding="utf-8")


def main() -> int:
    args = [a for a in sys.argv[1:] if a != "--fetch"]
    source = Path(args[0])
    data = json.loads(source.read_text(encoding="utf-8"))
    if "--fetch" in sys.argv:
        for app_id in data:
            cmd = ["flatpak", "remote-info", "--show-metadata", "flathub", app_id]
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            data[app_id] = res.stdout if res.returncode == 0 else data[app_id]
        source.write_text(json.dumps(data, indent=1), encoding="utf-8")
    OUT.mkdir(parents=True, exist_ok=True)
    docs = base_presets() | {a: recommend(a, t) for a, t in sorted(data.items()) if t and a not in SKIP}
    for name, doc in docs.items():
        write(name, doc)
    for old in OUT.glob("*.yaml"):
        if old.stem not in docs:
            print(f"no longer recommended, remove it: {old}")
    print(f"{len(docs) - len(base_presets())} recommendations, {len(SKIP)} apps left out")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
