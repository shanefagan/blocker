"""Takes out of a text what says who somebody is, or what they have on their computer.

For what leaves the machine: `blockerctl report`. Paths go by what may stay: the folders every system
has, and the app the report is about. All other names become `*`, so a new kind of path is hidden
until somebody decides that it needn't be. No Qt.
"""

from __future__ import annotations

import ipaddress
import os
import pwd
import re
import socket
from collections.abc import Iterable
from pathlib import Path

from blocker import xdg_dirs

YOU, COMPUTER, ADDRESS, MAIL, ID = "<you>", "<computer>", "<address>", "<e-mail>", "<id>"

# Folders of the system that look the same everywhere. What isn't below one of these is somebody's own
SYSTEM = (
    "/app", "/bin", "/boot", "/dev", "/etc", "/gnu/store", "/lib", "/lib32", "/lib64", "/nix/store", "/opt",
    "/proc", "/run", "/sbin", "/sys", "/usr", "/var/cache", "/var/lib", "/var/log", "/var/run",
)  # fmt: skip
# ... except for these, whose files are named after networks, machines, disks, people or documents
OWN_NAMES = (
    "/boot/loader/entries", "/dev/disk", "/dev/input/by-id", "/dev/mapper", "/dev/serial", "/dev/shm", "/dev/v4l",  # noqa: S108  # nosec B108
    "/etc/NetworkManager/system-connections", "/etc/cups", "/etc/netctl", "/etc/openvpn", "/etc/ssl/private",
    "/etc/sudoers.d", "/etc/wireguard", "/run/NetworkManager", "/run/media", "/run/mount", "/usr/local",
    "/usr/share/applications", "/var/cache/cups", "/var/lib/AccountsService", "/var/lib/NetworkManager",
    "/var/lib/bluetooth", "/var/lib/docker", "/var/lib/flatpak", "/var/lib/iwd", "/var/lib/libvirt",
    "/var/lib/machines", "/var/lib/pacman", "/var/lib/samba", "/var/lib/systemd/coredump", "/var/lib/systemd/home",
    "/var/log/journal", "/var/log/samba", "/run/host", "/sys/fs/cgroup/user.slice",
)  # fmt: skip
_RUNTIME_OWN = {"app", "doc", "gvfs", "keybase", "kio-fuse"}  # in /run/user/1000
_PROCESS_OWN = {"cwd", "fd", "map_files", "root", "task"}  # in /proc/1234: what a program has open, and where it is

HIDDEN_DIRS = {
    ".Xauthority", ".aws", ".bash_history", ".bash_profile", ".bashrc", ".cache", ".config", ".cups", ".docker",
    ".fonts", ".gitconfig", ".gnupg", ".gtkrc-2.0", ".icons", ".kde4", ".kube", ".local", ".mozilla", ".netrc",
    ".pki", ".profile", ".ssh", ".steam", ".themes", ".thunderbird", ".var", ".wine", ".zprofile", ".zshrc",
}  # fmt: skip
# In ~/.config, ~/.cache and ~/.local/share: what desktops share between apps
SHARED = {
    "applications", "autostart", "baloo", "blocker", "dconf", "environment.d", "fcitx5", "flatpak", "fontconfig",
    "fonts", "gtk-2.0", "gtk-3.0", "gtk-4.0", "gvfs-metadata", "ibus", "icon-cache.kcache", "icons",
    "kdedefaults", "kdeglobals", "keyrings", "kwalletd", "kwinrc", "kxmlgui5", "mesa_shader_cache",
    "mesa_shader_cache_db", "mime", "mimeapps.list", "nvidia", "pipewire", "pulse", "qt5ct", "qt6ct",
    "QtProject.conf", "recently-used.xbel", "systemd", "themes", "thumbnails", "Trash", "Trolltech.conf",
    "user-dirs.dirs", "user-dirs.locale", "wireplumber", "xdg-desktop-portal",
}  # fmt: skip
_BASES = ((".config",), (".cache",), (".local", "share"), (".local", "state"), (".var", "app"))
_EXTENSIONS = {
    ".7z", ".appimage", ".avi", ".bak", ".blend", ".bmp", ".bz2", ".c", ".cache", ".cfg", ".conf", ".cpp", ".css",
    ".csv", ".db", ".deb", ".desktop", ".doc", ".docx", ".eml", ".epub", ".flac", ".gif", ".go", ".gz", ".h",
    ".heic", ".html", ".ics", ".ini", ".iso", ".java", ".jpeg", ".jpg", ".js", ".json", ".kdbx", ".kdenlive",
    ".key", ".kra", ".lock", ".log", ".lua", ".m4a", ".md", ".mkv", ".mov", ".mp3", ".mp4", ".odp", ".ods",
    ".odt", ".ogg", ".opus", ".otf", ".part", ".pdf", ".pem", ".php", ".png", ".ppt", ".pptx", ".ps1", ".py",
    ".qml", ".rar", ".rpm", ".rs", ".rtf", ".sh", ".so", ".sock", ".sqlite", ".sqlite-journal", ".sqlite-shm",
    ".sqlite-wal", ".srt", ".svg", ".tar", ".tex", ".tif", ".tiff", ".tmp", ".toml", ".torrent", ".ts", ".ttf",
    ".txt", ".vcf", ".wav", ".webm", ".webp", ".xcf", ".xls", ".xlsx", ".xml", ".xz", ".yaml", ".yml", ".zip",
    ".zst",
}  # fmt: skip
# Names that a person or a machine can have and that say nothing about either
_ANYBODY = {
    "admin", "alpine", "app", "apps", "arch", "archlinux", "build", "builder", "cachyos", "debian", "desktop",
    "endeavouros", "fedora", "gentoo", "guest", "home", "laptop", "linux", "linuxmint", "localdomain",
    "localhost", "manjaro", "mint", "nixos", "nobody", "none", "opensuse", "pc", "popos", "root", "suse",
    "system", "test", "tester", "ubuntu", "user", "vm", "void",
}  # fmt: skip

_VARIABLES = {"@{run}": "/run", "@{PROC}": "/proc", "@{sys}": "/sys", "@{etc_ro}": "/etc", "@{etc_rw}": "/etc"}
_START = r"(?:~|\$HOME|\$\{HOME\}|@\{\w+\})?/"
_PATH = re.compile(
    rf"(?P<q>['\"])(?P<quoted>{_START}(?:(?!(?P=q))[^\n])*)(?P=q)"
    rf"|(?:(?<![\w.~}}*>/-]){_START}|/(?:var/|usr/)?home/)[^\s:\"'<>]+"
)
_HOMES = re.compile(r"/(?:var/|usr/)?home/([^/]+)(?=/|$)|/root(?=/|$)")
_MAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL = re.compile(r"\b([a-z][a-z0-9+.-]{1,20})://[^\s\"'<>)]+", re.I)
_UUID = re.compile(r"\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b|\b[0-9a-f]{32,}\b", re.I)
_MAC = re.compile(r"\b(?:[0-9a-f]{2}[:-]){5,7}[0-9a-f]{2}\b", re.I)
_IPV4 = re.compile(r"(?<![\w.-])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w-]|\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])[0-9a-f]*:[0-9a-f:]*:[0-9a-f:.]*(?:%\w+)?(?:/\d{1,3})?(?![\w:])", re.I)


def _public_address(m: re.Match[str]) -> str:
    """Loopback and "any" are the same everywhere; every other address is somebody's."""
    text = m.group(0)
    try:
        net = ipaddress.ip_network(text.split("%", 1)[0], strict=False)
    except ValueError:
        return text  # a time, or a version
    return text if net.is_loopback or net.network_address.is_unspecified else ADDRESS


def people() -> dict[str, str]:
    """The names that would give away who this is: yours, other people's here, and the computer's."""
    out: dict[str, str] = {}
    uid = os.getuid()
    for user in pwd.getpwall():
        if user.pw_uid != uid and not 1000 <= user.pw_uid < 60000:
            continue
        mark = YOU if user.pw_uid == uid else "<user>"
        full = user.pw_gecos.split(",", 1)[0]
        for name in (user.pw_name, Path(user.pw_dir).name, full, *full.split()):
            out.setdefault(name, mark)
    for var in ("USER", "LOGNAME", "SUDO_USER"):
        out.setdefault(os.environ.get(var, ""), YOU)
    host = socket.gethostname()
    for name in (host, host.split(".", 1)[0]):
        out.setdefault(name, COMPUTER)
    return out


class Redactor:
    """`app` holds names of the app a report is about: its own folders may be called by name."""

    def __init__(
        self, app: Iterable[str] = (), *, names: dict[str, str] | None = None, home: Path | None = None
    ) -> None:
        self.home = home or Path.home()
        self._app = {a.lower() for a in app if len(a) > 1}
        names = people() if names is None else names
        self._names = {n.lower(): mark for n, mark in names.items() if len(n) > 1 and n.lower() not in _ANYBODY}
        # A short name can be a part of any word. A longer one is looked for in them too: io.github.yourname.App
        words = [
            re.escape(n) if len(n) > 4 else rf"(?<![^\W_]){re.escape(n)}(?![^\W_])"
            for n in sorted(self._names, key=len, reverse=True)
        ]
        self._who = re.compile("|".join(words), re.I)
        self._homes = sorted({str(self.home), os.path.realpath(self.home)}, key=len, reverse=True)
        self._roles = {}  # ~/Dokumente -> Documents
        for role in xdg_dirs.XDG_KEYS:
            folder = xdg_dirs.user_dir(role, self.home)
            if folder.is_relative_to(self.home) and folder != self.home:
                self._roles[folder.relative_to(self.home).parts] = role

    # -- paths ------------------------------------------------------------
    def path(self, path: str) -> str:
        """The path with every name replaced that isn't the same on other people's computers."""
        text = path.strip().strip("\"'")
        for name, folder in _VARIABLES.items():
            if text.startswith(name):
                text = folder + text[len(name) :]
        if text.startswith("/"):  # /usr/../home/you/x is no file of the system
            text = re.sub(r"^/var/run(?=/|$)", "/run", os.path.normpath(re.sub("^/+", "/", text)))
        whose, rest = self._below_home(text)
        if whose:
            return "/".join([whose, *self._in_home([p for p in rest.split("/") if p])])
        if not text.startswith("/"):
            return "*"
        parts = [p for p in text.split("/") if p]
        whole = "/" + "/".join(parts)
        if whole in SYSTEM or not parts:
            return whole
        for base in OWN_NAMES:
            if whole == base or whole.startswith(base + "/"):
                return self._starred(base, parts[len(base.split("/")) - 1 :])
        if not any(whole.startswith(base + "/") for base in SYSTEM):
            known = parts[0] in ("home", "media", "mnt", "root", "srv", "tmp", "var")
            return self._starred(f"/{parts[0]}" if known else "/*", parts[1:])
        if parts[:2] == ["run", "user"] and len(parts) > 3 and parts[3] in _RUNTIME_OWN:
            return self._starred("/" + "/".join(parts[:4]), parts[4:])
        if parts[0] == "proc" and len(parts) > 3 and parts[2] in _PROCESS_OWN:
            whole = self._starred("/" + "/".join(parts[:3]), parts[3:])
        return re.sub(r"^/proc/(\d+|@\{pid\})(?=/|$)", "/proc/<pid>", whole)

    def _below_home(self, text: str) -> tuple[str, str]:
        """("~" or another home's place, the rest of the path), or ("", "") for a path that isn't in one."""
        for home in (*self._homes, "$HOME", "${HOME}", "@{HOME}", "~"):
            if text == home or text.startswith(home + "/"):
                return "~", text[len(home) :]
        if not (m := _HOMES.match(text)):
            return "", ""
        whose = "/root" if m.group(1) is None else "~" if m.group(1) == self.home.name else "/home/*"
        return whose, text[m.end() :]

    @staticmethod
    def _starred(kept: str, names: list[str]) -> str:
        """`names` as stars; the last keeps its extension if it's a usual one."""
        if not names:
            return kept
        ext = Path(names[-1]).suffix.lower()
        last = "*" + (ext if ext in _EXTENSIONS else "")
        folders = ["**"] if len(names) > 3 else ["*"] * (len(names) - 1)
        return "/".join([kept, *folders, last] if last != "*" or folders != ["**"] else [kept, "**"])

    def _is_app(self, name: str) -> bool:
        stem = name.lower()
        return any(
            stem == a or re.fullmatch(re.escape(a) + r"(rc|\.conf|\.desktop|\.yaml|\.json|-data)", stem)
            for a in self._app
        )

    def _in_home(self, parts: list[str]) -> list[str]:
        for folder, role in self._roles.items():
            if tuple(parts[: len(folder)]) == folder:
                return self._starred(role, parts[len(folder) :]).split("/")
        for base in _BASES:
            if tuple(parts[: len(base)]) == base:
                rest = parts[len(base) :]
                if rest and (rest[0] in SHARED or self._is_app(rest[0])):
                    return self._starred("/".join([*base, rest[0]]), rest[1:]).split("/")
                return self._starred("/".join(base), rest).split("/")
        if parts and (parts[0] in HIDDEN_DIRS or (parts[0][0] == "." and self._is_app(parts[0][1:]))):
            return self._starred(parts[0], parts[1:]).split("/")
        return self._starred("", parts).split("/")[1:]

    # -- sentences --------------------------------------------------------
    def text(self, text: str) -> str:
        """The same for a sentence, such as an error message, wherever a path or a name is in it."""
        text = _URL.sub(lambda m: f"<{m.group(1).lower()} address>", text)
        out, at = [], 0
        while m := _PATH.search(text, at):
            if m["quoted"]:
                out += [text[at : m.start()], m["q"], self.path(m["quoted"]), m["q"]]
                at = m.end()
                continue
            found = m.group(0).rstrip(".,;)")
            shown, end = self.path(found), m.start() + len(found)
            if ("*" in shown or shown == "~") and not self._ends(found, text[end:]):
                line = text.find("\n", end)
                rest = text[end : line if line >= 0 else None]
                end += len(rest)
                shown += " ..." if rest.strip(" .,;)") else ""
            out += [text[at : m.start()], shown]
            at = end
        text = "".join(out) + text[at:]
        text = _MAIL.sub(MAIL, text)
        text = _UUID.sub(ID, text)
        text = _MAC.sub(ADDRESS, text)
        text = _IPV4.sub(_public_address, text)
        text = _IPV6.sub(_public_address, text)
        return self.names(text)

    @staticmethod
    def _ends(path: str, rest: str) -> bool:
        """Whether somebody's own path is over here. A name may go on after a space, a comma, anything."""
        if not rest.strip():
            return True
        return re.match(r":\d+(:|\s|$)", rest) is not None or (
            re.match(r":\s", rest) is not None and Path(path).suffix.lower() in _EXTENSIONS
        )

    def names(self, text: str) -> str:
        """Without the names of people and of this computer."""
        if self._names:
            text = self._who.sub(lambda m: self._names[m.group(0).lower()], text)
        return text
