"""What an app needs, read from what its package contains: a sandbox made for it.

Flathub says what well-known apps need. For any other app, its own files tell most of it: the libraries it is
linked to, the functions it calls, the modules a Python program imports, and what its menu entry says about
files. Nothing is started, and nothing is taken for granted: what no file points to stays blocked, each
permission has its reason, and where the files can't tell, there is no sandbox to offer.

The package is read and not its source code, because the package is what runs. No Qt.
"""

from __future__ import annotations

import ast
import contextlib
import mmap
import os
import re
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import PurePath

from blocker.i18n import N_
from blocker.models import DesktopApp

MAX_FILE = 256 << 20
MAX_ALL = 768 << 20
MAX_MODULES = 2000

# What a library, a function, a Rust crate or a Python module says about a program. The first match for a
# need is its reason, so the clearest ones come first.
_LIBS = {
    "network": (
        "curl curl-gnutls soup-2.4 soup-3.0 nghttp2 microhttpd websockets torrent-rasterbar torrent ssh ssh2 zmq "
        "miniupnpc natpmp avahi-client vncclient freerdp-client3 freerdp-client2 neon paho-mqtt3c mosquitto "
        "Qt6WebSockets Qt5WebSockets SDL2_net SDL3_net sfml-network srt rtmp KSaneCore6 KSaneCore KF5Sane "
        "KTorrent6 KF6Torrent KF5Torrent "
        "telepathy-glib gupnp-1.2 gupnp-1.6 geocode-glib-2 rest-1.0 oauth sane"
    ),
    "audio": (
        "pulse pulse-simple pulse-mainloop-glib asound pipewire-0.3 jack openal sndio portaudio ao rtaudio rtmidi "
        "canberra canberra-gtk3 mpv vlc vlccore phonon4qt6 phonon4qt5 sfml-audio SDL2_mixer SDL3_mixer "
        "Qt6Multimedia Qt5Multimedia Qt6TextToSpeech gstplayer-1.0 gstplay-1.0 gstaudio-1.0 gstpbutils-1.0 "
        "clutter-gst-3.0 mlt-7 mlt++-7 sidplay fluidsynth gsound"
    ),
    "camera": "v4l2 v4lconvert camera uvc cheese cheese-gtk aperture-0",
    "usb": "usb-1.0 gphoto2 gphoto2_port mtp sane KSaneCore6 KSaneCore KF5Sane hidapi-libusb indiclient",
    "x11-only": "X11 xcb Xt Xaw7 Xm fltk tk8.6 tk9.0",
    "wayland": "wayland-client gtk-3 gtk-4 Qt5Gui Qt6Gui SDL2-2.0 SDL3 adwaita-1 handy-1 glfw",
    "gamepad": "SDL2-2.0 SDL3 evdev manette-0.2 SDL-1.2",
    "own-sandbox": "cef WebKit2GTK-6.0 webkitgtk-6.0 webkit2gtk-4.1 webkit2gtk-4.0 Qt6WebEngineCore Qt5WebEngineCore",
    "containers": "virt virt-glib-1.0 podman flatpak",
    "capture": "pcap",
    "streams": "avformat gstreamer-1.0 mpv vlc vlccore",
}
_SYMBOLS = {
    "network": (
        rb"getaddrinfo|gethostbyname|QNetworkAccessManagerC[12]|QTcpSocketC[12]|QSslSocketC[12]|QTcpServerC[12]|"
        rb"QUdpSocketC[12]|QWebSocketC[12]|g_socket_client_connect\w*|soup_session_new\w*|net/http\.\(\*Client\)"
    ),
    "audio": (
        rb"QMediaPlayerC[12]|QAudioSinkC[12]|QSoundEffectC[12]|snd_pcm_open|pa_simple_new|gst_element_factory_make"
    ),
    "camera": (
        rb"QCameraC[12]|QMediaCaptureSessionC[12]|v4l2_open|v4l2src|wrappercamerabinsrc|"
        rb"org\.freedesktop\.portal\.Camera|/dev/video\d?"
    ),
    "passwords": rb"org\.freedesktop\.secrets|secret_password_store\w*|org\.kde\.kwalletd\d?",
    "media-keys": rb"org\.mpris\.MediaPlayer2",
    "saves": rb"g_get_user_special_dir|XDG_(?:DOWNLOAD|DOCUMENTS|PICTURES|MUSIC|VIDEOS)_DIR",
    "services": rb"org\.freedesktop\.systemd1|systemctl\0|pkexec\0|/run/docker\.sock|flatpak-spawn",
    "java": rb"JNI_CreateJavaVM",
}
_CRATES = {
    "network": (
        "reqwest hyper hyper-util ureq rustls native-tls tungstenite tokio-tungstenite quinn isahc attohttpc libp2p "
        "russh ssh2 lettre"
    ),
    "audio": "cpal rodio kira libpulse-binding pipewire alsa symphonia",
    "camera": "nokhwa v4l",
    "usb": "rusb nusb hidapi serialport",
    "gamepad": "gilrs",
    "wayland": "winit wayland-client smithay-client-toolkit iced_winit eframe",
    "passwords": "keyring secret-service oo7",
}
_MODULES = {
    "network": (
        "requests httpx aiohttp urllib.request http.client http.server websockets websocket paramiko smtplib imaplib "
        "ftplib socketserver twisted tornado flask fastapi yt_dlp PySide6.QtNetwork PyQt6.QtNetwork "
        "PySide6.QtWebSockets PyQt6.QtWebSockets PyQt5.QtNetwork gi.repository.Soup openai anthropic grpc zeroconf"
    ),
    "audio": (
        "sounddevice pyaudio pulsectl rtmidi mido simpleaudio pygame alsaaudio soundcard jack vlc mpv "
        "PySide6.QtMultimedia PyQt6.QtMultimedia PyQt5.QtMultimedia gi.repository.Gst gi.repository.GstPlayer"
    ),
    "camera": "cv2 v4l2 picamera2",
    "usb": "usb hid serial pyudev",
    "gamepad": "evdev pygame",
    "x11-only": "tkinter Xlib",
    "wayland": "PySide6 PyQt6 PyQt5 gi pygame",
    "passwords": "keyring secretstorage gi.repository.Secret",
    "own-sandbox": "PySide6.QtWebEngineWidgets PySide6.QtWebEngineCore PyQt6.QtWebEngineWidgets gi.repository.WebKit",
    "containers": "docker podman libvirt",
    "capture": "scapy pcap",
}

# Apps whose work is other programs or the system. A sandbox would only be in their way.
_OTHERS_WORK = {
    "TerminalEmulator": N_("It runs your other programs."),
    "FileManager": N_("It works with all of your files, for other programs too."),
    "PackageManager": N_("It installs software."),
    "IDE": N_("It runs compilers and other tools of yours."),
    "Settings": N_("It changes how your desktop works."),
    "DesktopSettings": N_("It changes how your desktop works."),
    "HardwareSettings": N_("It changes how your desktop works."),
    "Monitor": N_("It watches your other programs."),
    "Filesystem": N_("It works with disks."),
    "Emulator": N_("It runs other programs."),
    "System": N_("It works on the system itself."),
}
_CATEGORIES = {
    "network": {"Network", "InstantMessaging", "Chat", "Email", "P2P", "FileTransfer", "RemoteAccess", "News"},
    "audio": {"AudioVideo", "Audio", "Video", "Music", "Player", "Recorder", "Telephony", "VideoConference"},
}
_AGAINST = {
    "own-sandbox": N_("It shows web pages, in a sandbox of its own that can't start inside another one."),
    "containers": N_("It starts containers or virtual machines."),
    "capture": N_("It reads the network's traffic, which takes rights that a sandbox doesn't give."),
    "services": N_("It starts and stops services, or does things as root."),
}
TERMINAL = N_("It runs in a terminal, and most starts there don't go through its menu entry.")
UNREADABLE = N_("Its files don't tell what it needs: Blocker can read compiled programs and Python.")
FOREIGN = N_("It isn't in a package of its own.")

_KINDS = {"image/": "pictures", "audio/": "music", "video/": "videos"}


@dataclass
class Needs:
    """What was found, with the reason for each."""

    found: dict[str, str] = field(default_factory=dict)
    against: str = ""  # why there is no sandbox to offer, a message for tr()
    package: str = ""
    version: str = ""
    opens_files: bool = False
    folders: tuple[str, ...] = ()  # the kinds of files its menu entry names, as policy keys
    names: tuple[str, ...] = ()  # the names it takes on the session bus

    def has(self, need: str) -> bool:
        return need in self.found


# ---------------------------------------------------------------------------
# Reading files
# ---------------------------------------------------------------------------
def _alternatives(table: dict[str, str]) -> bytes:
    names = {n for words in table.values() for n in words.split()}
    return b"|".join(re.escape(n.encode()) for n in sorted(names, key=len, reverse=True))


def _by_name(table: dict[str, str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for need, words in table.items():
        for word in words.split():
            out.setdefault(word, []).append(need)
    return out


_LIB_NEEDS, _CRATE_NEEDS, _MODULE_NEEDS = _by_name(_LIBS), _by_name(_CRATES), _by_name(_MODULES)
_LIB_RE = re.compile(rb"(?<![\w.+-])lib(" + rb"[\w.+-]{1,60}?" + rb")\.so(?:\.\d+)*(?=\0)")
_CRATE_RE = re.compile(rb"/(" + _alternatives(_CRATES) + rb")-\d+\.\d+[\w.+-]*/")
_SYMBOL_RE = re.compile(b"|".join(b"(?P<%s>%s)" % (k.replace("-", "_").encode(), v) for k, v in _SYMBOLS.items()))


class _Reader:
    def __init__(self, paths: Iterable[str], root: str = "") -> None:
        self.root = root  # for a package that isn't installed
        self.paths = {p for p in paths if p.startswith("/")}
        self.libraries = {name: p for p in self.paths if ".so" in (name := PurePath(p).name)}
        self.found: dict[str, str] = {}
        self.left = MAX_ALL

    def note(self, need: str, reason: str) -> None:
        self.found.setdefault(need, reason)

    def data(self, path: str) -> bytes | mmap.mmap | None:
        with contextlib.suppress(OSError, ValueError), open(self.root + path, "rb") as fh:  # noqa: PTH123
            size = os.fstat(fh.fileno()).st_size
            if 0 < size <= min(MAX_FILE, self.left):
                self.left -= size
                return mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        return None

    # -- compiled programs ------------------------------------------------------------------------------
    def compiled(self, start: list[str]) -> int:
        """Reads programs and the libraries of the same package they use. Returns how many were read."""
        queue, seen, read = deque(start), set(), 0
        programs = set(start) - set(self.libraries.values())
        while queue:
            path = queue.popleft()
            if path in seen:
                continue
            seen.add(path)
            data = self.data(path)
            if data is None or data[:4] != b"\x7fELF":
                continue
            read += 1
            for match in _LIB_RE.finditer(data):
                name = match[1].decode("ascii", "replace")
                for need in _LIB_NEEDS.get(name, ()):
                    self.note(need, f"lib{name}")
                whole = match[0].decode("ascii", "replace")
                if whole in self.libraries:
                    queue.append(self.libraries[whole])
            rust = data.find(b"RUST_BACKTRACE") >= 0
            for match in _CRATE_RE.finditer(data):
                name = match[1].decode()
                for need in _CRATE_NEEDS[name]:
                    self.note(need, name)
            for match in _SYMBOL_RE.finditer(data):
                if rust and match[0] == b"getaddrinfo":
                    continue  # Rust's own library has it; the crates say more
                if match.lastgroup == "services" and path not in programs:
                    continue  # a plug-in that few people use
                if match.lastgroup:
                    self.note(match.lastgroup.replace("_", "-"), _plain(match[0]))
        return read

    # -- Python -----------------------------------------------------------------------------------------
    def python(self, script: str) -> int:
        """Follows the imports of a program through the modules of its own package."""
        modules = {}
        for path in self.paths:
            if path.endswith(".py"):
                parts = path[:-3].split("/")
                # any folder may be on its path: site-packages, or one of its own
                for at in range(2, len(parts)):
                    name = ".".join(parts[at:])
                    modules.setdefault(name.removesuffix(".__init__"), path)
        queue, seen, read = deque([(script, "")]), set(), 0
        while queue and read < MAX_MODULES:
            path, package = queue.popleft()
            if path in seen:
                continue
            seen.add(path)
            data = self.data(path)
            if data is None:
                continue
            try:
                tree = ast.parse(bytes(data))
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                continue
            read += 1
            for name in _imports(tree, package):
                if (found := modules.get(name)) is None:
                    self._module(name)
                    continue
                inside = name if found.endswith("/__init__.py") else name.rpartition(".")[0]
                queue.append((found, inside))
            for text in _texts(tree):
                for match in _SYMBOL_RE.finditer(text.encode("utf-8", "replace") + b"\0"):
                    if match.lastgroup in ("services", "passwords", "media_keys", "camera"):
                        self.note(match.lastgroup.replace("_", "-"), _plain(match[0]))
        return read

    def _module(self, name: str) -> None:
        parts = name.split(".")
        for end in range(len(parts), 0, -1):
            known = ".".join(parts[:end])
            for need in _MODULE_NEEDS.get(known, ()):
                self.note(need, known)


def _plain(symbol: bytes) -> str:
    text = symbol.rstrip(b"\0").decode("utf-8", "replace")
    return re.sub(r"C[12]$", "", text)


def _imports(tree: ast.AST, package: str) -> Iterable[str]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parts = package.split(".")
                base = ".".join([*parts[: len(parts) - node.level + 1], *([base] if base else [])])
            yield base
            for alias in node.names:
                yield f"{base}.{alias.name}"


def _texts(tree: ast.AST) -> Iterable[str]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) < 4096:
            yield node.value


# ---------------------------------------------------------------------------
# One app
# ---------------------------------------------------------------------------
_BROWSER_FILES = ("chrome-sandbox", "chrome_100_percent.pak", "app.asar", "electron.asar", "libcef.so")
_LIB_DIRS = re.compile(r"/(usr/)?lib(32|64|exec)?(/[a-z0-9_]+-linux-gnu)?/[^/]+")


def _starts(app: DesktopApp, reader: _Reader) -> list[str]:
    """The app's own program, and whatever a start script in its package hands over to."""
    words = [w.strip("\"'") for w in app.exec_line.split()]
    # (a menu entry can name an interpreter first: `python3 /usr/share/app/main.py`)
    first = [w for w in words if w in reader.paths] or [app.binary_path]
    real = os.path.realpath(first[0]) if not reader.root else first[0]
    out = [real if real in reader.paths else first[0]]
    for _ in range(3):
        data = reader.data(out[-1])
        if data is None or data[:2] != b"#!" or b"python" in data[:80].split(b"\n")[0]:
            break
        text = bytes(data[: 64 << 10]).decode("utf-8", "replace")
        if tool := re.search(r"(?<![\w-])(pkexec|sudo|systemctl)\s", re.sub(r"(?m)^\s*#.*", "", text)):
            reader.note("services", tool[1])
        if re.search(r"(^|[\s/\"'])electron\d*\b", text):
            reader.note("own-sandbox", "Electron")
        named = [w for w in re.findall(r"/[\w./+-]+", text) if w in reader.paths and w not in out]
        if not named:
            break
        out.append(named[-1])
    return out


def _plugins(app: DesktopApp, package: str, reader: _Reader) -> list[str]:
    """Libraries in a folder with the app's name are loaded by it, though nothing is linked to them."""
    mine = {n.lower() for n in (app.binary_name, package, app.app_id) if n}
    out = []
    for path in reader.libraries.values():
        folders = [part.lower() for part in path.split("/")[1:-1]]
        if any(f in mine or f.rpartition("-")[0] in mine for f in folders):  # vlc, obs-plugins
            out.append(path)
    return sorted(out)


def _folders(app: DesktopApp) -> tuple[bool, tuple[str, ...]]:
    """Whether it opens files of yours, and which kinds its menu entry names."""
    types = [t for t in app.mime_types if not t.startswith(("x-scheme-handler/", "inode/"))]
    opens = bool(types) and any(code in app.exec_line for code in ("%f", "%F", "%u", "%U"))
    kinds = {folder for t in types for start, folder in _KINDS.items() if t.startswith(start)}
    return opens, tuple(sorted(kinds))


def read(app: DesktopApp, files: Iterable[str], package: str = "", version: str = "", *, root: str = "") -> Needs:
    """What the files of its package say about an app."""
    needs = Needs(package=package, version=version)
    needs.opens_files, needs.folders = _folders(app)
    for category, why in _OTHERS_WORK.items():
        if category in app.categories:
            needs.against = why
            return needs
    if app.terminal:
        needs.against = TERMINAL
        return needs
    reader = _Reader(files, root)
    if browser := next((p for p in reader.paths if p.endswith(_BROWSER_FILES)), ""):
        reader.note("own-sandbox", PurePath(browser).name)
    read_any = 0
    if "own-sandbox" not in reader.found:
        starts = _starts(app, reader)
        data = reader.data(starts[-1])
        if data is not None and data[:4] == b"\x7fELF":
            read_any = reader.compiled([starts[-1], *_plugins(app, package, reader)])
        elif data is not None and b"python" in bytes(data[:80]).split(b"\n")[0]:
            read_any = reader.python(starts[-1])
            reader.compiled(_plugins(app, package, reader))
    needs.found = reader.found
    for problem, why in _AGAINST.items():
        if problem in needs.found:
            needs.against = why
            return needs
    if not read_any or "java" in needs.found or any(p.endswith((".jar", ".dll")) for p in reader.paths):
        needs.against = UNREADABLE
    for need, names in _CATEGORIES.items():
        if names & set(app.categories):
            needs.found.setdefault(need, "its menu entry")
    if needs.has("streams") and re.search(r"%[uU]", app.exec_line) and {"Player", "TV"} & set(app.categories):
        needs.found.setdefault("network", needs.found["streams"])
    if re.search(r"GDK_BACKEND=x11|QT_QPA_PLATFORM=xcb", app.exec_line):
        needs.found.pop("wayland", None)
        needs.found.setdefault("x11-only", "x11")
    own = {f"{app.app_id}.*"} if app.app_id.count(".") >= 2 else set()
    if "media-keys" in needs.found:
        own |= {f"org.mpris.MediaPlayer2.{n}.*" for n in (app.app_id, app.binary_name) if n}
    needs.names = tuple(sorted(own))
    return needs


# ---------------------------------------------------------------------------
# The sandbox that follows from it
# ---------------------------------------------------------------------------
def policy_of(app: DesktopApp, needs: Needs) -> dict:
    """A recommendation in the words of a policy file."""
    perms: dict = {}
    for need in ("network", "audio", "camera", "usb"):
        if needs.has(need):
            perms[need] = "allow"
    if needs.has("x11-only") and not needs.has("wayland"):
        perms["display"] = {"x11": "allow"}
    if needs.opens_files:
        folders = ("downloads", "documents", "pictures", "music", "videos", "desktop")
        perms["files"] = {"home": "allow", **dict.fromkeys(folders, "rw"), "drives": "rw"}
    elif needs.has("saves"):  # without asking where, so not through the portal
        folders = ("pictures", "videos") if needs.has("camera") else ("downloads", "documents", "pictures")
        perms["files"] = dict.fromkeys(folders, "rw")
    if needs.names:
        perms["session-bus"] = {"own": list(needs.names)}
    kde = app.app_id.startswith("org.kde.") or "KDE" in app.categories
    named = [app.app_id]
    if app.binary_name and app.binary_name.lower() != app.app_id.lower():
        named.append(app.binary_name)
    return {
        "blocker": 1,
        "for": named,
        "extends": "recommended-kde" if kde else "recommended-base",
        "permissions": perms,
    }
