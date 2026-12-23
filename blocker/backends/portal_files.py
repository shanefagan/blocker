"""Files you pick or double-click, handed to a sandbox one at a time.

A sandboxed app doesn't see your folders, but it still has to open the file you chose. Flatpak
solved this with portals, and Blocker uses the same machinery for native apps:

- xdg-desktop-portal decides who is asking from a `/.flatpak-info` file in the root folder of the
  process on the other end of the bus. For a filtered bus that process is xdg-dbus-proxy, so only
  the proxy gets the file. The app never sees one and doesn't think it is a Flatpak.
- The document portal then shows each app only the files granted to it, under doc/by-app/<id>;
  Blocker mounts that folder as the sandbox's own document folder. A file you pick in the file
  chooser appears there.
- A file on the command line (a double click in the file manager) that the sandbox can't see is
  granted the same way, and the app gets its document path instead.

Without this a portal takes a sandboxed app for an ordinary one, which gets fewer questions asked
and file paths it can't open.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import shutil
from pathlib import Path
from urllib.parse import unquote, urlsplit

from blocker.models import BwrapProfile

_APP_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+\.[A-Za-z_][A-Za-z0-9_-]*$")
_SYSTEM_DIRS = ("/proc/", "/sys/", "/dev/", "/usr/", "/opt/", "/etc/", "/bin/", "/lib/", "/lib64/", "/sbin/")
# AddFull flags: reuse the same document for the same file; allow a folder
_REUSE, _DIRECTORY = 1, 8


def portal_app_id(app_id: str) -> str:
    """The ID portals know the app by: its own when it is a reverse-DNS name, else one made from it."""
    if len(app_id) <= 200 and _APP_ID_RE.match(app_id):
        return app_id
    safe = re.sub(r"[^A-Za-z0-9_]", "_", app_id)[:100] or "app"
    return f"org.blocker.native.{'_' if safe[0].isdigit() else ''}{safe}"


def runtime_dir() -> Path:
    return Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}")


def documents_dir(app_id: str) -> Path | None:
    """The document portal's folder for this app (None when the portal isn't mounted)."""
    folder = runtime_dir() / "doc" / "by-app" / portal_app_id(app_id)
    return folder if folder.is_dir() else None


def start_documents() -> None:
    """Start the document portal and wait until its folder is there. The desktop starts it when an app
    first asks, and the first app of a session may well be a sandboxed one that starts at login."""
    from jeepney import DBusAddress, new_method_call
    from jeepney.io.blocking import open_dbus_connection

    name = "org.freedesktop.portal.Documents"
    portal = DBusAddress("/org/freedesktop/portal/documents", bus_name=name, interface=name)
    with contextlib.suppress(Exception), open_dbus_connection(bus="SESSION") as conn:  # no portal, or a slow one
        conn.send_and_get_reply(new_method_call(portal, "GetMountPoint"), timeout=5)


def flatpak_info(profile: BwrapProfile, instance: str) -> str:
    net = "shared=network;\n" if profile.share_net else ""
    return (
        f"[Application]\nname={portal_app_id(profile.app_id)}\nruntime=runtime/org.blocker.Native/x86_64/1\n\n"
        f"[Instance]\ninstance-id={instance}\n\n[Context]\n{net}"
    )


class PortalIdentity:
    """What makes portals recognise one launch: the proxy's info file and its instance folder."""

    def __init__(self, profile: BwrapProfile) -> None:
        self.instance = f"blocker-{secrets.token_hex(6)}"
        self.dir = runtime_dir() / ".flatpak" / self.instance
        self.info_fd = os.memfd_create("blocker-portal-info", 0)
        os.write(self.info_fd, flatpak_info(profile, self.instance).encode())
        os.lseek(self.info_fd, 0, os.SEEK_SET)

    def proxy_prefix(self, bus: str | None = None) -> list[str]:
        """bwrap arguments that run xdg-dbus-proxy with the info file in its root folder."""
        argv = [shutil.which("bwrap") or "bwrap", "--ro-bind", "/usr", "/usr"]
        for link in ("/bin", "/sbin", "/lib", "/lib64"):
            p = Path(link)
            if p.is_symlink():
                argv += ["--symlink", str(p.readlink()), link]
            elif p.is_dir():
                argv += ["--ro-bind", link, link]
        run = str(runtime_dir())
        argv += ["--ro-bind-try", "/etc", "/etc", "--proc", "/proc", "--dev", "/dev", "--bind", run, run]
        if bus and not bus.startswith(f"{run}/"):  # a session bus somewhere else, such as /tmp
            argv += ["--bind-try", bus, bus]
        return [*argv, "--ro-bind-data", str(self.info_fd), "/.flatpak-info", "--die-with-parent", "--"]

    def started(self, pid: int) -> None:
        """Portals look the instance up by ID to find its process."""
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        (self.dir / "bwrapinfo.json").write_text(json.dumps({"child-pid": pid}), encoding="utf-8")

    def close(self) -> None:
        with contextlib.suppress(OSError):
            os.close(self.info_fd)
        shutil.rmtree(self.dir, ignore_errors=True)


def _local_path(arg: str) -> Path | None:
    """The absolute local file a launch argument names, or None (an option, a web address, nothing there)."""
    if arg.startswith("file://"):
        parts = urlsplit(arg)
        if parts.netloc not in ("", "localhost"):
            return None
        p = Path(unquote(parts.path))
    elif arg.startswith("-") or "://" in arg:
        return None
    else:
        p = Path(arg)
        if not p.is_absolute():
            p = Path.cwd() / p
    try:
        return p if p.exists() else None
    except (OSError, ValueError):  # not a file name at all: too long, or with a zero byte in it
        return None


def visible_in_sandbox(path: Path, profile: BwrapProfile, hidden: list[Path] | None = None) -> bool:
    """The sandbox shows this path already, so the app can open it as it is. `hidden`: what it hides in
    a real home, for callers that ask often (it takes a look at every hidden folder)."""
    from blocker.backends import drives
    from blocker.backends.bwrap import SENSITIVE_HOME_DIRS, hidden_paths
    from blocker.xdg_dirs import user_dir

    p = str(path)
    if p.startswith(_SYSTEM_DIRS):
        return True
    home = Path.home()
    if path.is_relative_to(home) and profile.home_mode in ("real_ro", "real_rw"):
        away = [user_dir(f, home) for f, access in profile.xdg_folders.items() if access == "none"]
        away += [home / d for d in SENSITIVE_HOME_DIRS] if profile.hide_ssh_gpg else []
        away += hidden_paths(profile, home) if hidden is None else hidden
        return not any(path.is_relative_to(d) for d in away)
    shown = [user_dir(f, home) for f, access in profile.xdg_folders.items() if access in ("ro", "rw")]
    shown += [Path(b.host_path).expanduser() for b in profile.extra_binds if b.mode != "tmpfs" and b.host_path.strip()]
    if any(path.is_relative_to(folder) for folder in shown):
        return True
    drive = next((d for d in drives.find() if path.is_relative_to(d)), None) if profile.drives != "none" else None
    return drive is not None and not (
        profile.hide_others and any(path.is_relative_to(d) for d in drives.private_on(drive))
    )


def forward_files(args: list[str], profile: BwrapProfile) -> tuple[list[str], list[str]]:
    """(args with files the sandbox can't see replaced by document paths, warnings)."""
    out, warnings = [], []
    for arg in args:
        path = _local_path(arg)  # (a device like /dev/null can't be handed over, and needn't be)
        if path is None or not (path.is_file() or path.is_dir()) or visible_in_sandbox(path, profile):
            out.append(arg)
            continue
        try:
            out.append(str(export_file(path, profile.app_id)))
        except Exception as exc:  # noqa: BLE001 - no portal, no session bus, a refusal: say so and carry on
            warnings.append(f"Could not hand {path.name} to the sandbox ({exc}).")
            out.append(arg)
    return out, warnings


def export_file(path: Path, app_id: str) -> Path:
    """Grant one file (or folder) to the app through the document portal; returns the path it sees."""
    from jeepney import DBusAddress, MessageType, new_method_call
    from jeepney.io.blocking import open_dbus_connection

    portal = DBusAddress(
        "/org/freedesktop/portal/documents",
        bus_name="org.freedesktop.portal.Documents",
        interface="org.freedesktop.portal.Documents",
    )
    path = path.resolve()
    flags = _REUSE | (_DIRECTORY if path.is_dir() else 0)
    grants = ["read", "grant-permissions"] + (["write"] if os.access(path, os.W_OK) else [])
    fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    try:
        with open_dbus_connection(bus="SESSION", enable_fds=True) as conn:
            call = new_method_call(portal, "AddFull", "ahusas", ([fd], flags, portal_app_id(app_id), grants))
            reply = conn.send_and_get_reply(call, timeout=5)
    finally:
        os.close(fd)
    if reply.header.message_type is not MessageType.method_return:
        raise RuntimeError(str(reply.body[0]) if reply.body else "the document portal refused")
    return runtime_dir() / "doc" / reply.body[0][0] / path.name
