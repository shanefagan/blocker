"""Runtime plumbing around `bwrap`: filtered D-Bus proxy, seccomp memfd, Landlock scope, pasta.

`build_bwrap_argv()` stays a pure function so previews and tests can render it. Everything
that needs live file descriptors or helper processes is set up here, kept alive for exactly
as long as the sandbox runs, and torn down afterwards.
"""

from __future__ import annotations

import contextlib
import dataclasses
import fcntl
import functools
import json
import os
import re
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from blocker.backends import (
    gsettings,
    hidden_home,
    landlock,
    portal_files,
    seccomp_filter,
    startup_guard,
    userns,
    wayland_context,
)
from blocker.i18n import tr
from blocker.models import BwrapProfile

PROXY_READY_TIMEOUT_S = 5.0

# Environment variables never passed into a sandbox when scrub_secrets is on
SECRET_ENV_EXACT = frozenset(
    {
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
        "GPG_AGENT_INFO",
        "GNUPGHOME",
        "KUBECONFIG",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "NETRC",
        "PASSWORD_STORE_DIR",
    }
)
SECRET_ENV_PREFIXES = ("AWS_", "AZURE_", "GH_", "GITHUB_", "GITLAB_", "VAULT_", "OPENAI_", "ANTHROPIC_", "HF_")
_SECRET_RE = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL)", re.I)
MAX_INSTANCES = 24  # sandboxes of one app at a time that get process IDs of their own
_BUS_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z_][A-Za-z0-9_-]*)+(\.\*)?$")


def secret_env_names(environ: dict[str, str] | None = None) -> list[str]:
    env = os.environ if environ is None else environ
    out = [k for k in env if k in SECRET_ENV_EXACT or k.startswith(SECRET_ENV_PREFIXES) or _SECRET_RE.search(k)]
    return sorted(out)


@functools.lru_cache(maxsize=1)
def bwrap_version() -> tuple[int, ...]:
    exe = shutil.which("bwrap")
    if not exe:
        return ()
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=3, check=False).stdout
        m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", out)
        if m:
            return tuple(int(x or 0) for x in m.groups())
    return ()


def supports_disable_userns() -> bool:
    return bwrap_version() >= (0, 8, 0)


def session_bus_address() -> str:
    addr = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "").strip()
    if addr:
        return addr
    return f"unix:path={os.environ.get('XDG_RUNTIME_DIR', f'/run/user/{os.getuid()}')}/bus"


def session_bus_path() -> str | None:
    """Filesystem path of the session bus socket, or None for abstract/non-unix addresses."""
    for part in session_bus_address().split(";"):
        for kv in part.split(":", 1)[-1].split(","):
            if kv.startswith("path="):
                return kv[len("path=") :]
    return None


def session_bus_reachable() -> bool:
    """False when the session bus is a filesystem socket that is not there (CI, chroots, ssh, TTY logins)."""
    path = session_bus_path()
    if path is None:
        return True  # abstract or tcp address: let xdg-dbus-proxy try it
    try:
        return stat.S_ISSOCK(Path(path).stat().st_mode)
    except OSError:
        return False


def dbus_proxy_available() -> bool:
    return shutil.which("xdg-dbus-proxy") is not None


def valid_bus_names(names: list[str]) -> list[str]:
    return [n for n in names if _BUS_NAME_RE.match(n)]


def dbus_proxy_args(profile: BwrapProfile) -> list[str]:
    """Policy arguments for xdg-dbus-proxy: talk to the allowlist, own only the app's own names."""
    args = ["--filter"]
    for name in valid_bus_names(list(profile.dbus_talk)):
        args.append(f"--talk={name}")
    own = list(profile.dbus_own)
    if _BUS_NAME_RE.match(profile.app_id):
        own.extend([profile.app_id, f"{profile.app_id}.*"])
        if profile.unshare_pid:
            # KDE apps that allow several windows as separate processes (KDBusService::Multiple)
            # register ID-PID and quit when they can't; process IDs start at 1 in the sandbox
            own.extend(f"{profile.app_id}-{pid}" for pid in range(2, MAX_INSTANCES + 4))
    for name in valid_bus_names(own):
        args.append(f"--own={name}")
    return args


# What a toolkit needs so that a screen reader can read its windows, and nothing that would let it look
# at other apps' (the same as Flatpak)
_REGISTRY = "org.a11y.atspi.Registry"
_KEYS = "org.a11y.atspi.DeviceEventController"
A11Y_PROXY_ARGS = (
    "--filter",
    "--sloppy-names",
    f"--broadcast={_REGISTRY}={_REGISTRY}.EventListenerRegistered@/org/a11y/atspi/registry",
    f"--broadcast={_REGISTRY}={_REGISTRY}.EventListenerDeregistered@/org/a11y/atspi/registry",
    f"--call={_REGISTRY}=org.a11y.atspi.Socket.Embed@/org/a11y/atspi/accessible/root",
    f"--call={_REGISTRY}=org.a11y.atspi.Socket.Unembed@/org/a11y/atspi/accessible/root",
    f"--call={_REGISTRY}={_REGISTRY}.GetRegisteredEvents@/org/a11y/atspi/registry",
    *(
        f"--call={_REGISTRY}={_KEYS}.{call}@/org/a11y/atspi/registry/deviceeventcontroller"
        for call in ("GetKeystrokeListeners", "GetDeviceEventListeners", "NotifyListenersSync", "NotifyListenersAsync")
    ),
)


def accessibility_bus() -> str | None:
    """The address of the bus that screen readers and apps meet on; None when the desktop has none."""
    from jeepney import DBusAddress, new_method_call
    from jeepney.io.blocking import open_dbus_connection

    if address := os.environ.get("AT_SPI_BUS_ADDRESS", "").strip():
        return address
    bus = DBusAddress("/org/a11y/bus", bus_name="org.a11y.Bus", interface="org.a11y.Bus")
    with contextlib.suppress(Exception), open_dbus_connection(bus="SESSION") as conn:
        address = conn.send_and_get_reply(new_method_call(bus, "GetAddress"), timeout=3).body[0]
        if isinstance(address, str) and address.startswith("unix:"):
            return address
    return None


@dataclass
class DbusProxy:
    socket_path: str
    proc: subprocess.Popen[bytes]
    sync_fd: int
    a11y_path: str | None = None
    identity: portal_files.PortalIdentity | None = None

    def close(self) -> None:
        with contextlib.suppress(OSError):
            os.close(self.sync_fd)  # read end closed -> proxy sees POLLERR and exits
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
        for path in filter(None, (self.socket_path, self.a11y_path)):
            with contextlib.suppress(OSError):
                Path(path).unlink()
        if self.identity is not None:
            self.identity.close()


def _instance_slot(profile: BwrapProfile) -> tuple[int, int]:
    """(slot, lock fd): which of the app's running sandboxes this is, so no two get the same process
    IDs, and with them the same bus name. The lock goes with the file descriptor."""
    folder = portal_files.runtime_dir() / "blocker" / "instances"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    safe_id = re.sub(r"[^A-Za-z0-9_.-]", "_", profile.app_id)[:64] or "app"
    for slot in range(MAX_INSTANCES):
        fd = os.open(folder / f"{safe_id}-{slot}", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            continue
        return slot, fd
    return 0, -1


def start_dbus_proxy(profile: BwrapProfile, identity: portal_files.PortalIdentity | None = None) -> DbusProxy:
    """Start xdg-dbus-proxy for one sandbox and wait until it is listening. With an identity it runs
    where portals recognise the app (see portal_files)."""
    exe = shutil.which("xdg-dbus-proxy")
    if not exe:
        raise FileNotFoundError("xdg-dbus-proxy is not installed")
    runtime = os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    sock_dir = Path(runtime) / "blocker" / "dbus-proxy"
    try:
        sock_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        wayland_context.sweep_sockets(sock_dir)
    except OSError as exc:
        raise RuntimeError(f"cannot create {sock_dir}: {exc.strerror}") from exc
    safe_id = re.sub(r"[^A-Za-z0-9_.-]", "_", profile.app_id)[:64] or "app"
    sock_path = str(sock_dir / f"{safe_id}-{secrets.token_hex(4)}")

    r_fd, w_fd = os.pipe()
    argv = [exe, f"--fd={w_fd}", session_bus_address(), sock_path, *dbus_proxy_args(profile)]
    a11y_path = None
    if "org.a11y.Bus" in profile.dbus_talk and (address := accessibility_bus()) is not None:
        a11y_path = f"{sock_path}-a11y"
        argv += [address, a11y_path, *A11Y_PROXY_ARGS]
    fds = (w_fd,)
    if identity is not None:
        argv = [*identity.proxy_prefix(session_bus_path()), *argv]
        fds = (w_fd, identity.info_fd)
    try:
        proc = subprocess.Popen(argv, pass_fds=fds, stdin=subprocess.DEVNULL)
    finally:
        os.close(w_fd)
    ready, _, _ = select.select([r_fd], [], [], PROXY_READY_TIMEOUT_S)
    if not ready or os.read(r_fd, 1) != b"x":
        os.close(r_fd)
        proc.terminate()
        raise RuntimeError("xdg-dbus-proxy did not become ready")
    if identity is not None:
        identity.started(proc.pid)
    return DbusProxy(socket_path=sock_path, proc=proc, sync_fd=r_fd, a11y_path=a11y_path, identity=identity)


def _start_identified_proxy(profile: BwrapProfile, warnings: list[str]) -> DbusProxy:
    """The proxy with a portal identity, or a plain one where that can't work."""
    if portal_files.documents_dir(profile.app_id) is None:
        portal_files.start_documents()
    if portal_files.documents_dir(profile.app_id) is None:
        return start_dbus_proxy(profile)
    identity = portal_files.PortalIdentity(profile)
    try:
        return start_dbus_proxy(profile, identity)
    except (OSError, RuntimeError) as exc:
        identity.close()
        warnings.append(f"Portals don't recognise this sandbox ({exc}): files you pick may not open.")
        return start_dbus_proxy(profile)


@functools.lru_cache(maxsize=1)
def _pasta_help() -> str:
    exe = shutil.which("pasta")
    if not exe:
        return ""
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        res = subprocess.run([exe, "--help"], capture_output=True, text=True, timeout=3, check=False)
        return res.stdout + res.stderr
    return ""


def pasta_command() -> list[str] | None:
    """What gives a network namespace the internet, and only that; None when pasta isn't installed.

    The host's own services stay out of reach: by default pasta passes connections to 127.0.0.1 on to
    them, and the gateway's address too. A port the app itself listens on works as it would without
    a namespace, so what other machines may connect to is still for the firewall to say.
    """
    exe = shutil.which("pasta")
    if not exe:
        return None
    argv = [exe, "--config-net", "--quiet", "--tcp-ns", "none", "--udp-ns", "none"]
    return [*argv, "--no-map-gw"] if "--no-map-gw" in _pasta_help() else argv


DNS_ADDRESS = "169.254.1.1"  # what Podman uses: nothing real can have it


def dns_through_pasta(host: Path = Path("/etc/resolv.conf")) -> str | None:
    """The resolv.conf for a sandbox whose DNS pasta passes on; None when it can use the host's.

    systemd-resolved, dnsmasq and the like answer on 127.0.0.x, where a sandbox with only the internet
    can't go.
    """
    try:
        lines = host.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    servers = [line.split()[1] for line in lines if line.startswith("nameserver") and len(line.split()) > 1]
    if not any(s.startswith("127.") or s == "::1" for s in servers):
        return None
    rest = [line for line in lines if line.startswith(("search", "domain", "options"))]
    return "\n".join([f"nameserver {DNS_ADDRESS}", *rest]) + "\n"


# GNOME's image loaders start in a sandbox of their own, which there can't be inside this one. Glycin 2
# notices and loads the image with the app's own limits; version 1 shows no image at all. For that one,
# this stands in for bwrap: it leaves out bwrap's options and starts the program.
_STAND_IN = """#!/bin/sh
while [ $# -gt 0 ]; do
    case "$1" in
    --) shift; break ;;
    --setenv|--*bind|--*bind-try|--*bind-data|--file|--symlink|--chmod) shift 3 ;;
    --chdir|--unsetenv|--proc|--dev|--tmpfs|--mqueue|--dir|--remount-ro|--perms|--size|--seccomp) shift 2 ;;
    --uid|--gid|--hostname|--lock-file|--*-fd|--userns*|--pidns|--*-label|--argv0|--cap-add|--cap-drop) shift 2 ;;
    -*) shift ;;
    *) break ;;
    esac
done
exec "$@"
"""
_IMAGE_LOADERS = (Path("/usr/libexec/glycin-loaders"), Path("/usr/lib/glycin-loaders"))


def _bwrap_stand_in() -> str | None:
    """Where to put it in the sandbox, or None when nothing here needs it."""
    versions = {d.name for folder in _IMAGE_LOADERS if folder.is_dir() for d in folder.iterdir()}
    return shutil.which("bwrap") if "1+" in versions and versions <= {"0+", "1+"} else None


def _resolv_conf_inside(profile: BwrapProfile) -> str:
    """Where the file that /etc/resolv.conf leads to is in the sandbox (often a link into /run)."""
    link = Path("/etc/resolv.conf")
    return str(link.resolve() if profile.mount_etc_ro else link)


NS_GET_USERNS = 0xB701
SELINUX = Path("/sys/fs/selinux/enforce")


@dataclass
class PreparedLaunch:
    argv: list[str]
    pass_fds: tuple[int, ...] = ()
    preexec_fn: Callable[[], None] | None = None
    warnings: list[str] = field(default_factory=list)
    internet: list[str] | None = None  # pasta, for a sandbox that gets the internet and nothing local
    pasta_pid: Path | None = None  # where a pasta says who it is that doesn't end by itself

    def start(self, **kwargs) -> subprocess.Popen:
        """Start the app. A sandbox with only the internet waits until pasta has connected it.

        pasta attaches from outside, as it does for Podman. Started around Bubblewrap instead, it closes
        the files the sandbox needs, and distributions' AppArmor profiles for it refuse to start
        anything once Landlock is on.
        """
        if self.internet is None:
            return subprocess.Popen(self.argv, pass_fds=self.pass_fds, preexec_fn=self.preexec_fn, **kwargs)
        told, tells = os.pipe()  # Bubblewrap says which process is in the sandbox
        waits, go = os.pipe()  # and holds the app back until it reads something here
        try:
            i = self.argv.index("--")
            argv = [*self.argv[:i], "--info-fd", str(tells), "--block-fd", str(waits), *self.argv[i:]]
            fds = (*self.pass_fds, tells, waits)
            proc = subprocess.Popen(argv, pass_fds=fds, preexec_fn=self.preexec_fn, **kwargs)
        finally:
            os.close(tells)
            os.close(waits)
        try:
            with os.fdopen(told, "rb") as answer:
                info = answer.read()
            if info:  # nothing when it couldn't make the sandbox; it says why itself
                self._connect(json.loads(info)["child-pid"])
        except PermissionError:
            why = tr("AppArmor limits the program it was started from, and keeps Blocker from connecting the sandbox.")
            self.warnings.append(tr("Internet only: started without any network. {why}").format(why=why))
        except (OSError, ValueError, KeyError, subprocess.SubprocessError, RuntimeError) as exc:
            # It starts without any network then, never with all of it. (This computer may be offline)
            self.warnings.append(tr("Internet only: started without any network, pasta says: {why}").format(why=exc))
        finally:
            with contextlib.suppress(OSError):  # it may have ended
                os.write(go, b"1")
            os.close(go)
        return proc

    def _connect(self, pid: int) -> None:
        network = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
        try:  # the user namespace it belongs to; the process may be in a deeper one by now
            users = fcntl.ioctl(network, NS_GET_USERNS)
            try:
                where = ["--userns", f"/proc/{os.getpid()}/fd/{users}", "--netns", f"/proc/{pid}/ns/net"]
                # It goes on in the background until it sees that process gone. Fedora's SELinux policy
                # doesn't let it look, so it is ended from here.
                if SELINUX.exists():
                    self.pasta_pid = _pasta_pid_file(pid, os.fstat(network).st_ino)
                    where += ["--no-netns-quit", "--pid", str(self.pasta_pid)]
                res = subprocess.run([*self.internet, *where], capture_output=True, text=True, timeout=20, check=False)
            finally:
                os.close(users)
        finally:
            os.close(network)
        if res.returncode != 0:
            self.disconnect()
            raise RuntimeError(res.stderr.strip().splitlines()[-1] if res.stderr.strip() else f"exit {res.returncode}")

    def disconnect(self) -> None:
        if self.pasta_pid is not None:
            _end_pasta(self.pasta_pid)


def _pasta_pid_file(pid: int, namespace: int) -> Path:
    """Where a pasta that Blocker has to end says which process it is, one for each sandbox. Those that
    a killed launcher left behind end here."""
    folder = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")) / "blocker" / "networks"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    for old in folder.iterdir():
        owner, _, inode = old.name.partition("-")
        try:
            gone = str(Path(f"/proc/{owner}/ns/net").stat().st_ino) != inode
        except OSError:
            gone = True
        if gone:
            _end_pasta(old)
    return folder / f"{pid}-{namespace}"


def _end_pasta(pid_file: Path) -> None:
    with contextlib.suppress(OSError, ValueError):
        pid = int(pid_file.read_text(encoding="ascii"))
        if pid > 1 and Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").startswith("pasta"):
            os.kill(pid, signal.SIGTERM)
    with contextlib.suppress(OSError):
        pid_file.unlink()


@contextlib.contextmanager
def prepare_launch(profile: BwrapProfile, extra_exec_args: list[str] | None = None) -> Iterator[PreparedLaunch]:
    """Set up proxy/seccomp/landlock for one launch; everything is released on exit."""
    from blocker.backends import open_outside
    from blocker.backends.bwrap import (
        SANDBOX_HOMES_DIR,
        _resolve_bwrap_exec_command,
        _sanitize_app_id,
        build_bwrap_argv,
    )
    from blocker.backends.launcher_exec import desktop_exec_arg

    if userns.blocked():
        raise RuntimeError(tr("This system stops sandboxes. Run blockerctl apply once, and Bubblewrap may make them."))
    warnings: list[str] = []
    proxy: DbusProxy | None = None
    context: wayland_context.SecurityContext | None = None
    seccomp_fd: int | None = None
    dns_fd: int | None = None
    stand_in_fd: int | None = None
    launch: PreparedLaunch | None = None
    slot, slot_fd = 0, -1
    try:
        if profile.dbus_session and not profile.dbus_unfiltered:
            # Every failure here fails closed: the sandbox runs without a session bus.
            if not session_bus_reachable():
                warnings.append("No session bus to proxy: the sandbox runs without D-Bus.")
            elif not dbus_proxy_available():
                warnings.append("xdg-dbus-proxy is not installed: session D-Bus access was removed.")
            else:
                try:
                    proxy = _start_identified_proxy(profile, warnings)
                except (OSError, RuntimeError) as exc:
                    warnings.append(f"D-Bus proxy failed ({exc}): session D-Bus access was removed.")
        if profile.wayland and not profile.wayland_control:
            try:
                context = wayland_context.SecurityContext(profile.app_id)
            except LookupError:
                pass  # no Wayland, or a desktop (GNOME) that offers no app anything to hold back
            except wayland_context.WaylandError as exc:
                warnings.append(f"The app may capture the screen without asking: no Wayland security context ({exc}).")
        if profile.seccomp:
            seccomp_fd = seccomp_filter.filter_memfd()
            if seccomp_fd is None:
                warnings.append("No seccomp filter for this CPU architecture.")
        internet: list[str] | None = None
        if profile.network_isolation == "pasta" and profile.share_net:
            internet = pasta_command()
            if internet is None:  # fail closed: never the host's whole network instead
                profile = dataclasses.replace(profile, share_net=False)
                warnings.append(
                    "Internet only needs pasta (package passt), which isn't installed: started without any network."
                )
        preexec = None
        if profile.landlock_scope:
            preexec = landlock.scope_preexec(x11=profile.x11)
            if preexec is None:
                warnings.append(
                    "Kernel lacks Landlock ABI 6: abstract sockets (X11) stay reachable unless network is cut."
                )
        preexec = startup_guard.preexec(profile, preexec)
        if proxy is not None and profile.unshare_pid:
            with contextlib.suppress(OSError):
                slot, slot_fd = _instance_slot(profile)
        settings_file = None
        with contextlib.suppress(OSError):
            settings_file = gsettings.prepare(profile, SANDBOX_HOMES_DIR / _sanitize_app_id(profile.app_id))
        documents, links = None, []
        if proxy is not None and proxy.identity is not None:
            documents = portal_files.documents_dir(profile.app_id)
            extra_exec_args, notes = portal_files.forward_files(list(extra_exec_args or []), profile)
            warnings += notes
            with contextlib.suppress(OSError):
                links = open_outside.link_launchers(
                    desktop_exec_arg(_resolve_bwrap_exec_command()),
                    profile.desktop_filename or f"{profile.app_id}.desktop",
                    profile.home_mode in ("real_ro", "real_rw"),
                )
        argv = build_bwrap_argv(
            profile,
            extra_exec_args=extra_exec_args,
            ensure_dirs=True,
            dbus_proxy_socket=proxy.socket_path if proxy else None,
            a11y_socket=proxy.a11y_path if proxy else None,
            settings_file=str(settings_file) if settings_file else None,
            seccomp_fd=seccomp_fd,
            documents_dir=str(documents) if documents else None,
            links=links,
            wayland_socket=context.socket_path if context else None,
        )
        if slot:
            # Use up `slot` process IDs, then run the app as the next one (without the last `exit`
            # the shell would become the app and keep the first ID)
            i = argv.index("--")
            burn = 'n=$0; while [ "$n" -gt 0 ]; do (:); n=$((n-1)); done; "$@"; exit $?'
            argv[i + 1 : i + 1] = ["/bin/sh", "-c", burn, str(slot)]
        if internet:
            argv[argv.index("--share-net")] = "--unshare-net"  # its own network, which pasta then connects
            if (resolv_conf := dns_through_pasta()) is not None:
                internet += ["--dns-forward", DNS_ADDRESS]
                dns_fd = os.memfd_create("resolv.conf")
                os.write(dns_fd, resolv_conf.encode())
                os.lseek(dns_fd, 0, os.SEEK_SET)
                i = argv.index("--")
                argv[i:i] = ["--ro-bind-data", str(dns_fd), _resolv_conf_inside(profile)]
        if (stand_in := _bwrap_stand_in()) is not None:
            stand_in_fd = os.memfd_create("bwrap")
            os.write(stand_in_fd, _STAND_IN.encode())
            os.lseek(stand_in_fd, 0, os.SEEK_SET)
            i = argv.index("--")
            argv[i:i] = ["--perms", "0755", "--ro-bind-data", str(stand_in_fd), stand_in]
        fds = tuple(fd for fd in (seccomp_fd, dns_fd, stand_in_fd) if fd is not None)
        launch = PreparedLaunch(argv=argv, pass_fds=fds, preexec_fn=preexec, warnings=warnings, internet=internet)
        yield launch
    finally:
        if launch is not None:
            launch.disconnect()
        for fd in (seccomp_fd, dns_fd, stand_in_fd):
            if fd is not None:
                with contextlib.suppress(OSError):
                    os.close(fd)
        if slot_fd >= 0:
            os.close(slot_fd)
        if proxy is not None:
            proxy.close()
        if context is not None:
            context.close()


def notify(title: str, text: str) -> None:
    """Say it on the desktop, unless a terminal shows it: started from a menu, nobody sees stderr."""
    if sys.stderr.isatty():
        return
    exe = shutil.which("notify-send")
    if exe:
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(
                [exe, "--app-name=Blocker", "--", title, text],
                timeout=3,
                check=False,
                stderr=subprocess.DEVNULL,
            )


def run_sandboxed(
    profile: BwrapProfile,
    extra_exec_args: list[str] | None = None,
    *,
    runner: list[str] | None = None,
    lasts: tuple[float, Callable[[], None]] | None = None,
) -> int:
    """Run the profile's app to completion inside its sandbox (used by blocker-bwrap-exec). `runner` is
    the command to say with what the app couldn't find, for a sandbox that is here to stay. `lasts` is
    called once the app has run for that many seconds."""
    from blocker.backends import missing_files

    with prepare_launch(profile, extra_exec_args) as launch:
        shows_home = profile.hide_others and profile.home_mode in ("real_ro", "real_rw")
        before = hidden_home.entries() if shows_home else set()
        proc = launch.start()
        try:
            listener = missing_files.listen(profile, proc.pid, runner) if runner else None
            for w in launch.warnings:
                sys.stderr.write(f"blocker-bwrap-exec: warning: {w}\n")
            if launch.warnings:
                app = profile.app_name or profile.app_id
                notify(tr("{app}: sandbox started with limits").format(app=app), "\n".join(launch.warnings))
            if lasts is not None:
                try:
                    proc.wait(lasts[0])
                except subprocess.TimeoutExpired:
                    lasts[1]()
            returncode = proc.wait()
            if listener is not None:
                listener.stop()
        except BaseException:
            proc.kill()
            proc.wait()
            raise
        if shows_home:
            with contextlib.suppress(OSError):
                hidden_home.learn(profile, before)
        return returncode
