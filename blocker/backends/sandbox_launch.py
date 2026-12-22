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
import os
import re
import secrets
import select
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from blocker.backends import hidden_home, landlock, portal_files, seccomp_filter, userns, wayland_context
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


@dataclass
class DbusProxy:
    socket_path: str
    proc: subprocess.Popen[bytes]
    sync_fd: int
    identity: portal_files.PortalIdentity | None = None

    def close(self) -> None:
        with contextlib.suppress(OSError):
            os.close(self.sync_fd)  # read end closed -> proxy sees POLLERR and exits
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
        with contextlib.suppress(OSError):
            Path(self.socket_path).unlink()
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
    return DbusProxy(socket_path=sock_path, proc=proc, sync_fd=r_fd, identity=identity)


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


def pasta_prefix() -> list[str] | None:
    """`pasta ... --` wrapper giving the sandbox its own netns with user-mode internet access.

    Host loopback services and abstract sockets of the host network namespace stay unreachable.
    """
    exe = shutil.which("pasta")
    if not exe:
        return None
    help_txt = _pasta_help()
    argv = [exe, "--config-net", "--quiet"]
    if "--no-map-gw" in help_txt:
        argv.append("--no-map-gw")  # do not map the gateway address to host loopback
    return [*argv, "--"]


@dataclass
class PreparedLaunch:
    argv: list[str]
    pass_fds: tuple[int, ...] = ()
    preexec_fn: Callable[[], None] | None = None
    warnings: list[str] = field(default_factory=list)


@contextlib.contextmanager
def prepare_launch(profile: BwrapProfile, extra_exec_args: list[str] | None = None) -> Iterator[PreparedLaunch]:
    """Set up proxy/seccomp/landlock for one launch; everything is released on exit."""
    from blocker.backends import open_outside
    from blocker.backends.bwrap import _resolve_bwrap_exec_command, build_bwrap_argv
    from blocker.backends.launcher_exec import desktop_exec_arg

    if userns.blocked():
        raise RuntimeError(tr("This system stops sandboxes. Run blockerctl apply once, and Bubblewrap may make them."))
    warnings: list[str] = []
    proxy: DbusProxy | None = None
    context: wayland_context.SecurityContext | None = None
    seccomp_fd: int | None = None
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
        prefix: list[str] | None = None
        if profile.network_isolation == "pasta" and profile.share_net:
            prefix = pasta_prefix()
            if prefix is None:  # fail closed: never the host's whole network instead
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
        if proxy is not None and profile.unshare_pid:
            with contextlib.suppress(OSError):
                slot, slot_fd = _instance_slot(profile)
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
        if prefix:
            argv = [*prefix, *argv]
        fds = tuple(fd for fd in (seccomp_fd,) if fd is not None)
        yield PreparedLaunch(argv=argv, pass_fds=fds, preexec_fn=preexec, warnings=warnings)
    finally:
        if seccomp_fd is not None:
            with contextlib.suppress(OSError):
                os.close(seccomp_fd)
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


def run_sandboxed(profile: BwrapProfile, extra_exec_args: list[str] | None = None) -> int:
    """Run the profile's app to completion inside its sandbox (used by blocker-bwrap-exec)."""
    with prepare_launch(profile, extra_exec_args) as launch:
        for w in launch.warnings:
            sys.stderr.write(f"blocker-bwrap-exec: warning: {w}\n")
        if launch.warnings:
            app = profile.app_name or profile.app_id
            notify(tr("{app}: sandbox started with limits").format(app=app), "\n".join(launch.warnings))
        shows_home = profile.hide_others and profile.home_mode in ("real_ro", "real_rw")
        before = hidden_home.entries() if shows_home else set()
        res = subprocess.run(launch.argv, pass_fds=launch.pass_fds, preexec_fn=launch.preexec_fn, check=False)
        if shows_home:
            with contextlib.suppress(OSError):
                hidden_home.learn(profile, before)
        return res.returncode
