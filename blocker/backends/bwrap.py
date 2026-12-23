"""Bubblewrap (bwrap) per-app sandbox profile storage, command builder, launcher, and .desktop manager."""

from __future__ import annotations

import contextlib
import dataclasses
import json
import logging
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from blocker.backends import dbus_services, drives, gsettings, hidden_home, launcher_exec, open_outside, startup_guard
from blocker.backends.desktop_apps import _clean_exec_to_binary, system_desktop_file
from blocker.models import BwrapExtraBind, BwrapProfile, DesktopApp
from blocker.xdg_dirs import user_dir

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = Path.home() / ".config" / "blocker" / "bwrap"
SANDBOX_HOMES_DIR = Path.home() / ".local" / "share" / "blocker" / "homes"
USER_APPS_DIR = Path.home() / ".local" / "share" / "applications"
WRAPPER_BIN = Path.home() / ".local" / "bin" / "blocker-bwrap-exec"
CONTAINER_TMP = "/tmp"  # noqa: S108  # nosec B108
X11_SOCK_DIR = "/tmp/.X11-unix"  # noqa: S108  # nosec B108

THEME_CONFIG_PATHS = (
    ".config/kdeglobals",
    ".config/kcminputrc",
    ".config/kwinrc",
    ".config/Trolltech.conf",
    ".config/fontconfig",
    ".config/gtk-3.0",
    ".config/gtk-4.0",
    ".icons",
    ".local/share/icons",
    ".local/share/color-schemes",
)

SENSITIVE_HOME_DIRS = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".pki",
    ".password-store",
)

# files.private: (path under home, apps it belongs to). Folders become an empty tmpfs and files
# /dev/null when a sandbox shows the real home; an app whose ID or binary names an owner keeps
# its own (Brave still sees BraveSoftware). Mirrors AppArmor's private-files abstractions, plus
# the browsers, chats, wallets and token files of a current desktop.
PRIVATE_HOME_PATHS: tuple[tuple[str, tuple[str, ...]], ...] = (
    # Browser profiles
    (".mozilla", ("firefox", "mozilla", "thunderbird")),
    (".librewolf", ("librewolf",)),
    (".config/BraveSoftware", ("brave",)),
    (".config/google-chrome", ("chrome",)),
    (".config/chromium", ("chromium",)),
    (".config/vivaldi", ("vivaldi",)),
    (".config/microsoft-edge", ("edge",)),
    (".config/opera", ("opera",)),
    # Mail
    (".thunderbird", ("thunderbird",)),
    (".mozilla-thunderbird", ("thunderbird",)),
    (".config/evolution", ("evolution",)),
    (".local/share/evolution", ("evolution",)),
    (".local/share/akonadi", ("akonadi", "akonadiconsole", "kmail", "kontact", "korganizer", "kaddressbook")),
    (".local/share/local-mail", ("akonadi", "kmail", "kontact")),
    # Chats
    (".config/Signal", ("signal",)),
    (".config/discord", ("discord", "discordapp")),
    (".local/share/TelegramDesktop", ("telegram",)),
    (".config/Element", ("element",)),
    # Wallets and keyrings
    (".local/share/kwalletd", ("kwallet", "kwalletd", "kwalletmanager")),
    (".local/share/keyrings", ("keyring", "seahorse")),
    (".config/kdeconnect", ("kdeconnect", "kdeconnectd")),
    # Tokens and credentials
    (".netrc", ()),
    (".git-credentials", ("git",)),
    (".docker/config.json", ("docker", "podman")),
    (".config/gh", ("gh",)),
    (".npmrc", ("npm", "node")),
    (".pypirc", ("twine",)),
    (".cargo/credentials.toml", ("cargo",)),
    (".config/rclone", ("rclone",)),
    (".claude", ("claude",)),
    (".config/Claude", ("claude",)),
    # Shell and tool history
    (".bash_history", ()),
    (".zsh_history", ()),
    (".local/share/fish/fish_history", ()),
    (".python_history", ()),
    (".node_repl_history", ()),
    (".psql_history", ()),
    (".mysql_history", ()),
    (".sqlite_history", ()),
    (".lesshst", ()),
    (".viminfo", ()),
)

# With a writable real home, an app that can write these runs code outside its sandbox at the next
# login, shell or launch. Blocker's own folders decide what the sandbox is, so they are read-only
# whatever the policy says; the rest (startup_guard) is files.startup.
BLOCKER_HOME_DIRS = (".config/blocker", ".local/share/blocker")


def startup_paths(profile: BwrapProfile, home: Path | None = None) -> list[str]:
    """Paths under a writable real home that this sandbox keeps read-only. Not the app's own settings."""
    if profile.home_mode != "real_rw":
        return []
    if not profile.protect_startup:
        return list(BLOCKER_HOME_DIRS)
    mine = hidden_home.Mine(profile)
    always = (*startup_guard.STARTUP_DIRS, *startup_guard.STARTUP_FILES)
    held = [rel for rel in startup_guard.paths(home or Path.home()) if rel in always or rel not in mine]
    return [*BLOCKER_HOME_DIRS, *held]


def _startup_args(profile: BwrapProfile, home: Path, ensure_dirs: bool) -> list[str]:
    """Read-only binds for `startup_paths`. Their parent folders are bound onto themselves first: a
    folder that isn't a mount point could be renamed away and replaced with a writable one."""
    rels = startup_paths(profile, home)
    if not rels:
        return []
    if ensure_dirs:
        for rel in startup_guard.ENSURE_DIRS if profile.protect_startup else ():
            with contextlib.suppress(OSError):
                (home / rel).mkdir(parents=True, exist_ok=True)
    try:
        home_res = home.resolve(strict=True)
    except OSError:
        return []
    targets: dict[Path, None] = {}
    for rel in rels:
        try:
            res = (home / rel).resolve(strict=True)
        except OSError:
            continue
        if res != home_res and res.is_relative_to(home_res):  # outside home nothing is writable anyway
            targets[home / res.relative_to(home_res)] = None
    parents: dict[Path, None] = {}
    for t in targets:
        for anc in reversed(t.parents):
            if anc != home and anc.is_relative_to(home) and anc not in targets:
                parents[anc] = None
    argv: list[str] = []
    for anc in sorted(parents, key=lambda x: len(x.parts)):
        argv += _bind("--bind", str(anc))
    for t in targets:
        argv += _bind("--ro-bind", str(t))
    return argv


_OWNER_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _app_owner_tokens(profile: BwrapProfile) -> set[str]:
    """Word tokens identifying the app (from app_id and unwrapped binary), avoiding substring traps."""
    tokens: set[str] = set()
    sources = [profile.app_id]
    _, bin_name = _clean_exec_to_binary(profile.exec_cmd)
    if bin_name:
        sources.append(bin_name)
    for src in sources:
        for tok in _OWNER_TOKEN_RE.findall(src.lower()):
            tokens.add(tok)
            stripped = tok.rstrip("0123456789")
            if len(stripped) >= 3:
                tokens.add(stripped)
    return tokens


def _resolve_private_target(p: Path, home: Path, home_res: Path) -> Path | None:
    """Resolve `p` (following symlinks inside `home`) to a real mount point for bwrap."""
    try:
        res = p.resolve(strict=True)
    except OSError:
        return None
    if res == home_res or not res.is_relative_to(home_res):
        return None
    try:
        parent_res = p.parent.resolve(strict=True)
    except OSError:
        return None
    if p.is_symlink() and res in (parent_res, *parent_res.parents):
        return None
    return home / res.relative_to(home_res)


def private_paths_for(profile: BwrapProfile, home: Path | None = None) -> list[Path]:
    """The private paths that exist and aren't the app's own (what files.private hides)."""
    home = home or Path.home()
    try:
        home_res = home.resolve(strict=True)
    except OSError:
        return []
    tokens = _app_owner_tokens(profile)
    out: list[Path] = []
    seen: set[Path] = set()
    for rel, owners in PRIVATE_HOME_PATHS:
        if any(o in tokens for o in owners):
            continue
        target = _resolve_private_target(home / rel, home, home_res)
        if target is not None and target not in seen:
            seen.add(target)
            out.append(target)
    return out


def hidden_paths(profile: BwrapProfile, home: Path | None = None) -> list[Path]:
    """Everything in a real home that this sandbox shows empty, without what is below another such path."""
    home = home or Path.home()
    paths = private_paths_for(profile, home) if profile.hide_private else []
    if profile.hide_others:
        paths += hidden_home.others(profile, home)
    out: list[Path] = []
    for p in sorted(set(paths)):  # a folder sorts before what is in it
        if not any(p.is_relative_to(q) for q in out[-1:]):
            out.append(p)
    return out


# Old preset IDs (saved in settings and older scripts) -> built-in YAML preset names.
_PRESET_ALIASES = {
    "offline_local": "offline-app",
    "browser_electron": "network-app",
    "gpu_media": "media-viewer",
    "strict_ephemeral": "strict-ephemeral",
}


def bwrap_presets() -> list[tuple[str, str, str]]:
    """(name, label, description) of every preset: built-in, /usr/share/blocker and /etc/blocker ones."""
    from blocker import policy_render

    store = policy_render.get_store()
    out = []
    for name in sorted(store.presets):
        if store.presets[name].is_recommendation:
            continue  # offered only for the app it is for (blocker.recommend)
        desc = str(store.presets[name].doc.get("description", ""))
        out.append((name, name.replace("-", " ").replace("_", " ").title(), desc))
    return out


def apply_bwrap_preset(profile: BwrapProfile, preset_id: str) -> BwrapProfile:
    """A copy of `profile` with a preset's settings applied (the same YAML presets policies extend).

    A preset never turns an internet-only (pasta) network into the host network: it only says
    whether the app gets a network, and the stricter way of giving it one is kept.
    """
    from blocker import policy_render

    name = _PRESET_ALIASES.get(preset_id, preset_id)
    try:
        res = policy_render.preset_settings(name)
    except KeyError:
        raise ValueError(f"Unknown Bubblewrap preset: {preset_id}") from None
    out = policy_render.apply_to_bwrap(res, profile)
    if profile.share_net and profile.network_isolation == "pasta" and out.share_net:
        out.network_isolation = "pasta"
    return out


def is_bwrap_available() -> bool:
    return shutil.which("bwrap") is not None


def _sanitize_app_id(app_id: str) -> str:
    """Ensure app_id cannot traverse outside CONFIG_DIR or SANDBOX_HOMES_DIR."""
    clean = app_id.strip().replace("/", "_").replace("\\", "_").replace("\x00", "")
    if not clean or clean in (".", ".."):
        raise ValueError(f"Invalid app_id: {app_id!r}")
    return clean


def profile_path_for(app_id: str) -> Path:
    safe = _sanitize_app_id(app_id)
    return CONFIG_DIR / f"{safe}.json"


_LITERALS: dict[str, tuple[str, ...]] = {
    "home_mode": ("sandbox", "tmpfs", "real_ro", "real_rw"),
    "drives": ("none", "ro", "rw"),
    "network_isolation": ("host", "pasta"),
}


def default_bwrap_profile(app: DesktopApp) -> BwrapProfile:
    """Sensible KDE/Wayland defaults for an app with no saved profile."""
    on_wayland = os.environ.get("XDG_SESSION_TYPE", "").lower() == "wayland"
    return BwrapProfile(
        app_id=app.app_id,
        app_name=app.name,
        exec_cmd=app.exec_line,
        desktop_filename=app.desktop_filename,
        wayland=True,
        x11=not on_wayland,
        new_session=not app.terminal,  # terminal apps need their controlling tty (seccomp blocks TIOCSTI)
    )


def bwrap_profile_from_dict(data: dict, base: BwrapProfile) -> BwrapProfile:
    """Overlay a saved/imported JSON dict onto `base`, coercing types and dropping unknown keys."""
    kwargs: dict[str, object] = {}
    for f in dataclasses.fields(BwrapProfile):
        if f.name not in data:
            continue
        val = data[f.name]
        cur = getattr(base, f.name)
        if f.name == "extra_binds":
            val = [
                BwrapExtraBind(
                    host_path=str(eb.get("host_path", "")),
                    sandbox_path=str(eb.get("sandbox_path", "")),
                    mode=eb.get("mode", "ro") if eb.get("mode") in ("ro", "rw", "tmpfs") else "ro",
                )
                for eb in (val if isinstance(val, list) else [])
                if isinstance(eb, dict) and eb.get("host_path")
            ]
        elif f.name == "xdg_folders":
            merged = dict(cur)
            if isinstance(val, dict):
                merged.update({str(k): v for k, v in val.items() if v in ("none", "ro", "rw")})
            val = merged
        elif isinstance(cur, bool):
            val = bool(val)
        elif isinstance(cur, list):
            val = [str(x) for x in val] if isinstance(val, list) else list(cur)
        elif isinstance(cur, str):
            val = str(val)
            if f.name in _LITERALS and val not in _LITERALS[f.name]:
                val = cur
        kwargs[f.name] = val
    return dataclasses.replace(base, **kwargs)  # type: ignore[arg-type]


def load_bwrap_profile(app: DesktopApp) -> BwrapProfile:
    """The app's sandbox: Blocker's defaults with every policy layer applied on top.

    Policy files are the source of truth (vendor, then /etc, then the user's). The saved JSON
    profile supplies the launch command it was saved with, is what older Blocker versions read,
    and is migrated into a user policy the first time an app without one is loaded. If the
    user's policy file cannot be read, the JSON profile stands in for it until it is fixed.
    """
    base = default_bwrap_profile(app)
    saved: BwrapProfile | None = None
    p = profile_path_for(app.app_id)
    if p.exists():
        with contextlib.suppress(OSError, json.JSONDecodeError, TypeError, ValueError):
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                saved = bwrap_profile_from_dict(data, base)
    from blocker import policy, policy_render

    if not policy_render.policy_enabled():
        return saved or base
    try:
        user_file = policy_render.user_policy_path(app.app_id)
        if saved is not None and not user_file.exists():
            policy_render.sync_user_policy(saved, binary=app.binary_name)
        floor = base
        if saved is not None:
            floor = dataclasses.replace(base, exec_cmd=saved.exec_cmd or base.exec_cmd)
            if str(user_file) in policy_render.get_store().bad_paths:
                logging.getLogger(__name__).warning("Unreadable %s; using the saved profile", user_file)
                floor = saved
        return policy_render.apply_to_bwrap(policy_render.resolve(app.app_id, app.binary_name), floor)
    except (policy.PolicyError, OSError, ValueError) as exc:
        logging.getLogger(__name__).warning("Policy for %s not applied: %s", app.app_id, exc)
        return saved or base


_SENSITIVE_BIND_SUFFIXES = (".ssh", ".gnupg", ".aws", ".kube", ".pki", ".password-store", ".config", ".local")
_DANGEROUS_CUSTOM_FLAGS = (
    "--cap-add",
    "--dev-bind",
    "--bind",
    "--share-net",
    "--unsetenv",
    "--chdir",
    "--uid",
    "--gid",
)


def lint_bwrap_profile(profile: BwrapProfile) -> list[tuple[str, str]]:
    """Return (severity, message) findings for settings that weaken or bypass the sandbox.

    "danger" findings are refused on import unless explicitly allowed; "warn" ones are shown.
    """
    home = Path.home()
    runtime = os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    out: list[tuple[str, str]] = []
    if profile.dbus_unfiltered:
        out.append(("danger", "Raw session D-Bus: the app can start unsandboxed processes via systemd --user."))
    if profile.home_mode == "real_rw":
        if profile.protect_startup:
            out.append(("info", "Real home is writable; shell start-up files, autostart and launchers stay read-only."))
        else:
            out.append(
                (
                    "danger",
                    "Real home is writable with files.startup allowed: the app can run code outside its sandbox "
                    "at the next login.",
                )
            )
    if profile.home_mode in ("real_ro", "real_rw") and not profile.hide_private:
        out.append(
            ("warn", "Real home with browser profiles, mail, wallets and shell history in view (files.private).")
        )
    if not profile.seccomp:
        out.append(("warn", "Seccomp filter disabled (TIOCSTI, nested user namespaces, keyctl allowed)."))
    for eb in profile.extra_binds:
        hp = Path(eb.host_path.strip()).expanduser()
        sensitive = (
            hp in (Path("/"), home)
            or str(hp).startswith((runtime, "/run/user/", "/var/run/docker.sock", "/run/docker.sock", "/run/podman"))
            or any(hp == home / s or str(hp).startswith(f"{home / s}/") for s in _SENSITIVE_BIND_SUFFIXES)
        )
        if sensitive and eb.mode != "tmpfs":
            sev = "danger" if eb.mode == "rw" or hp in (Path("/"), home) else "warn"
            out.append((sev, f"Extra {eb.mode} bind of sensitive path {hp}"))
    if profile.custom_args:
        flagged = [a for a in profile.custom_args if a.split("=", 1)[0] in _DANGEROUS_CUSTOM_FLAGS]
        sev = "danger" if flagged else "warn"
        out.append((sev, f"Custom bwrap arguments: {' '.join(profile.custom_args)}"))
    return out


def load_bwrap_profile_by_id(app_id: str) -> BwrapProfile | None:
    """The app's sandbox by desktop ID: a saved profile, or a policy file naming the app."""
    from blocker.backends.desktop_apps import find_desktop_entry

    p = profile_path_for(app_id)
    entry = find_desktop_entry(app_id)
    if not p.exists():
        from blocker import policy, policy_render

        try:
            if not policy_render.policy_enabled() or not policy_render.has_explicit_policy(app_id):
                return None
        except (policy.PolicyError, OSError):
            return None
        return load_bwrap_profile(entry) if entry is not None else None
    if entry is not None:
        return load_bwrap_profile(entry)
    dummy = DesktopApp(
        app_id=app_id,
        desktop_filename=f"{app_id}.desktop",
        desktop_path="",
        name=app_id,
    )
    return load_bwrap_profile(dummy)


def save_bwrap_profile(
    profile: BwrapProfile,
    *,
    record_history: bool = True,
    title: str = "",
    db=None,
) -> Path:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    p = profile_path_for(profile.app_id)
    existed_before = p.exists()
    before_txt = p.read_text(encoding="utf-8", errors="replace") if existed_before else ""

    payload = dataclasses.asdict(profile)
    after_txt = json.dumps(payload, indent=2) + "\n"
    tmp = p.with_suffix(".tmp")
    tmp.write_text(after_txt, encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(p)

    from blocker import policy_render

    if policy_render.policy_enabled():
        not_taken = policy_render.sync_user_policy(profile)  # the policy file is the source of truth
        if not_taken:
            logging.getLogger(__name__).warning(
                "%s: policy files override %s on this machine", profile.app_id, ", ".join(not_taken)
            )

    if record_history and before_txt != after_txt:
        from blocker.backends.history_db import HistoryDB

        hist = db or HistoryDB()
        net_tag = "offline (--unshare-net)" if not profile.share_net else "network allowed"
        summary = title or f"Saved Bubblewrap profile for {profile.app_name or profile.app_id} ({net_tag})"
        hist.record_bwrap_change(
            app_id=profile.app_id,
            title=summary,
            profile_file=p,
            existed_before=existed_before,
            before_profile_json=before_txt,
            after_profile_json=after_txt,
        )
    return p


def delete_bwrap_profile(
    app_id: str,
    desktop_filename: str = "",
    *,
    record_history: bool = True,
    db=None,
) -> None:
    p = profile_path_for(app_id)
    prof_existed = p.exists()
    before_prof = p.read_text(encoding="utf-8", errors="replace") if prof_existed else ""

    desk_path = USER_APPS_DIR / desktop_filename if desktop_filename else None
    desk_existed = bool(desk_path and desk_path.exists())
    before_desk = desk_path.read_text(encoding="utf-8", errors="replace") if (desk_path and desk_existed) else ""

    if desktop_filename:
        remove_desktop_override(desktop_filename, record_history=False)
    if p.exists():
        p.unlink()
    from blocker import policy

    policy.remove_user_policy(app_id)

    if record_history and (prof_existed or desk_existed):
        from blocker.backends.history_db import HistoryDB

        hist = db or HistoryDB()
        hist.record_bwrap_change(
            app_id=app_id,
            title=f"Reset Bubblewrap sandbox for {app_id}",
            profile_file=p,
            existed_before=prof_existed,
            before_profile_json=before_prof,
            after_profile_json="",
            desktop_file=desk_path,
            desktop_existed_before=desk_existed,
            before_desktop_text=before_desk,
            after_desktop_text="",
        )


def _resolv_conf_run_dirs() -> list[str]:
    """Directories under /run that /etc/resolv.conf (and friends) point into (systemd-resolved, NM)."""
    out: list[str] = []
    for name in ("/etc/resolv.conf", "/etc/localtime"):
        with contextlib.suppress(OSError):
            real = Path(name).resolve()
            if str(real).startswith("/run/") and real.exists() and str(real.parent) not in out:
                out.append(str(real.parent))
    if Path("/run/systemd/resolve").is_dir() and "/run/systemd/resolve" not in out:
        out.append("/run/systemd/resolve")  # nss-resolve varlink socket
    return out


MINIMAL_ETC = (
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/host.conf",
    "/etc/gai.conf",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/pki",
    "/etc/fonts",
)
PORTAL_ENV = (("GTK_USE_PORTAL", "1"), ("GDK_DEBUG", "portals"), ("PLASMA_INTEGRATION_USE_PORTAL", "1"))
WAYLAND_ONLY_ENV = (
    ("QT_QPA_PLATFORM", "wayland"),
    ("GDK_BACKEND", "wayland"),
    ("ELECTRON_OZONE_PLATFORM_HINT", "wayland"),
    ("MOZ_ENABLE_WAYLAND", "1"),
)
CLEARENV_KEEP = (
    "HOME",
    "USER",
    "LOGNAME",
    "PATH",
    "LANG",
    "LC_ALL",
    "TERM",
    "XDG_RUNTIME_DIR",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_TYPE",
    "QT_QPA_PLATFORM",
    "QT_QPA_PLATFORMTHEME",
)


def _bind(flag: str, path: str, dest: str | None = None) -> list[str]:
    return [flag, path, dest or path]


def _filesystem_args(profile: BwrapProfile, runtime_dir: str) -> list[str]:
    """Read-only system tree, private /tmp and /run, /etc (full or minimal) and DNS targets."""
    argv = _bind("--ro-bind", "/usr")
    for link_str in ("/bin", "/sbin", "/lib", "/lib64"):
        lp = Path(link_str)
        if lp.is_symlink():
            argv += ["--symlink", str(lp.readlink()), link_str]
        elif lp.is_dir():
            argv += _bind("--ro-bind-try", link_str)
    argv += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", CONTAINER_TMP]
    argv += ["--tmpfs", "/run", "--perms", "0700", "--dir", runtime_dir]
    argv += _bind("--ro-bind-try", "/var/cache/fontconfig") + _bind("--ro-bind-try", "/usr/share")
    if profile.mount_etc_ro:
        argv += _bind("--ro-bind-try", "/etc")
    else:
        for minimal_etc in MINIMAL_ETC:
            argv += _bind("--ro-bind-try", minimal_etc)
    # /etc/resolv.conf is often a symlink into /run (systemd-resolved, NetworkManager): keep DNS working
    for run_dir in _resolv_conf_run_dirs():
        argv += _bind("--ro-bind-try", run_dir)
    if profile.mount_opt_ro and Path("/opt").exists():
        argv += _bind("--ro-bind-try", "/opt")
    return argv


def _namespace_args(profile: BwrapProfile) -> list[str]:
    from blocker.backends.sandbox_launch import supports_disable_userns

    argv = ["--share-net" if profile.share_net else "--unshare-net"]
    if profile.unshare_user:
        argv.append("--unshare-user")
        if supports_disable_userns():
            argv.append("--disable-userns")  # no nested user namespaces (bwrap >= 0.8)
    for enabled, flag in (
        (profile.unshare_ipc, "--unshare-ipc"),
        (profile.unshare_pid, "--unshare-pid"),
        (profile.unshare_uts, "--unshare-uts"),
        (profile.die_with_parent, "--die-with-parent"),
        (profile.new_session, "--new-session"),
    ):
        if enabled:
            argv.append(flag)
    return argv


def _device_args(profile: BwrapProfile) -> list[str]:
    dev_dir = Path("/dev")
    argv: list[str] = []
    if profile.gpu_dri:
        argv += _bind("--dev-bind-try", "/dev/dri")
        argv += _bind("--ro-bind-try", "/sys/dev/char") + _bind("--ro-bind-try", "/sys/devices")
        for nv_dev in sorted(dev_dir.glob("nvidia*")):
            argv += _bind("--dev-bind-try", str(nv_dev))
    if profile.camera:
        for vdev in sorted(dev_dir.glob("video*")):
            argv += _bind("--dev-bind-try", str(vdev))
        argv += _bind("--ro-bind-try", "/sys/class/video4linux")
    if profile.usb_devices:
        argv += _bind("--dev-bind-try", "/dev/bus/usb")
    return argv


def _display_args(profile: BwrapProfile, runtime_dir: str, wayland_socket: str | None = None) -> list[str]:
    argv: list[str] = []
    if profile.wayland:
        wl_sock = f"{runtime_dir}/{os.environ.get('WAYLAND_DISPLAY', 'wayland-0')}"
        if wayland_socket:  # the sandbox's own way in, by which the compositor knows it is one
            argv += _bind("--bind", wayland_socket, wl_sock)
        else:
            argv += _bind("--bind-try", wl_sock)
        if Path(f"{wl_sock}.lock").exists():
            argv += _bind("--bind-try", f"{wl_sock}.lock")
    else:
        argv += ["--unsetenv", "WAYLAND_DISPLAY"]
    if profile.x11:
        argv += _bind("--ro-bind-try", X11_SOCK_DIR)
        xauth = os.environ.get("XAUTHORITY", "")
        if xauth and Path(xauth).exists():
            argv += _bind("--ro-bind-try", xauth)
    else:
        argv += ["--unsetenv", "DISPLAY", "--unsetenv", "XAUTHORITY"]
        if profile.wayland:
            for name, value in WAYLAND_ONLY_ENV:
                argv += ["--setenv", name, value]
    return argv


def _session_socket_args(
    profile: BwrapProfile, runtime_dir: str, dbus_proxy_socket: str | None, a11y_socket: str | None = None
) -> list[str]:
    """Audio sockets and the session/system bus (filtered proxy unless explicitly unfiltered)."""
    from blocker.backends.sandbox_launch import session_bus_path

    argv: list[str] = []
    if profile.audio_pipewire:
        # Never pipewire-0-manager: that socket is "unrestricted" (all mics, cameras, screencasts).
        # pipewire-0 offers cameras and running screencasts too, so it takes the camera permission;
        # sound and the microphone work over PulseAudio's socket. (A camera or screen you pick in a
        # portal dialog comes with a connection of its own.)
        argv += _bind("--bind-try", f"{runtime_dir}/pulse")
        if profile.camera:
            argv += _bind("--bind-try", f"{runtime_dir}/pipewire-0")
        argv += _bind("--dev-bind-try", "/dev/snd")
    bus_dst = f"{runtime_dir}/bus"
    if profile.dbus_session and profile.dbus_unfiltered:
        argv += _bind("--bind-try", session_bus_path() or bus_dst, bus_dst)
        argv += ["--setenv", "DBUS_SESSION_BUS_ADDRESS", f"unix:path={bus_dst}"]
    elif profile.dbus_session and dbus_proxy_socket:
        argv += _bind("--bind", dbus_proxy_socket, bus_dst)
        argv += ["--setenv", "DBUS_SESSION_BUS_ADDRESS", f"unix:path={bus_dst}"]
    else:
        argv += ["--unsetenv", "DBUS_SESSION_BUS_ADDRESS"]
    if a11y_socket:
        argv += _bind("--bind", a11y_socket, f"{runtime_dir}/blocker-a11y")
        argv += ["--setenv", "AT_SPI_BUS_ADDRESS", f"unix:path={runtime_dir}/blocker-a11y"]
    if profile.dbus_system:
        argv += _bind("--bind-try", "/run/dbus/system_bus_socket")
    return argv


def _home_args(profile: BwrapProfile, ensure_dirs: bool) -> list[str]:
    """Home isolation, secret masking, XDG folder access and extra binds."""
    home_path = Path.home()
    home = str(home_path)
    argv: list[str] = []
    if home_path.parent != Path("/") and os.path.ismount(home_path.parent):
        # /home is its own filesystem on most installs. Keep it a mount point inside the sandbox
        # (holding only this user's folder), or apps that check where their files live, such as
        # KTorrent through KIO, decide the volume is unplugged and refuse to start downloads.
        argv += ["--tmpfs", str(home_path.parent)]
    if profile.home_mode in ("sandbox", "tmpfs"):
        if profile.home_mode == "sandbox":
            sbox_home = SANDBOX_HOMES_DIR / _sanitize_app_id(profile.app_id)
            if ensure_dirs:
                SANDBOX_HOMES_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
                sbox_home.mkdir(parents=True, exist_ok=True, mode=0o700)
            argv += _bind("--bind", str(sbox_home), home)
        else:
            argv += ["--tmpfs", home]
        # GNOME apps keep settings in the shared dconf database, which a separate home doesn't have.
        # Their own file works, and leaves the desktop's settings alone (as in a Flatpak)
        argv += ["--setenv", "GSETTINGS_BACKEND", "keyfile"]
        for rel_cfg in THEME_CONFIG_PATHS:
            src_cfg = home_path / rel_cfg
            if src_cfg.exists():
                argv += _bind("--ro-bind-try", str(src_cfg))
    elif profile.home_mode == "real_ro":
        argv += _bind("--ro-bind", home)
        if profile.hide_others:  # your files are read-only, the app's own settings aren't
            for path in (*(home_path / rel for rel in hidden_home.WRITABLE), *hidden_home.own(profile, home_path)):
                if path.exists():
                    argv += _bind("--bind", str(path))
    elif profile.home_mode == "real_rw":
        argv += _bind("--bind", home)

    argv += _startup_args(profile, home_path, ensure_dirs)
    real_home = profile.home_mode in ("real_ro", "real_rw")
    if profile.hide_ssh_gpg and real_home:
        for sec_rel in SENSITIVE_HOME_DIRS:
            if (home_path / sec_rel).is_dir():
                argv += ["--tmpfs", str(home_path / sec_rel)]
    if real_home:
        hidden = hidden_paths(profile, home_path)
        for p in hidden:
            argv += ["--tmpfs", str(p)] if p.is_dir() else _bind("--ro-bind", "/dev/null", str(p))
        if profile.hide_others:
            for p, mine in hidden_home.linked_away(profile, hidden, home_path):
                argv += _bind("--bind" if mine else "--ro-bind", str(p))

    for folder, access in profile.xdg_folders.items():
        folder_abs = user_dir(folder, home_path)
        if not folder_abs.exists():
            continue
        if access == "rw":
            argv += _bind("--bind-try", str(folder_abs))
        elif access == "ro":
            argv += _bind("--ro-bind-try", str(folder_abs))
        elif access == "none" and real_home:
            argv += ["--tmpfs", str(folder_abs)]

    if profile.drives != "none":
        for drive in drives.find():
            argv += _bind("--bind-try" if profile.drives == "rw" else "--ro-bind-try", str(drive))
            if profile.hide_others and not drives.GAME_LAUNCHERS & _app_owner_tokens(profile):
                for p in drives.private_on(drive):
                    argv += ["--tmpfs", str(p)]

    for eb in profile.extra_binds:
        raw_hp = eb.host_path.strip()
        if not raw_hp:
            continue
        hp = str(Path(raw_hp).expanduser())
        sp = str(Path(eb.sandbox_path.strip()).expanduser()) if eb.sandbox_path.strip() else hp
        if eb.mode == "tmpfs":
            argv += ["--tmpfs", sp]
        else:
            argv += _bind("--bind-try" if eb.mode == "rw" else "--ro-bind-try", hp, sp)
    return argv


def _env_args(profile: BwrapProfile) -> list[str]:
    from blocker.backends.sandbox_launch import secret_env_names

    argv: list[str] = []
    if profile.clear_env:
        argv.append("--clearenv")
        keep = list(CLEARENV_KEEP)
        if profile.wayland:
            keep.append("WAYLAND_DISPLAY")
        if profile.x11:
            keep += ["DISPLAY", "XAUTHORITY"]
        for kv in keep:
            if kv in os.environ:
                argv += ["--setenv", kv, os.environ[kv]]
    elif profile.scrub_secrets:
        for name in secret_env_names():
            argv += ["--unsetenv", name]
    return argv


def build_bwrap_argv(
    profile: BwrapProfile,
    extra_exec_args: list[str] | None = None,
    ensure_dirs: bool = False,
    *,
    dbus_proxy_socket: str | None = None,
    a11y_socket: str | None = None,
    settings_file: str | None = None,
    seccomp_fd: int | None = None,
    documents_dir: str | None = None,
    links: Sequence[tuple[str, str]] = (),
    wayland_socket: str | None = None,
) -> list[str]:
    """Construct complete bwrap command argv for usrmerge layouts.

    Pure apart from reading the environment and filesystem layout. Live resources (the filtered
    D-Bus proxy socket and the seccomp memfd) are passed in by `sandbox_launch.prepare_launch`.
    """
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    argv: list[str] = ["bwrap"]
    argv += _filesystem_args(profile, runtime_dir)
    argv += _namespace_args(profile)
    argv += _device_args(profile)
    argv += _env_args(profile)
    argv += _display_args(profile, runtime_dir, wayland_socket)
    argv += _session_socket_args(profile, runtime_dir, dbus_proxy_socket, a11y_socket)
    argv += ["--setenv", open_outside.MARKER, "1"]
    if documents_dir:
        # Only this app's documents, where the portal says they are; toolkits use the portal's file
        # chooser when the app can't browse your real home itself
        argv += _bind("--bind", documents_dir, f"{runtime_dir}/doc")
        if profile.home_mode != "real_rw":
            for name, value in PORTAL_ENV:
                argv += ["--setenv", name, value]
    argv += _home_args(profile, ensure_dirs)
    if settings_file and profile.home_mode in ("real_ro", "real_rw"):  # (gsettings.py)
        argv += _bind("--bind", str(Path(settings_file).parent), str(Path.home() / gsettings.FILE.parent))
        argv += ["--setenv", "GSETTINGS_BACKEND", "keyfile"]
        if profile.hide_private and (dconf := Path.home() / ".config" / "dconf").is_dir():
            argv += ["--tmpfs", str(dconf)]  # every other app's settings
    for copy, launcher in links:
        argv += _bind("--ro-bind", copy, launcher)
    if links:  # KDE keeps launchers in a cache, which must not be shared with the real one
        argv += ["--setenv", "KDESYCOCA", str(Path.home() / ".cache" / "ksycoca6_blocker")]
    if seccomp_fd is not None:
        argv += ["--seccomp", str(seccomp_fd)]
    argv += profile.custom_args

    target_argv = launcher_exec.program_argv(profile.exec_cmd) or [profile.app_id]
    return [*argv, "--", *target_argv, *(extra_exec_args or [])]


def format_bwrap_command_preview(profile: BwrapProfile) -> str:
    """Format multi-line human-readable bwrap command preview."""
    from blocker.backends.sandbox_launch import dbus_proxy_available

    proxy_hint = "$XDG_RUNTIME_DIR/blocker/dbus-proxy/<filtered>" if dbus_proxy_available() else None
    argv = build_bwrap_argv(
        profile, ensure_dirs=False, dbus_proxy_socket=proxy_hint, seccomp_fd=3 if profile.seccomp else None
    )
    lines: list[str] = ["bwrap \\"]
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            cmd_tail = " ".join(shlex.quote(x) for x in argv[i + 1 :])
            lines.append(f"  -- {cmd_tail}")
            break
        if tok in ("--ro-bind", "--ro-bind-try", "--bind", "--bind-try", "--dev-bind-try", "--symlink", "--setenv"):
            chunk = argv[i : i + 3]
            i += 3
        elif tok in ("--tmpfs", "--proc", "--dev", "--dir", "--unsetenv", "--seccomp"):
            chunk = argv[i : i + 2]
            i += 2
        elif tok == "--perms":
            chunk = argv[i : i + 4]
            i += 4
        else:
            chunk = [tok]
            i += 1
        quoted = " ".join(shlex.quote(x) for x in chunk)
        lines.append(f"  {quoted} \\")
    return "\n".join(lines)


LOG_DIR = Path.home() / ".local" / "state" / "blocker" / "logs"


@dataclasses.dataclass
class SandboxProcess:
    """A sandboxed app started from the GUI: its runner process, log file and systemd scope."""

    proc: subprocess.Popen[bytes]
    log_path: Path
    unit: str

    def log_tail(self, max_lines: int = 12) -> str:
        with contextlib.suppress(OSError):
            lines = self.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            return "\n".join(lines[-max_lines:]).strip()
        return ""


def scope_unit_name(app_id: str) -> str:
    """systemd scope name following KDE's app-<launcher>-<appid>-<random> convention."""
    safe = "".join(ch if ch.isalnum() or ch in "_.:" else "_" for ch in app_id)[:80] or "app"
    return f"app-blocker-{safe}-{secrets.token_hex(4)}.scope"


def launch_in_bwrap(
    profile: BwrapProfile, extra_args: list[str] | None = None, *, once: bool = False
) -> SandboxProcess:
    """Start the app through blocker-bwrap-exec in its own systemd user scope.

    The runner owns the D-Bus proxy, seccomp filter and Landlock domain for the app's lifetime,
    output goes to a per-app log file (never an undrained pipe), and the app outlives Blocker.
    once = with exactly this profile, whatever is saved for the app, and without saving it.
    """
    runner = _resolve_bwrap_exec_command()
    LOG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    which = ["--app-id", profile.app_id]
    if once:
        fd, path = tempfile.mkstemp(prefix="try-", suffix=".json", dir=LOG_DIR)  # the runner deletes it
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(dataclasses.asdict(profile), fh)
        which = ["--once", path]
    cmd = [runner, *which, "--", *(extra_args or [])]
    unit = scope_unit_name(profile.app_id)
    systemd_run = shutil.which("systemd-run")
    if systemd_run:
        cmd = [systemd_run, "--user", "--scope", "--quiet", "--collect", f"--unit={unit}", "--", *cmd]
    log_path = LOG_DIR / f"{_sanitize_app_id(profile.app_id)}.log"
    env = dict(os.environ, BLOCKER_SCOPE_UNIT=unit if systemd_run else "")
    with log_path.open("wb") as log_fh:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env=env,
        )
    return SandboxProcess(proc=proc, log_path=log_path, unit=unit if systemd_run else "")


def _resolve_bwrap_exec_command() -> str:
    """Use system /usr/bin/blocker-bwrap-exec if installed, else create ~/.local/bin wrapper."""
    sys_bin = shutil.which("blocker-bwrap-exec")
    if sys_bin and sys_bin.startswith("/usr/"):
        return sys_bin
    WRAPPER_BIN.parent.mkdir(parents=True, exist_ok=True)
    py_exe = shlex.quote(sys.executable)
    proj = shlex.quote(str(PROJECT_ROOT))
    script = (
        f'#!/usr/bin/env bash\nexport PYTHONPATH={proj}:${{PYTHONPATH:-}}\nexec {py_exe} -m blocker.bwrap_runner "$@"\n'
    )
    WRAPPER_BIN.write_text(script, encoding="utf-8")
    WRAPPER_BIN.chmod(WRAPPER_BIN.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return str(WRAPPER_BIN)


def install_desktop_override(
    app: DesktopApp,
    profile: BwrapProfile,
    *,
    record_history: bool = True,
    db=None,
) -> Path:
    """Create ~/.local/share/applications/<app>.desktop wrapping Exec in Bubblewrap."""
    prof_file = profile_path_for(profile.app_id)
    prof_existed = prof_file.exists()
    before_prof = prof_file.read_text(encoding="utf-8", errors="replace") if prof_existed else ""

    target_path = USER_APPS_DIR / app.desktop_filename
    desk_existed = target_path.exists()
    before_desk = target_path.read_text(encoding="utf-8", errors="replace") if desk_existed else ""

    save_bwrap_profile(profile, record_history=False)
    runner_cmd = _resolve_bwrap_exec_command()
    USER_APPS_DIR.mkdir(parents=True, exist_ok=True)

    src_path = Path(app.desktop_path)

    # The user's own entry (perhaps the app's only one) is wrapped in place and put back when the app
    # is unwrapped; otherwise Blocker makes a copy of the system's, and deletes it then
    system_entry = system_desktop_file(target_path.name) is not None
    copy = not desk_existed or launcher_exec.made_by_blocker(before_desk, system_entry=system_entry)
    source = f"[Desktop Entry]\nType=Application\nName={app.name}\nIcon={app.icon_name}\nExec={app.exec_line}\n"
    if not copy:
        source = before_desk
    elif src_path.exists():
        source = src_path.read_text(encoding="utf-8", errors="replace")
    source = launcher_exec.unwrapped(source)
    after_desk = launcher_exec.wrap_entry(source, runner_cmd, app.app_id, app.exec_line, copy=copy)
    target_path.write_text(after_desk, encoding="utf-8")
    dbus_services.sync()
    _refresh_desktop_db()
    _set_policy_sandbox(profile.app_id, "every-launch")
    from blocker.backends.autostart_wrap import wrap_autostart

    wrap_autostart(app, record_history=record_history, db=db)  # the copy that starts at login too

    if record_history:
        from blocker.backends.history_db import HistoryDB

        after_prof = prof_file.read_text(encoding="utf-8", errors="replace") if prof_file.exists() else ""
        if before_prof != after_prof or before_desk != after_desk:
            hist = db or HistoryDB()
            hist.record_bwrap_change(
                app_id=profile.app_id,
                title=f"Enabled sandboxed .desktop launcher for {app.name}",
                profile_file=prof_file,
                existed_before=prof_existed,
                before_profile_json=before_prof,
                after_profile_json=after_prof,
                desktop_file=target_path,
                desktop_existed_before=desk_existed,
                before_desktop_text=before_desk,
                after_desktop_text=after_desk,
            )
    return target_path


def _set_policy_sandbox(app_id: str, mode: str) -> None:
    from blocker import policy, policy_render

    if policy_render.policy_enabled():
        with contextlib.suppress(policy.PolicyError, OSError):
            policy_render.set_user_sandbox(app_id, mode)


def remove_desktop_override(
    desktop_filename: str,
    *,
    app_id: str = "",
    record_history: bool = True,
    keep_policy: bool = False,
    db=None,
) -> bool:
    """Make an app's menu entry start it outside the sandbox again, as before. keep_policy = its
    policy still asks for the sandbox, for `blockerctl apply` to put back."""
    target = USER_APPS_DIR / desktop_filename
    if not target.exists():
        return False
    with contextlib.suppress(OSError):
        txt = target.read_text(encoding="utf-8", errors="replace")
        if "X-Blocker-Bwrap=true" in txt:
            system_entry = system_desktop_file(target.name) is not None
            copy = launcher_exec.made_by_blocker(txt, system_entry=system_entry)
            after = "" if copy else launcher_exec.unwrapped(txt)
            if after:
                launcher_exec.write(target, after)
            else:
                target.unlink()
            dbus_services.sync()
            _refresh_desktop_db()
            if not keep_policy:
                _set_policy_sandbox(app_id or desktop_filename.removesuffix(".desktop"), "on-demand")
            from blocker.backends.autostart_wrap import unwrap_autostart

            unwrap_autostart(app_id or desktop_filename.removesuffix(".desktop"), record_history=record_history, db=db)
            if record_history:
                from blocker.backends.history_db import HistoryDB

                aid = app_id or desktop_filename.removesuffix(".desktop")
                pf = profile_path_for(aid)
                pf_exists = pf.exists()
                pf_txt = pf.read_text(encoding="utf-8", errors="replace") if pf_exists else ""
                hist = db or HistoryDB()
                hist.record_bwrap_change(
                    app_id=aid,
                    title=f"Disabled sandboxed .desktop launcher for {aid}",
                    profile_file=pf,
                    existed_before=pf_exists,
                    before_profile_json=pf_txt,
                    after_profile_json=pf_txt,
                    desktop_file=target,
                    desktop_existed_before=True,
                    before_desktop_text=txt,
                    after_desktop_text=after,
                )
            return True
    return False


def _refresh_desktop_db() -> None:
    if shutil.which("update-desktop-database"):
        subprocess.run(
            ["update-desktop-database", str(USER_APPS_DIR)],
            capture_output=True,
            timeout=5,
            check=False,
        )
    if shutil.which("kbuildsycoca6"):
        subprocess.Popen(
            ["kbuildsycoca6", "--noincremental"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
