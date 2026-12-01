"""Bubblewrap (bwrap) per-app sandbox profile storage, command builder, launcher, and .desktop manager."""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
from pathlib import Path

from blocker.backends.desktop_apps import strip_desktop_field_codes
from blocker.models import BwrapExtraBind, BwrapProfile, DesktopApp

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

BWRAP_PRESETS: tuple[tuple[str, str, str], ...] = (
    (
        "offline_local",
        "Offline Local App",
        "No network, stripped host groups, persistent sandbox home, Wayland only (no X11/camera/USB)",
    ),
    (
        "browser_electron",
        "Browser / Electron",
        "Network allowed, stripped host groups, persistent sandbox home, Wayland + PipeWire + GPU, Downloads rw",
    ),
    (
        "gpu_media",
        "GPU / Media Viewer",
        "No network, stripped host groups, persistent sandbox home, Wayland + PipeWire + GPU, Pictures/Videos/Music ro",
    ),
    (
        "strict_ephemeral",
        "Strict Ephemeral (tmpfs)",
        "No network, stripped groups, --clearenv, wiped tmpfs home, Wayland only (no X11/GPU/audio/D-Bus)",
    ),
)


def apply_bwrap_preset(profile: BwrapProfile, preset_id: str) -> BwrapProfile:
    """Return a copy of `profile` configured with one of the built-in quick-harden presets."""
    out = dataclasses.replace(profile, xdg_folders=dict(profile.xdg_folders))
    none_xdg = dict.fromkeys(("Downloads", "Documents", "Pictures", "Music", "Videos", "Desktop"), "none")

    if preset_id == "offline_local":
        out.share_net = False
        out.unshare_user = True
        out.unshare_ipc = True
        out.unshare_pid = True
        out.unshare_uts = True
        out.clear_env = False
        out.wayland = True
        out.x11 = False
        out.audio_pipewire = False
        out.dbus_session = True
        out.dbus_system = False
        out.gpu_dri = False
        out.camera = False
        out.usb_devices = False
        out.home_mode = "sandbox"
        out.hide_ssh_gpg = True
        out.xdg_folders = {**none_xdg, "Documents": "rw"}  # type: ignore[assignment]
    elif preset_id == "browser_electron":
        out.share_net = True
        out.unshare_user = True
        out.unshare_ipc = True
        out.unshare_pid = True
        out.unshare_uts = True
        out.clear_env = False
        out.wayland = True
        out.x11 = False
        out.audio_pipewire = True
        out.dbus_session = True
        out.dbus_system = False
        out.gpu_dri = True
        out.camera = False
        out.usb_devices = False
        out.home_mode = "sandbox"
        out.hide_ssh_gpg = True
        out.xdg_folders = {**none_xdg, "Downloads": "rw"}  # type: ignore[assignment]
    elif preset_id == "gpu_media":
        out.share_net = False
        out.unshare_user = True
        out.unshare_ipc = True
        out.unshare_pid = True
        out.unshare_uts = True
        out.clear_env = False
        out.wayland = True
        out.x11 = False
        out.audio_pipewire = True
        out.dbus_session = True
        out.dbus_system = False
        out.gpu_dri = True
        out.camera = False
        out.usb_devices = False
        out.home_mode = "sandbox"
        out.hide_ssh_gpg = True
        out.xdg_folders = {**none_xdg, "Pictures": "ro", "Videos": "ro", "Music": "ro"}  # type: ignore[assignment]
    elif preset_id == "strict_ephemeral":
        out.share_net = False
        out.unshare_user = True
        out.unshare_ipc = True
        out.unshare_pid = True
        out.unshare_uts = True
        out.clear_env = True
        out.wayland = True
        out.x11 = False
        out.audio_pipewire = False
        out.dbus_session = False
        out.dbus_system = False
        out.gpu_dri = False
        out.camera = False
        out.usb_devices = False
        out.home_mode = "tmpfs"
        out.hide_ssh_gpg = True
        out.xdg_folders = none_xdg  # type: ignore[assignment]
    else:
        raise ValueError(f"Unknown Bubblewrap preset: {preset_id}")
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


def load_bwrap_profile(app: DesktopApp) -> BwrapProfile:
    """Load saved BwrapProfile for an app, or return sensible KDE/Wayland defaults."""
    p = profile_path_for(app.app_id)
    if p.exists():
        with contextlib.suppress(OSError, json.JSONDecodeError, TypeError, ValueError):
            data = json.loads(p.read_text(encoding="utf-8"))
            extra = [
                BwrapExtraBind(
                    host_path=eb.get("host_path", ""),
                    sandbox_path=eb.get("sandbox_path", ""),
                    mode=eb.get("mode", "ro"),
                )
                for eb in data.get("extra_binds", [])
                if eb.get("host_path")
            ]
            default_xdg = {
                "Downloads": "rw",
                "Documents": "none",
                "Pictures": "none",
                "Music": "none",
                "Videos": "none",
                "Desktop": "none",
            }
            default_xdg.update(data.get("xdg_folders", {}))

            return BwrapProfile(
                app_id=data.get("app_id", app.app_id),
                app_name=data.get("app_name", app.name),
                exec_cmd=data.get("exec_cmd", app.exec_line),
                desktop_filename=data.get("desktop_filename", app.desktop_filename),
                share_net=bool(data.get("share_net", True)),
                unshare_user=bool(data.get("unshare_user", False)),
                unshare_ipc=bool(data.get("unshare_ipc", True)),
                unshare_pid=bool(data.get("unshare_pid", True)),
                unshare_uts=bool(data.get("unshare_uts", True)),
                die_with_parent=bool(data.get("die_with_parent", True)),
                new_session=bool(data.get("new_session", False)),
                wayland=bool(data.get("wayland", True)),
                x11=bool(data.get("x11", os.environ.get("XDG_SESSION_TYPE", "").lower() != "wayland")),
                audio_pipewire=bool(data.get("audio_pipewire", True)),
                dbus_session=bool(data.get("dbus_session", True)),
                dbus_system=bool(data.get("dbus_system", False)),
                gpu_dri=bool(data.get("gpu_dri", True)),
                camera=bool(data.get("camera", False)),
                usb_devices=bool(data.get("usb_devices", False)),
                home_mode=data.get("home_mode", "sandbox"),
                mount_opt_ro=bool(data.get("mount_opt_ro", True)),
                mount_etc_ro=bool(data.get("mount_etc_ro", True)),
                hide_ssh_gpg=bool(data.get("hide_ssh_gpg", True)),
                clear_env=bool(data.get("clear_env", False)),
                xdg_folders=default_xdg,  # type: ignore[arg-type]
                extra_binds=extra,
                custom_args=list(data.get("custom_args", [])),
            )

    on_wayland = os.environ.get("XDG_SESSION_TYPE", "").lower() == "wayland"
    return BwrapProfile(
        app_id=app.app_id,
        app_name=app.name,
        exec_cmd=app.exec_line,
        desktop_filename=app.desktop_filename,
        wayland=True,
        x11=not on_wayland,
    )


def load_bwrap_profile_by_id(app_id: str) -> BwrapProfile | None:
    p = profile_path_for(app_id)
    if not p.exists():
        return None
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


def build_bwrap_argv(
    profile: BwrapProfile,
    extra_exec_args: list[str] | None = None,
    ensure_dirs: bool = False,
) -> list[str]:
    """Construct complete bwrap command argv for usrmerge layouts."""
    uid = os.getuid()
    home_path = Path.home()
    home = str(home_path)
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{uid}")

    argv: list[str] = ["bwrap"]

    argv.extend(["--ro-bind", "/usr", "/usr"])
    for link_str in ("/bin", "/sbin", "/lib", "/lib64"):
        lp = Path(link_str)
        if lp.is_symlink():
            argv.extend(["--symlink", str(lp.readlink()), link_str])
        elif lp.is_dir():
            argv.extend(["--ro-bind-try", link_str, link_str])

    argv.extend(["--proc", "/proc", "--dev", "/dev", "--tmpfs", CONTAINER_TMP])
    argv.extend(["--tmpfs", "/run", "--perms", "0700", "--dir", runtime_dir])
    argv.extend(["--ro-bind-try", "/var/cache/fontconfig", "/var/cache/fontconfig"])
    argv.extend(["--ro-bind-try", "/usr/share", "/usr/share"])

    if profile.mount_etc_ro:
        argv.extend(["--ro-bind-try", "/etc", "/etc"])
    else:
        for minimal_etc in ("/etc/ld.so.cache", "/etc/localtime", "/etc/resolv.conf", "/etc/ssl", "/etc/fonts"):
            argv.extend(["--ro-bind-try", minimal_etc, minimal_etc])

    if profile.mount_opt_ro and Path("/opt").exists():
        argv.extend(["--ro-bind-try", "/opt", "/opt"])

    argv.append("--share-net" if profile.share_net else "--unshare-net")
    if profile.unshare_user:
        argv.append("--unshare-user")
    if profile.unshare_ipc:
        argv.append("--unshare-ipc")
    if profile.unshare_pid:
        argv.append("--unshare-pid")
    if profile.unshare_uts:
        argv.append("--unshare-uts")
    if profile.die_with_parent:
        argv.append("--die-with-parent")
    if profile.new_session:
        argv.append("--new-session")

    dev_dir = Path("/dev")
    if profile.gpu_dri:
        argv.extend(["--dev-bind-try", "/dev/dri", "/dev/dri"])
        argv.extend(["--ro-bind-try", "/sys/dev/char", "/sys/dev/char"])
        argv.extend(["--ro-bind-try", "/sys/devices", "/sys/devices"])
        for nv_dev in sorted(dev_dir.glob("nvidia*")):
            s_nv = str(nv_dev)
            argv.extend(["--dev-bind-try", s_nv, s_nv])

    if profile.camera:
        for vdev in sorted(dev_dir.glob("video*")):
            s_vd = str(vdev)
            argv.extend(["--dev-bind-try", s_vd, s_vd])
        argv.extend(["--ro-bind-try", "/sys/class/video4linux", "/sys/class/video4linux"])

    if profile.usb_devices:
        argv.extend(["--dev-bind-try", "/dev/bus/usb", "/dev/bus/usb"])

    wayland_disp = os.environ.get("WAYLAND_DISPLAY", "wayland-0")
    if profile.wayland:
        wl_sock = f"{runtime_dir}/{wayland_disp}"
        argv.extend(["--bind-try", wl_sock, wl_sock])
        if Path(f"{wl_sock}.lock").exists():
            argv.extend(["--bind-try", f"{wl_sock}.lock", f"{wl_sock}.lock"])
    else:
        argv.extend(["--unsetenv", "WAYLAND_DISPLAY"])

    if profile.x11:
        argv.extend(["--ro-bind-try", X11_SOCK_DIR, X11_SOCK_DIR])
        xauth = os.environ.get("XAUTHORITY", "")
        if xauth and Path(xauth).exists():
            argv.extend(["--ro-bind-try", xauth, xauth])
    else:
        argv.extend(["--unsetenv", "DISPLAY", "--unsetenv", "XAUTHORITY"])
        if profile.wayland:
            argv.extend(
                [
                    "--setenv",
                    "QT_QPA_PLATFORM",
                    "wayland",
                    "--setenv",
                    "GDK_BACKEND",
                    "wayland",
                    "--setenv",
                    "ELECTRON_OZONE_PLATFORM_HINT",
                    "wayland",
                    "--setenv",
                    "MOZ_ENABLE_WAYLAND",
                    "1",
                ]
            )

    if profile.audio_pipewire:
        for pw_sock in ("pipewire-0", "pipewire-0-manager", "pulse"):
            cand = f"{runtime_dir}/{pw_sock}"
            argv.extend(["--bind-try", cand, cand])
        argv.extend(["--dev-bind-try", "/dev/snd", "/dev/snd"])

    if profile.dbus_session:
        bus_sock = f"{runtime_dir}/bus"
        argv.extend(["--bind-try", bus_sock, bus_sock])
    else:
        argv.extend(["--unsetenv", "DBUS_SESSION_BUS_ADDRESS"])

    if profile.dbus_system:
        argv.extend(["--bind-try", "/run/dbus/system_bus_socket", "/run/dbus/system_bus_socket"])

    if profile.home_mode == "sandbox":
        sbox_home = SANDBOX_HOMES_DIR / _sanitize_app_id(profile.app_id)
        if ensure_dirs:
            SANDBOX_HOMES_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
            sbox_home.mkdir(parents=True, exist_ok=True, mode=0o700)
        argv.extend(["--bind", str(sbox_home), home])
        for rel_cfg in THEME_CONFIG_PATHS:
            src_cfg = home_path / rel_cfg
            if src_cfg.exists():
                s_cfg = str(src_cfg)
                argv.extend(["--ro-bind-try", s_cfg, s_cfg])
    elif profile.home_mode == "tmpfs":
        argv.extend(["--tmpfs", home])
        for rel_cfg in THEME_CONFIG_PATHS:
            src_cfg = home_path / rel_cfg
            if src_cfg.exists():
                s_cfg = str(src_cfg)
                argv.extend(["--ro-bind-try", s_cfg, s_cfg])
    elif profile.home_mode == "real_ro":
        argv.extend(["--ro-bind", home, home])
    elif profile.home_mode == "real_rw":
        argv.extend(["--bind", home, home])

    if profile.hide_ssh_gpg and profile.home_mode in ("real_ro", "real_rw"):
        for sec_rel in SENSITIVE_HOME_DIRS:
            sec_abs = home_path / sec_rel
            if sec_abs.is_dir():
                argv.extend(["--tmpfs", str(sec_abs)])

    for folder, access in profile.xdg_folders.items():
        folder_abs = home_path / folder
        if not folder_abs.exists():
            continue
        s_fld = str(folder_abs)
        if access == "rw":
            argv.extend(["--bind-try", s_fld, s_fld])
        elif access == "ro":
            argv.extend(["--ro-bind-try", s_fld, s_fld])
        elif access == "none" and profile.home_mode in ("real_ro", "real_rw"):
            argv.extend(["--tmpfs", s_fld])

    for eb in profile.extra_binds:
        raw_hp = eb.host_path.strip()
        if not raw_hp:
            continue
        hp = str(Path(raw_hp).expanduser())
        sp = str(Path(eb.sandbox_path.strip()).expanduser()) if eb.sandbox_path.strip() else hp
        if eb.mode == "tmpfs":
            argv.extend(["--tmpfs", sp])
        elif eb.mode == "rw":
            argv.extend(["--bind-try", hp, sp])
        else:
            argv.extend(["--ro-bind-try", hp, sp])

    if profile.clear_env:
        argv.append("--clearenv")
        keep_vars = [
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
        ]
        if profile.wayland:
            keep_vars.append("WAYLAND_DISPLAY")
        if profile.x11:
            keep_vars.extend(["DISPLAY", "XAUTHORITY"])
        if profile.dbus_session:
            keep_vars.append("DBUS_SESSION_BUS_ADDRESS")
        for kv in keep_vars:
            if kv in os.environ:
                argv.extend(["--setenv", kv, os.environ[kv]])

    if profile.custom_args:
        argv.extend(profile.custom_args)

    target_argv = strip_desktop_field_codes(profile.exec_cmd)
    if not target_argv:
        target_argv = [profile.app_id]
    if extra_exec_args:
        target_argv.extend(extra_exec_args)

    argv.append("--")
    argv.extend(target_argv)
    return argv


def format_bwrap_command_preview(profile: BwrapProfile) -> str:
    """Format multi-line human-readable bwrap command preview."""
    argv = build_bwrap_argv(profile, ensure_dirs=False)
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
        elif tok in ("--tmpfs", "--proc", "--dev", "--dir", "--unsetenv"):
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


def launch_in_bwrap(profile: BwrapProfile, extra_args: list[str] | None = None) -> subprocess.Popen[bytes]:
    """Spawn the configured application inside its Bubblewrap sandbox."""
    argv = build_bwrap_argv(profile, extra_exec_args=extra_args, ensure_dirs=True)
    return subprocess.Popen(
        argv,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )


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

    field_code = ""
    for code in ("%U", "%u", "%F", "%f"):
        if code in app.exec_line:
            field_code = f" {code}"
            break

    wrapped_exec = f"{shlex.quote(runner_cmd)} --app-id {shlex.quote(app.app_id)} --{field_code}"

    if src_path.exists():
        raw_lines = src_path.read_text(encoding="utf-8", errors="replace").splitlines()
    else:
        raw_lines = [
            "[Desktop Entry]",
            "Type=Application",
            f"Name={app.name}",
            f"Icon={app.icon_name}",
            f"Exec={app.exec_line}",
        ]

    out_lines: list[str] = []
    in_main_entry = False
    replaced_main_exec = False
    existing_actions = ""

    for line in raw_lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_main_entry:
                out_lines.extend(_build_entry_footer(app.exec_line, existing_actions))
            in_main_entry = stripped == "[Desktop Entry]"
            out_lines.append(line)
            continue

        if in_main_entry:
            if stripped.startswith(("X-Blocker-Bwrap=", "X-Blocker-Orig-Exec=")):
                continue
            if stripped.startswith("Actions="):
                existing_actions = stripped.split("=", 1)[1].strip()
                continue
            if stripped.startswith("Exec=") and not replaced_main_exec:
                out_lines.append(f"Exec={wrapped_exec}")
                replaced_main_exec = True
                continue
            if stripped.startswith("DBusActivatable="):
                out_lines.append("DBusActivatable=false")
                continue

        out_lines.append(line)

    if in_main_entry:
        out_lines.extend(_build_entry_footer(app.exec_line, existing_actions))

    if "[Desktop Action BlockerUnsandboxed]" not in "\n".join(out_lines):
        out_lines.extend(
            [
                "",
                "[Desktop Action BlockerUnsandboxed]",
                "Name=Launch Without Blocker Sandbox",
                f"Exec={app.exec_line}",
            ]
        )

    after_desk = "\n".join(out_lines) + "\n"
    target_path.write_text(after_desk, encoding="utf-8")
    _refresh_desktop_db()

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


def _build_entry_footer(orig_exec: str, existing_actions: str) -> list[str]:
    acts = [a for a in existing_actions.split(";") if a and a != "BlockerUnsandboxed"]
    acts.append("BlockerUnsandboxed")
    return [
        "X-Blocker-Bwrap=true",
        f"X-Blocker-Orig-Exec={orig_exec}",
        f"Actions={';'.join(acts)};",
    ]


def remove_desktop_override(
    desktop_filename: str,
    *,
    app_id: str = "",
    record_history: bool = True,
    db=None,
) -> bool:
    target = USER_APPS_DIR / desktop_filename
    if not target.exists():
        return False
    with contextlib.suppress(OSError):
        txt = target.read_text(encoding="utf-8", errors="replace")
        if "X-Blocker-Bwrap=true" in txt:
            target.unlink()
            _refresh_desktop_db()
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
                    after_desktop_text="",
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
