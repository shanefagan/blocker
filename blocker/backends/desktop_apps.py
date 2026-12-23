"""Desktop application scanner and cross-linker for AppArmor, UFW, Bubblewrap, and Network Intelligence."""

from __future__ import annotations

import configparser
import contextlib
import json
import os
import shlex
import shutil
import xml.etree.ElementTree as ET  # nosec B405
from pathlib import Path

from blocker import APP_ID
from blocker.backends import media_intel, selinux, wayland_context
from blocker.backends.autostart_intel import match_background_units_for_app, scan_background_units
from blocker.backends.display_intel import scan_display_sessions_by_exe
from blocker.backends.mac import detect_mac_support
from blocker.backends.net_intel import (
    analyze_app_network,
    match_exe_keys,
    resolve_wrapper_targets,
    scan_live_sockets_by_exe,
    update_observed_history,
)
from blocker.backends.portal_intel import match_portal_grants_for_app, scan_all_portal_grants
from blocker.backends.priv_intel import (
    analyze_app_privilege,
    get_current_user_context,
    load_polkit_action_index,
)
from blocker.models import (
    AppArmorProfile,
    BackgroundHelperEntry,
    DesktopApp,
    EbpfExeTraffic,
    PortalGrantEntry,
    UfwAppPreset,
)


def _xdg_data_dirs() -> list[Path]:
    """$XDG_DATA_DIRS (spec default /usr/local/share:/usr/share), skipping Flatpak/Snap exports."""
    raw = os.environ.get("XDG_DATA_DIRS", "").strip() or "/usr/local/share:/usr/share"
    out: list[Path] = []
    for part in raw.split(":"):
        if not part.startswith("/") or "flatpak" in part or "/snapd/" in part:
            continue  # sandboxed packages have their own permission tooling (Flatseal)
        d = Path(part) / "applications"
        try:
            d.stat()
        except FileNotFoundError:
            pass
        except OSError:
            continue  # someone else's, in the environment by mistake (`su` keeps root's)
        if d not in out:
            out.append(d)
    for fallback in (Path("/usr/share/applications"), Path("/usr/local/share/applications")):
        if fallback not in out:
            out.append(fallback)
    return out


SYSTEM_APPS_DIRS = tuple(_xdg_data_dirs())
USER_APPS_DIR = Path.home() / ".local" / "share" / "applications"
BWRAP_CONFIG_DIR = Path.home() / ".config" / "blocker" / "bwrap"
KMENUEDIT_MENU_FILE = Path.home() / ".config" / "menus" / "applications-kmenuedit.menu"


def _is_valid_executable(cmd_or_path: str) -> bool:
    """Return True if a .desktop Exec/TryExec target actually exists on disk or in PATH."""
    s = cmd_or_path.strip()
    if not s:
        return False
    p = Path(s).expanduser()
    if p.is_absolute():
        return p.is_file()
    return shutil.which(s) is not None


def load_kmenuedit_hidden_desktops(menu_path: Path = KMENUEDIT_MENU_FILE) -> set[str]:
    """Return `.desktop` filenames deleted/hidden via KDE Menu Editor (`.hidden` menu)."""
    hidden: set[str] = set()
    if not menu_path.is_file():
        return hidden
    with contextlib.suppress(OSError, ET.ParseError):
        root = ET.fromstring(menu_path.read_text(encoding="utf-8", errors="replace"))  # noqa: S314  # nosec B314
        for menu in root.findall("Menu"):
            name_el = menu.find("Name")
            if name_el is not None and (name_el.text or "").strip() == ".hidden":
                for inc in menu.findall("Include"):
                    for fn in inc.findall("Filename"):
                        if fn.text and fn.text.strip():
                            hidden.add(fn.text.strip())
    return hidden


def _clean_exec_to_binary(exec_line: str) -> tuple[str, str]:
    """Extract binary path and binary basename from a .desktop Exec= string."""
    if not exec_line.strip():
        return "", ""
    try:
        parts = shlex.split(exec_line)
    except ValueError:
        parts = exec_line.split()

    idx = 0
    while idx < len(parts):
        tok = parts[idx]
        if Path(tok).name == "env" or ("=" in tok and not tok.startswith("/")):
            idx += 1
            continue
        break

    if idx >= len(parts):
        return "", ""

    cmd = parts[idx]
    p_cmd = Path(cmd)
    resolved = cmd if p_cmd.is_absolute() else (shutil.which(cmd) or cmd)
    return resolved, p_cmd.name


def _profile_matches_app(profile: AppArmorProfile, app: DesktopApp) -> bool:
    bin_name = app.binary_name.lower()
    app_stem = app.app_id.lower().split(".")[-1]
    prof_file = profile.filename.lower().removesuffix(".apparmor.d")
    prof_name = profile.profile_name.lower()

    if not bin_name:
        return False

    if prof_file in (bin_name, f"usr.bin.{bin_name}", f"bin.{bin_name}"):
        return True
    if prof_name == bin_name or (len(app_stem) >= 4 and prof_name == app_stem):
        return True

    att = profile.attachment.lower()
    if att and app.binary_path:
        bpath = app.binary_path.lower()
        if bpath in att or (
            f"/{bin_name}" in att
            and bin_name not in ("sh", "bash", "python", "python3", "env")
            and (
                att.endswith(f"/{bin_name}")
                or f"/{bin_name}{{" in att
                or f"/{bin_name} " in att
                or f"/{bin_name}}}" in att
            )
        ):
            return True
    return False


def _preset_matches_app(preset: UfwAppPreset, app: DesktopApp) -> bool:
    haystacks = {
        app.name.lower().replace(" ", ""),
        app.binary_name.lower().replace("-", ""),
        app.app_id.lower().split(".")[-1].replace("-", ""),
    }
    haystacks.discard("")
    p_name = preset.name.lower().replace(" ", "").replace("-", "")
    p_title = preset.title.lower().replace(" ", "").replace("-", "")
    return any(len(h) >= 4 and (h in (p_name, p_title) or h in p_name or p_name in h) for h in haystacks)


def _norm_exec(cmd: str) -> str:
    return " ".join(cmd.split())


def _main_exec(desktop_path: Path) -> str:
    """Exec= of a desktop file's main entry, or "" when unreadable."""
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        cp.read(desktop_path, encoding="utf-8")
        return cp["Desktop Entry"].get("Exec", "").strip()
    except (OSError, KeyError, configparser.Error):
        return ""


def _saved_exec_cmd(cfg_path: Path) -> str:
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        return str(data.get("exec_cmd", "") or "") if isinstance(data, dict) else ""
    except (OSError, json.JSONDecodeError):
        return ""


def stale_launcher(*, wrapped: bool, orig_exec: str, exec_line: str, system_exec: str, saved_exec: str) -> str:
    """The current system command when Blocker's copy of it is out of date, else ""."""
    current = system_exec if wrapped and system_exec else exec_line
    if wrapped and system_exec and orig_exec and _norm_exec(system_exec) != _norm_exec(orig_exec):
        return current
    if saved_exec and current and _norm_exec(saved_exec) != _norm_exec(current):
        return current
    return ""


def _read_saved_bwrap_flags(cfg_path: Path) -> tuple[bool, bool]:
    if not cfg_path.exists():
        return True, False
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        return bool(data.get("share_net", True)), bool(data.get("unshare_user", False))
    except (OSError, json.JSONDecodeError):
        return True, False


def _policy_view(app_id: str, binary: str, shares_net: bool, unshares_user: bool) -> tuple[str, bool, bool, bool]:
    """(policy sandbox mode, explicit policy?, shares network, drops groups) with policy files applied."""
    from blocker import policy, policy_render

    if not policy_render.policy_enabled():
        return "", False, shares_net, unshares_user
    try:
        res = policy_render.resolve(app_id, binary)
    except (policy.PolicyError, OSError):
        return "", False, shares_net, unshares_user
    net = res.value("network")
    groups = res.value("isolation.groups")
    return (
        str(res.value("sandbox", "")) if res.explicit else "",
        res.explicit,
        shares_net if net is None else net != "block",
        unshares_user if groups is None else groups == "drop",
    )


def system_desktop_file(filename: str) -> Path | None:
    """The distribution's menu entry of this name, whatever the user has on top of it."""
    return next((d / filename for d in SYSTEM_APPS_DIRS if (d / filename).is_file()), None)


def find_desktop_entry(app_id: str) -> DesktopApp | None:
    """A bare DesktopApp (name, Exec, Terminal) for one desktop ID, without the full discovery scan."""
    filename = f"{app_id}.desktop"
    for d in (USER_APPS_DIR, *SYSTEM_APPS_DIRS):
        path = d / filename
        if not path.is_file():
            continue
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            cp.read(path, encoding="utf-8")
            sec = cp["Desktop Entry"]
        except (OSError, KeyError, configparser.Error):
            continue
        exec_line = sec.get("X-Blocker-Orig-Exec", "").strip() or sec.get("Exec", "").strip()
        if not exec_line:
            continue
        bin_path, bin_name = _clean_exec_to_binary(exec_line)
        cats = [c.strip() for c in sec.get("Categories", "").split(";") if c.strip()]
        return DesktopApp(
            app_id=app_id,
            desktop_filename=filename,
            desktop_path=str(path),
            name=sec.get("Name", app_id).strip(),
            exec_line=exec_line,
            binary_path=bin_path,
            binary_name=bin_name,
            categories=cats,
            terminal=sec.get("Terminal", "false").lower() == "true",
            is_bwrap_overridden=sec.get("X-Blocker-Bwrap", "").lower() == "true",
        )
    return None


def _desktop_file_index() -> tuple[dict[str, Path], dict[str, Path]]:
    """(every desktop file by name, the user's own copies by name); earlier XDG_DATA_DIRS win."""
    desktop_files: dict[str, Path] = {}
    for sdir in reversed(SYSTEM_APPS_DIRS):
        if sdir.exists():
            for p in sorted(sdir.glob("*.desktop")):
                desktop_files[p.name] = p
    user_overrides: dict[str, Path] = {}
    if USER_APPS_DIR.exists():
        for p in sorted(USER_APPS_DIR.glob("*.desktop")):
            user_overrides[p.name] = p
            desktop_files.setdefault(p.name, p)
    return desktop_files, user_overrides


def _read_entry(filename: str, sys_path: Path, active_path: Path, include_nodisplay: bool) -> DesktopApp | None:
    """A DesktopApp from one launcher, or None for entries Blocker doesn't list (hidden, Flatpak, broken)."""
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        cp.read(active_path, encoding="utf-8")
    except (OSError, configparser.Error):
        return None
    if "Desktop Entry" not in cp:
        return None
    sec = cp["Desktop Entry"]
    if sec.get("Type", "Application") != "Application" or sec.get("Hidden", "false").lower() == "true":
        return None
    if not include_nodisplay and sec.get("NoDisplay", "false").lower() == "true":
        return None
    try_exec = sec.get("TryExec", "").strip()
    if try_exec and not _is_valid_executable(try_exec):
        return None

    is_overridden = sec.get("X-Blocker-Bwrap", "false").lower() == "true"
    orig_exec = sec.get("X-Blocker-Orig-Exec", "").strip()
    exec_line = orig_exec if (is_overridden and orig_exec) else sec.get("Exec", "").strip()
    if not exec_line or "flatpak run" in exec_line or "steam://rungameid/" in exec_line:
        return None
    app_id = filename.removesuffix(".desktop")
    bin_path, bin_name = _clean_exec_to_binary(exec_line)
    if not _is_valid_executable(bin_path):
        return None

    bwrap_cfg = BWRAP_CONFIG_DIR / f"{app_id.replace('/', '_')}.json"
    shares_net, unshares_user = _read_saved_bwrap_flags(bwrap_cfg)
    policy_sandbox, has_policy, shares_net, unshares_user = _policy_view(app_id, bin_name, shares_net, unshares_user)
    has_saved_bwrap = bwrap_cfg.exists() or has_policy
    app = DesktopApp(
        app_id=app_id,
        desktop_filename=filename,
        desktop_path=str(sys_path),
        name=sec.get("Name", app_id).strip(),
        generic_name=sec.get("GenericName", "").strip(),
        comment=sec.get("Comment", "").strip(),
        icon_name=sec.get("Icon", "application-x-executable").strip(),
        exec_line=exec_line,
        binary_path=bin_path,
        binary_name=bin_name,
        categories=[c.strip() for c in sec.get("Categories", "").split(";") if c.strip()],
        mime_types=[m.strip() for m in sec.get("MimeType", "").split(";") if m.strip()],
        terminal=sec.get("Terminal", "false").lower() == "true",
        is_bwrap_overridden=is_overridden,
        has_saved_bwrap=has_saved_bwrap,
        bwrap_shares_net=shares_net,
        bwrap_unshares_user=unshares_user,
        policy_sandbox=policy_sandbox,
    )
    if is_overridden or has_saved_bwrap:
        app.launcher_stale = stale_launcher(
            wrapped=is_overridden,
            orig_exec=orig_exec,
            exec_line=exec_line,
            system_exec=_main_exec(sys_path) if active_path != sys_path else "",
            saved_exec=_saved_exec_cmd(bwrap_cfg) if has_saved_bwrap else "",
        )
    return app


def _attach_runtime(app: DesktopApp, running_by_exe: dict, display_sessions: dict) -> None:
    """Running PIDs and the display protocol the app's windows use."""
    if not app.binary_path:
        return
    targets = resolve_wrapper_targets(app.binary_path)
    keys = match_exe_keys(app.binary_path, app.binary_name, running_by_exe, wrapper_targets=targets)
    app.running_pids = [pid for k in keys for pid in running_by_exe[k]]
    modes = [
        display_sessions[k]
        for k in match_exe_keys(app.binary_path, app.binary_name, display_sessions, wrapper_targets=targets)
    ]
    app.display_session = next((m for m in ("xwayland", "wayland", "x11") if m in modes), "")


def _attach_grants(app: DesktopApp, all_portal_grants: list, all_bg_units: list) -> None:
    """Saved portal permissions and autostart or background units that belong to the app."""
    matched_portals = match_portal_grants_for_app(
        app_id=app.app_id,
        desktop_filename=app.desktop_filename,
        binary_name=app.binary_name,
        all_grants=all_portal_grants,
    )
    app.portal_grants = [
        PortalGrantEntry(
            table=g.table,
            table_label=g.display_scope,
            resource_id=g.resource_id,
            app_id=g.app_id,
            permissions=list(g.permissions),
            sensitive=g.sensitive,
            scope=g.scope,
        )
        for g in matched_portals
    ]
    matched_bg = match_background_units_for_app(
        app_id=app.app_id, desktop_filename=app.desktop_filename, binary_name=app.binary_name, all_units=all_bg_units
    )
    app.background_helpers = [
        BackgroundHelperEntry(
            kind=u.kind,
            name=u.name,
            source_path=u.source_path,
            exec_line=u.exec_line,
            enabled=u.enabled,
            is_user_owned=u.is_user_owned,
            bwrap_wrapped=u.bwrap_wrapped,
        )
        for u in matched_bg
    ]


def discover_desktop_apps(
    profiles: list[AppArmorProfile],
    ufw_presets: list[UfwAppPreset],
    running_by_exe: dict[str, list[tuple[int, str]]] | None = None,
    ebpf_traffic: dict[str, EbpfExeTraffic] | None = None,
    include_nodisplay: bool = False,
) -> list[DesktopApp]:
    """Discover installed desktop applications and evaluate their confinement and network footprint."""
    running_by_exe = running_by_exe or {}
    profiles_by_file = {p.filename: p for p in profiles}
    live_sockets = scan_live_sockets_by_exe()
    observed_history = update_observed_history(live_sockets)
    elf_cache: dict[str, tuple[list[str], bool]] = {}
    user_ctx = get_current_user_context()
    polkit_index = load_polkit_action_index()
    all_portal_grants = scan_all_portal_grants()
    all_bg_units = scan_background_units()
    display_sessions = scan_display_sessions_by_exe()
    kmenu_hidden = load_kmenuedit_hidden_desktops()
    desktop_files, user_overrides = _desktop_file_index()

    apps: list[DesktopApp] = []
    desktop_files.pop(f"{APP_ID}.desktop", None)  # Blocker can't work in a sandbox, and has a profile of its own
    for filename, sys_path in sorted(desktop_files.items(), key=lambda kv: kv[0].lower()):
        if not include_nodisplay and filename in kmenu_hidden:
            continue
        app = _read_entry(filename, sys_path, user_overrides.get(filename, sys_path), include_nodisplay)
        if app is None:
            continue
        matched_aa = sorted(
            (p for p in profiles if _profile_matches_app(p, app)),
            key=lambda p: (not p.is_healthy, not p.is_repo_owned, p.filename),
        )
        app.matched_apparmor = [p.filename for p in matched_aa]
        app.matched_ufw_presets = [pr.name for pr in ufw_presets if _preset_matches_app(pr, app)]
        _attach_runtime(app, running_by_exe, display_sessions)
        app.net_report = analyze_app_network(
            app=app,
            profiles_by_file=profiles_by_file,
            live_sockets=live_sockets,
            observed_history=observed_history,
            elf_cache=elf_cache,
            ebpf_traffic=ebpf_traffic,
        )
        app.priv_report = analyze_app_privilege(
            app=app, user_ctx=user_ctx, polkit_index=polkit_index, profiles_by_file=profiles_by_file
        )
        _attach_grants(app, all_portal_grants, all_bg_units)
        apps.append(app)

    if detect_mac_support().selinux:
        selinux.attach(apps)
    media_intel.attach(apps)
    desktop = wayland_context.look()
    for app in apps:
        app.desktop_powers = desktop.powers if desktop else frozenset()
    apps.sort(key=lambda a: a.name.lower())
    return apps
