"""AppArmor 4.x parser, local override serializer, and unprivileged policy validator."""

from __future__ import annotations

import contextlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from blocker.models import (
    AppArmorManagedOverrides,
    AppArmorMode,
    AppArmorProfile,
    CustomAppArmorPath,
    ProfileOrigin,
)
from blocker.xdg_dirs import apparmor_dir_expr

APPARMOR_DIR = Path("/etc/apparmor.d")
DISABLE_DIR = APPARMOR_DIR / "disable"
FORCE_COMPLAIN_DIR = APPARMOR_DIR / "force-complain"
LOCAL_DIR = APPARMOR_DIR / "local"
AA_INSTALL_FLAGS_FILE = Path("/etc/apparmor/flags.d/99-blocker.conf")

SKIP_DIRS = {
    "abi",
    "abstractions",
    "apache2.d",
    "disable",
    "force-complain",
    "local",
    "tunables",
    "cache",
    ".blocker-backups",
}
SKIP_SUFFIXES = (".pacnew", ".pacsave", ".bak", ".orig", "~", ".swp")

BEGIN_MARKER = "# BEGIN BLOCKER MANAGED"
END_MARKER = "# END BLOCKER MANAGED"
META_PREFIX = "# @blocker:"

# Stock tunables/xdg-user-dirs variables, so localized folders (Téléchargements, Dokumente...) match
XDG_APPARMOR_GLOBS: dict[str, tuple[str, str]] = {
    folder: (f"{apparmor_dir_expr(folder)}/", f"{apparmor_dir_expr(folder)}/**")
    for folder in ("Downloads", "Documents", "Pictures", "Music", "Videos", "Desktop")
}

_VAR_RE = re.compile(r"^\s*@\{([A-Za-z0-9_]+)\}\s*\+?=\s*(.+?)\s*$")
_PROFILE_KW_RE = re.compile(
    r"^\s*profile\s+(\S+)(?:\s+(?!flags=\()((?:(?!\s+flags=\()[^\n])+?))?(?:\s+flags=\(([^)]*)\))?\s*\{\s*$",
    re.MULTILINE,
)
_PATH_PROFILE_RE = re.compile(
    r"^\s*(/(?:(?!\s+flags=\()[^\n])+?)(?:\s+flags=\(([^)]*)\))?\s*\{\s*$",
    re.MULTILINE,
)
_INCLUDE_RE = re.compile(r"^\s*include(\s+if\s+exists)?\s+<([^>]+)>", re.MULTILINE)
_CAP_RE = re.compile(r"^\s*capability\s+([a-z0-9_]+)\s*,", re.MULTILINE)
_NET_RE = re.compile(r"^\s*(?:deny\s+)?network\b[^,]*,", re.MULTILINE)
_DENY_RE = re.compile(r"^\s*deny\s+[^,]+,", re.MULTILINE)


def host_abi(apparmor_dir: Path = APPARMOR_DIR) -> str:
    """Newest policy ABI shipped on this host (4.0 on AppArmor 4, 3.0 on older releases)."""
    for ver in ("4.0", "3.0"):
        if (apparmor_dir / "abi" / ver).exists():
            return ver
    return "4.0"


def _dpkg_owned_profiles() -> set[str]:
    """Top-level /etc/apparmor.d files shipped by Debian/Ubuntu packages (empty elsewhere)."""
    owned: set[str] = set()
    if not shutil.which("dpkg-query"):
        return owned
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        res = subprocess.run(
            ["dpkg-query", "-S", str(APPARMOR_DIR)], capture_output=True, text=True, timeout=5, check=False
        )
        pkgs = {p.strip() for line in res.stdout.splitlines() for p in line.split(":", 1)[0].split(",")}
        for pkg in sorted(x for x in pkgs if x):
            listing = subprocess.run(
                ["dpkg-query", "-L", pkg], capture_output=True, text=True, timeout=5, check=False
            ).stdout
            for line in listing.splitlines():
                path = Path(line.strip())
                if path.parent == APPARMOR_DIR and path.is_file():
                    owned.add(path.name)
    return owned


def get_repo_owned_profiles() -> tuple[set[str], set[str]]:
    """Return (core_apparmor_files, apparmor_d_files) in /etc/apparmor.d owned by pacman."""
    core_owned: set[str] = set()
    aa_d_owned: set[str] = set()
    if not shutil.which("pacman"):
        return _dpkg_owned_profiles(), aa_d_owned

    for pkg_list, target_set in (
        (["apparmor"], core_owned),
        (["apparmor.d", "apparmor.d-git", "apparmor.d.enforced"], aa_d_owned),
    ):
        for pkg in pkg_list:
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                res = subprocess.run(
                    ["pacman", "-Ql", pkg],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if res.returncode != 0:
                    continue
                prefix = f"{pkg} /etc/apparmor.d/"
                for line in res.stdout.splitlines():
                    if line.startswith(prefix):
                        rel = line[len(prefix) :].strip()
                        if rel and "/" not in rel:
                            target_set.add(rel)
    return core_owned, aa_d_owned


def has_aa_install() -> bool:
    """Return True when apparmor.d-tools' aa-install (and its pacman hook) is installed."""
    return shutil.which("aa-install") is not None


def mode_switch_by_link(profile: AppArmorProfile, target_mode: AppArmorMode) -> bool | None:
    """How to reach Complain/Enforce on a package-owned profile without editing the vendor file.

    Returns True to add a force-complain/ link, False to remove it, None when a link cannot do it
    (the file itself says complain/unconfined, the profile is ours, or aa-install manages modes
    through flags.d). The init loader and Blocker's helper both load linked profiles with -C.
    """
    if not profile.is_repo_owned or has_aa_install() or profile.file_mode != AppArmorMode.ENFORCE:
        return None
    if target_mode == AppArmorMode.COMPLAIN and not profile.force_complain:
        return True
    if target_mode == AppArmorMode.ENFORCE and profile.force_complain:
        return False
    return None


def update_blocker_flags_conf_text(existing_text: str, profile_name: str, mode: AppArmorMode) -> str:
    """Update /etc/apparmor/flags.d/99-blocker.conf so aa-install preserves Blocker mode choices."""
    header = (
        "# Managed by Blocker — persists per-profile AppArmor enforcement modes\n"
        "# across apparmor.d / pacman hook (aa-install) updates.\n"
        "# Format: <profile> <enforce|complain|unconfined>\n"
    )
    entries: dict[str, str] = {}
    for line in existing_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split(None, 1)
        if len(parts) == 2:
            entries[parts[0]] = parts[1].strip()

    if mode == AppArmorMode.DISABLED:
        entries.pop(profile_name, None)
    else:
        entries[profile_name] = mode.value

    if not entries:
        return header
    body = "\n".join(f"{name} {val}" for name, val in sorted(entries.items(), key=lambda kv: kv[0].lower()))
    return f"{header}\n{body}\n"


def is_apparmor_d_installed() -> bool:
    if (APPARMOR_DIR / "abstractions" / "base-strict").is_file():
        return True
    if not shutil.which("pacman"):
        return False
    for pkg in ("apparmor.d-base", "apparmor.d-base-git", "apparmor.d"):
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            res = subprocess.run(["pacman", "-Qq", pkg], capture_output=True, timeout=3, check=False)
            if res.returncode == 0:
                return True
    return False


def is_apparmor_d_in_repos() -> bool:
    if not shutil.which("pacman"):
        return False
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        res = subprocess.run(
            ["pacman", "-Si", "apparmor.d"],
            capture_output=True,
            timeout=4,
            check=False,
        )
        return res.returncode == 0
    return False


def is_apparmor_lsm_enabled() -> bool:
    param = Path("/sys/module/apparmor/parameters/enabled")
    with contextlib.suppress(OSError):
        if param.read_text(encoding="utf-8", errors="replace").strip().upper() == "Y":
            return True
    lsm = Path("/sys/kernel/security/lsm")
    with contextlib.suppress(OSError):
        if "apparmor" in lsm.read_text(encoding="utf-8", errors="replace").split(","):
            return True
    if shutil.which("aa-enabled"):
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            res = subprocess.run(["aa-enabled"], capture_output=True, text=True, timeout=3, check=False)
            return res.returncode == 0
    return False


def is_apparmor_service_active() -> tuple[bool, str]:
    if not shutil.which("systemctl"):
        return False, "unknown"
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        res = subprocess.run(
            ["systemctl", "is-active", "apparmor"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        state = res.stdout.strip() or "inactive"
        return state == "active", state
    return False, "unknown"


def parse_local_override_file(content: str) -> tuple[str, AppArmorManagedOverrides]:
    """Split /etc/apparmor.d/local/<name> into unmanaged lines and structured Blocker overrides."""
    overrides = AppArmorManagedOverrides()
    if BEGIN_MARKER not in content or END_MARKER not in content:
        return content.strip(), overrides

    before, rest = content.split(BEGIN_MARKER, 1)
    managed_block, after = rest.split(END_MARKER, 1)
    unmanaged_parts = [p.strip() for p in (before.strip(), after.strip()) if p.strip()]
    unmanaged = "\n\n".join(unmanaged_parts)

    raw_extra_lines: list[str] = []
    in_extra = False

    for line in managed_block.splitlines():
        stripped = line.strip()
        if stripped == "# @blocker:begin_extra":
            in_extra = True
            continue
        if stripped == "# @blocker:end_extra":
            in_extra = False
            continue
        if in_extra:
            raw_extra_lines.append(line)
            continue
        if not stripped.startswith(META_PREFIX):
            continue
        kv = stripped[len(META_PREFIX) :]
        if "=" not in kv:
            continue
        key, val = kv.split("=", 1)
        key = key.strip()
        val = val.strip()

        if hasattr(overrides, key) and isinstance(getattr(overrides, key), bool):
            setattr(overrides, key, val.lower() == "true")
        elif key.startswith("xdg."):
            folder = key.split(".", 1)[1]
            if folder in overrides.xdg_access and val in ("default", "allow_rw", "allow_ro", "deny"):
                overrides.xdg_access[folder] = val  # type: ignore[assignment]
        elif key == "custom_path" and "|" in val:
            acc, pth = val.split("|", 1)
            if acc in ("r", "rw", "rwk", "deny") and pth.strip():
                overrides.custom_paths.append(CustomAppArmorPath(path=pth.strip(), access=acc))  # type: ignore[arg-type]

    overrides.extra_raw_rules = "\n".join(raw_extra_lines).strip()
    return unmanaged, overrides


def serialize_local_override(unmanaged: str, overrides: AppArmorManagedOverrides) -> str:
    """Render /etc/apparmor.d/local/<name> preserving unmanaged lines and formatting Blocker rules."""
    parts: list[str] = []
    if unmanaged.strip():
        parts.append(unmanaged.strip())

    if not overrides.has_any_rule():
        return ("\n".join(parts) + "\n") if parts else ""

    lines: list[str] = [
        BEGIN_MARKER,
        "# Managed by Blocker — local AppArmor policy rules.",
    ]

    bool_keys = (
        "audit_denials",
        "deny_network_ipv4",
        "deny_network_ipv6",
        "deny_network_raw",
        "allow_network_inet",
        "allow_wayland",
        "deny_wayland",
        "allow_x11",
        "deny_x11",
        "allow_dbus_session",
        "allow_gpu",
        "allow_audio",
        "deny_audio",
        "allow_camera",
        "deny_camera",
        "allow_usb",
        "deny_usb",
        "deny_ssh_gpg",
        "deny_private_files",
    )
    for k in bool_keys:
        val = getattr(overrides, k)
        if k == "audit_denials":
            lines.append(f"{META_PREFIX}audit_denials={'true' if val else 'false'}")
        elif val:
            lines.append(f"{META_PREFIX}{k}=true")

    for folder, state in overrides.xdg_access.items():
        if state != "default":
            lines.append(f"{META_PREFIX}xdg.{folder}={state}")

    for cp in overrides.custom_paths:
        clean_meta = cp.path.replace("\n", "").replace("\r", "").replace("|", "").replace(",", "").strip()
        if clean_meta:
            lines.append(f"{META_PREFIX}custom_path={cp.access}|{clean_meta}")

    lines.append("")
    deny_kw = "audit deny" if overrides.audit_denials else "deny"

    if overrides.deny_network_ipv4:
        lines.append(f"  {deny_kw} network inet,")
    if overrides.deny_network_ipv6:
        lines.append(f"  {deny_kw} network inet6,")
    if overrides.deny_network_raw:
        lines.append(f"  {deny_kw} network raw,")
    if overrides.allow_network_inet and not (overrides.deny_network_ipv4 and overrides.deny_network_ipv6):
        if not overrides.deny_network_ipv4:
            lines.append("  network inet stream,")
            lines.append("  network inet dgram,")
        if not overrides.deny_network_ipv6:
            lines.append("  network inet6 stream,")
            lines.append("  network inet6 dgram,")

    if overrides.allow_wayland and not overrides.deny_wayland:
        lines.append("  include <abstractions/wayland>")
    if overrides.deny_wayland:
        lines.append(f"  {deny_kw} @{{run}}/user/*/wayland-* rw,")

    if overrides.allow_x11 and not overrides.deny_x11:
        lines.append("  include <abstractions/X>")
    if overrides.deny_x11:
        lines.append(f"  {deny_kw} /tmp/.X11-unix/* rw,")
        # Xwayland also listens on the abstract address, reachable from any process sharing the netns
        lines.append(f'  {deny_kw} unix (connect, send) type=stream peer=(addr="@/tmp/.X11-unix/X[0-9]*"),')
        lines.append(f"  {deny_kw} @{{HOME}}/.Xauthority r,")

    if overrides.allow_dbus_session:
        lines.append("  include <abstractions/dbus-session>")

    if overrides.allow_gpu:
        lines.append("  include <abstractions/dri-common>")
        lines.append("  include <abstractions/mesa>")
        lines.append("  include <abstractions/opengl>")
        lines.append("  include <abstractions/vulkan>")

    if overrides.allow_audio and not overrides.deny_audio:
        lines.append("  include <abstractions/audio>")
        lines.append("  owner @{run}/user/*/pipewire-* rw,")
        lines.append("  owner @{run}/user/*/pulse/{,**} rw,")
    if overrides.deny_audio:
        lines.append(f"  {deny_kw} /dev/snd/{{,**}} rwlkm,")
        lines.append(f"  {deny_kw} @{{run}}/user/*/pipewire-* rwlkm,")
        lines.append(f"  {deny_kw} @{{run}}/user/*/pulse/{{,**}} rwlkm,")

    if overrides.allow_camera and not overrides.deny_camera:
        lines.append("  include <abstractions/video>")
    if overrides.deny_camera:
        lines.append(f"  {deny_kw} /dev/video* rwlkm,")

    if overrides.allow_usb and not overrides.deny_usb:
        lines.append("  include <abstractions/devices-usb>")
    if overrides.deny_usb:
        lines.append(f"  {deny_kw} /dev/bus/usb/** rwlkm,")

    if overrides.deny_ssh_gpg:
        lines.append(f"  {deny_kw} @{{HOME}}/.ssh/{{,**}} rwlkm,")
        lines.append(f"  {deny_kw} @{{HOME}}/.gnupg/{{,**}} rwlkm,")
        lines.append(f"  {deny_kw} @{{HOME}}/.aws/{{,**}} rwlkm,")
        lines.append(f"  {deny_kw} @{{HOME}}/.kube/{{,**}} rwlkm,")

    if overrides.deny_private_files:
        lines.append("  include <abstractions/private-files-strict>")

    for folder, state in overrides.xdg_access.items():
        globs = XDG_APPARMOR_GLOBS.get(folder, ())
        if state == "deny":
            for g in globs:
                lines.append(f"  {deny_kw} {g} rwlkm,")
        elif state == "allow_ro":
            for g in globs:
                lines.append(f"  owner {g} r,")
        elif state == "allow_rw":
            lines.append(f"  owner {apparmor_dir_expr(folder)}/ r,")
            lines.append(f"  owner {apparmor_dir_expr(folder)}/** rwk,")

    for cp in overrides.custom_paths:
        clean = cp.path.replace("\n", "").replace("\r", "").replace(",", "").replace(";", "").strip()
        if not clean:
            continue
        needs_quotes = " " in clean and not (clean.startswith('"') and clean.endswith('"'))
        fmt_path = f'"{clean}"' if needs_quotes else clean
        if cp.access == "deny":
            lines.append(f"  {deny_kw} {fmt_path} rwlkm,")
        else:
            lines.append(f"  owner {fmt_path} {cp.access},")

    if overrides.extra_raw_rules.strip():
        lines.append("  # @blocker:begin_extra")
        for rline in overrides.extra_raw_rules.strip().splitlines():
            lines.append(f"  {rline.strip()}" if not rline.startswith("  ") else rline)
        lines.append("  # @blocker:end_extra")

    lines.append(END_MARKER)
    parts.append("\n".join(lines))
    return "\n\n".join(parts) + "\n"


def _expand_aa_vars(text: str, home: str) -> str:
    from blocker.xdg_dirs import XDG_KEYS, user_dir

    out = text.replace("@{HOME}", home).replace("@{run}", "/run").replace("@{PROC}", "/proc")
    out = re.sub(r"@\{uid\}", r"[0-9]*", out)
    for folder, key in XDG_KEYS.items():
        try:
            rel = str(user_dir(folder, Path(home)).relative_to(home))
        except ValueError:
            rel = folder
        out = out.replace(f"@{{XDG_{key}_DIR}}", rel)
    return out


def aa_glob_to_regex(glob: str) -> re.Pattern[str]:
    """Translate an AppArmor path glob (`**`, `*`, `?`, `[..]`, `{a,b}`) into a regex."""
    i, out, depth = 0, [], 0
    while i < len(glob):
        ch = glob[i]
        if ch == "\\" and i + 1 < len(glob):
            out.append(re.escape(glob[i + 1]))
            i += 2
            continue
        if glob.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        if ch == "*":
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "[":
            j = glob.find("]", i)
            out.append(glob[i : j + 1] if j > i else re.escape(ch))
            i = j if j > i else i
        elif ch == "{":
            depth += 1
            out.append("(?:")
        elif ch == "}" and depth:
            depth -= 1
            out.append(")")
        elif ch == "," and depth:
            out.append("|")
        else:
            out.append(re.escape(ch))
        i += 1
    return re.compile("^" + "".join(out) + "$")


def managed_deny_matches(overrides: AppArmorManagedOverrides, event: dict[str, str], home: str | None = None) -> bool:
    """True if a logged denial is explained by an explicit deny rule Blocker wrote (blocked as intended)."""
    home = home or str(Path.home())
    family = event.get("family", "")
    sock_type = event.get("sock_type", "")
    if family == "inet" and overrides.deny_network_ipv4:
        return True
    if family == "inet6" and overrides.deny_network_ipv6:
        return True
    if overrides.deny_network_raw and (sock_type == "raw" or family == "packet"):
        return True
    peer = event.get("peer_addr", "") or event.get("addr", "")
    if overrides.deny_x11 and "/tmp/.X11-unix" in (peer + event.get("name", "")):  # noqa: S108  # nosec B108
        return True
    name = event.get("name", "")
    if not name.startswith("/"):
        return False
    rendered = serialize_local_override("", overrides)
    for line in rendered.splitlines():
        m = re.match(r"^\s*(?:audit\s+)?deny\s+(\"[^\"]+\"|[/@]\S+)\s+[a-z]+,\s*$", line)
        if not m:
            continue
        glob = _expand_aa_vars(m.group(1).strip('"'), home)
        if aa_glob_to_regex(glob).match(name):
            return True
    return False


def parse_profile_file(
    path: Path,
    repo_owned: set[str] | None = None,
    apparmor_d_owned: set[str] | None = None,
) -> AppArmorProfile:
    """Parse a single AppArmor profile in /etc/apparmor.d/."""
    filename = path.name
    dis_link = DISABLE_DIR / filename
    is_disabled = dis_link.exists() or dis_link.is_symlink()
    fc_link = FORCE_COMPLAIN_DIR / filename
    force_complain = fc_link.exists() or fc_link.is_symlink()
    is_core = filename in repo_owned if repo_owned is not None else False
    is_aa_d_pkg = filename in apparmor_d_owned if apparmor_d_owned is not None else False

    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return AppArmorProfile(
            filename=filename,
            file_path=str(path),
            profile_name=filename,
            attachment="",
            is_disabled=is_disabled,
            is_repo_owned=is_core or is_aa_d_pkg,
            origin=ProfileOrigin.CORE_REPO if is_core else ProfileOrigin.CUSTOM,
            readable=False,
        )

    variables: dict[str, list[str]] = {}
    for line in raw.splitlines():
        m = _VAR_RE.match(line)
        if m:
            var_name, rhs = m.group(1), m.group(2)
            tokens = [t.strip('"') for t in rhs.split() if not t.startswith("#")]
            variables.setdefault(var_name, []).extend(tokens)

    profile_name = filename
    attachment = ""
    flags: list[str] = []

    m_kw = _PROFILE_KW_RE.search(raw)
    if m_kw:
        profile_name = m_kw.group(1).strip()
        maybe_att = (m_kw.group(2) or "").strip()
        if maybe_att.startswith("flags=(") and not m_kw.group(3):
            flags_inner = maybe_att[len("flags=(") : -1]
            flags = [f.strip() for f in flags_inner.split(",") if f.strip()]
        else:
            attachment = maybe_att
            if m_kw.group(3):
                flags = [f.strip() for f in m_kw.group(3).split(",") if f.strip()]
    else:
        m_path = _PATH_PROFILE_RE.search(raw)
        if m_path:
            attachment = m_path.group(1).strip()
            profile_name = attachment
            if m_path.group(2):
                flags = [f.strip() for f in m_path.group(2).split(",") if f.strip()]

    abstractions: list[str] = []
    missing_includes: list[str] = []
    local_include: str | None = None

    for m_inc in _INCLUDE_RE.finditer(raw):
        if_exists = bool(m_inc.group(1))
        inc_target = m_inc.group(2).strip()
        if inc_target.startswith("abstractions/"):
            abstractions.append(inc_target[len("abstractions/") :])
        if inc_target.startswith("local/"):
            local_include = inc_target
        if not if_exists and not (APPARMOR_DIR / inc_target).exists():
            missing_includes.append(inc_target)

    if not local_include:
        local_include = f"local/{filename}"

    local_file = APPARMOR_DIR / local_include
    local_unmanaged = ""
    managed_overrides = AppArmorManagedOverrides()
    if local_file.exists():
        with contextlib.suppress(OSError):
            lraw = local_file.read_text(encoding="utf-8", errors="replace")
            local_unmanaged, managed_overrides = parse_local_override_file(lraw)

    capabilities = sorted(set(_CAP_RE.findall(raw)))
    network_rules = [m.group(0).strip() for m in _NET_RE.finditer(raw)]
    deny_rules = [m.group(0).strip() for m in _DENY_RE.finditer(raw)]

    file_rules: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "include", "abi")):
            continue
        if s.startswith(("owner /", "owner @{", "/", "@{")) and s.endswith(","):
            file_rules.append(s)

    head_txt = raw[:400]
    if is_core:
        origin = ProfileOrigin.CORE_REPO
    elif (
        is_aa_d_pkg
        or filename.endswith(".apparmor.d")
        or "apparmor.d - Full set of apparmor profiles" in head_txt
        or "abstractions/base-strict" in raw
    ):
        origin = ProfileOrigin.APPARMOR_D
    elif "# Blocker custom baseline profile" in head_txt or "# Generated by Blocker" in head_txt:
        origin = ProfileOrigin.BLOCKER
    else:
        origin = ProfileOrigin.CUSTOM

    return AppArmorProfile(
        filename=filename,
        file_path=str(path),
        profile_name=profile_name,
        attachment=attachment,
        flags=flags,
        is_disabled=is_disabled,
        force_complain=force_complain,
        is_repo_owned=is_core or is_aa_d_pkg,
        origin=origin,
        readable=True,
        abstractions=abstractions,
        capabilities=capabilities,
        network_rules=network_rules,
        deny_rules=deny_rules,
        file_rules=file_rules,
        variables=variables,
        local_include=local_include,
        local_file_path=str(local_file),
        local_unmanaged_content=local_unmanaged,
        managed_overrides=managed_overrides,
        raw_content=raw,
        missing_includes=missing_includes,
    )


def load_all_profiles(apparmor_dir: Path = APPARMOR_DIR) -> list[AppArmorProfile]:
    """Scan /etc/apparmor.d/ and return all parsed top-level profiles."""
    if not apparmor_dir.exists():
        return []
    core_owned, aa_d_owned = get_repo_owned_profiles()
    profiles: list[AppArmorProfile] = []
    for entry in sorted(apparmor_dir.iterdir(), key=lambda p: p.name.lower()):
        if entry.name.startswith(".") or entry.name in SKIP_DIRS or entry.is_dir():
            continue
        if entry.name.endswith(SKIP_SUFFIXES):
            continue
        profiles.append(parse_profile_file(entry, repo_owned=core_owned, apparmor_d_owned=aa_d_owned))
    return profiles


def extract_header_comments(raw_content: str) -> str:
    """Extract leading comment/copyright/SPDX header lines so license notices are preserved."""
    header_lines: list[str] = []
    for line in raw_content.splitlines():
        stripped = line.strip()
        if not stripped:
            if header_lines:
                header_lines.append("")
            continue
        if stripped.startswith("#"):
            header_lines.append(line.rstrip())
            continue
        break
    while header_lines and not header_lines[-1]:
        header_lines.pop()
    return "\n".join(header_lines)


def build_confined_desktop_profile(
    profile_name: str,
    attachment: str,
    mode: AppArmorMode = AppArmorMode.COMPLAIN,
    local_include: str | None = None,
    preserve_header_from: str = "",
) -> str:
    """Create a desktop AppArmor profile, preserving any existing copyright/GPLv2 header verbatim."""
    local_inc = local_include or f"local/{profile_name}"
    existing_hdr = extract_header_comments(preserve_header_from) if preserve_header_from else ""

    if existing_hdr:
        header_block = (
            f"{existing_hdr}\n"
            "#\n"
            "# Modified by Blocker: replaced policy body with a custom desktop baseline\n"
            "# (original copyright and license header preserved above).\n"
        )
    else:
        header_block = (
            "# Blocker custom baseline profile (uses standard apparmor abstractions)\n"
            "# SPDX-License-Identifier: GPL-2.0-only\n"
        )

    flag_list: list[str] = ["attach_disconnected"]
    if mode == AppArmorMode.COMPLAIN:
        flag_list.append("complain")
    elif mode == AppArmorMode.UNCONFINED:
        return (
            f"{header_block}\n"
            f"abi <abi/{host_abi()}>,\n"
            "include <tunables/global>\n\n"
            f"profile {profile_name} {attachment} flags=(unconfined) {{\n"
            "  userns,\n\n"
            f"  include if exists <{local_inc}>\n"
            "}\n"
        )

    flags_str = f" flags=({','.join(flag_list)})" if flag_list else ""
    att_part = f" {attachment}" if attachment else ""
    exec_rule = f"  {attachment} mrix,\n" if attachment.startswith(("/", "@{")) else ""

    return (
        f"{header_block}\n"
        f"abi <abi/{host_abi()}>,\n"
        "include <tunables/global>\n\n"
        f"profile {profile_name}{att_part}{flags_str} {{\n"
        "  include <abstractions/base>\n"
        "  include <abstractions/nameservice>\n"
        "  include <abstractions/ssl_certs>\n"
        "  include <abstractions/fonts>\n"
        "  include <abstractions/freedesktop.org>\n"
        "  include <abstractions/dri-common>\n"
        "  include <abstractions/mesa>\n"
        "  include <abstractions/opengl>\n"
        "  include <abstractions/vulkan>\n"
        "  include <abstractions/wayland>\n"
        "  include <abstractions/X>\n"
        "  include <abstractions/audio>\n"
        "  include <abstractions/dbus-session>\n"
        "  include <abstractions/xdg-desktop>\n\n"
        "  userns,\n"
        "  network inet stream,\n"
        "  network inet dgram,\n"
        "  network inet6 stream,\n"
        "  network inet6 dgram,\n"
        "  network netlink raw,\n\n"
        f"{exec_rule}"
        "  /usr/bin/** rix,\n"
        "  /usr/lib/** mr,\n"
        "  /usr/share/** r,\n"
        "  /etc/** r,\n"
        "  owner @{PROC}/@{pid}/** r,\n"
        "  owner @{run}/user/@{uid}/** rw,\n"
        "  owner /tmp/** rwk,\n"
        "  owner @{HOME}/ r,\n"
        "  owner @{HOME}/** rwk,\n\n"
        "  # Site-specific and Blocker local overrides\n"
        f"  include if exists <{local_inc}>\n"
        "}\n"
    )


def update_profile_mode_in_text(profile: AppArmorProfile, target_mode: AppArmorMode) -> str:
    """Return updated profile text for target_mode, upgrading stubs while preserving headers."""
    if target_mode == AppArmorMode.DISABLED:
        return profile.raw_content

    if "unconfined" in profile.flags and target_mode in (AppArmorMode.COMPLAIN, AppArmorMode.ENFORCE):
        is_minimal_stub = len(profile.abstractions) == 0 and len(profile.file_rules) == 0
        if is_minimal_stub:
            return build_confined_desktop_profile(
                profile_name=profile.profile_name,
                attachment=profile.attachment,
                mode=target_mode,
                local_include=profile.local_include,
                preserve_header_from=profile.raw_content,
            )

    new_flags = [f for f in profile.flags if f not in ("complain", "unconfined")]
    if target_mode == AppArmorMode.COMPLAIN:
        new_flags.append("complain")
    elif target_mode == AppArmorMode.UNCONFINED:
        new_flags = ["unconfined"]

    raw = profile.raw_content
    local_inc = profile.local_include or f"local/{profile.filename}"
    if f"<{local_inc}>" not in raw:
        idx = raw.rfind("}")
        if idx != -1:
            raw = raw[:idx] + f"\n  include if exists <{local_inc}>\n" + raw[idx:]

    def _replace_kw(match: re.Match[str]) -> str:
        name = match.group(1).strip()
        att = (match.group(2) or "").strip()
        if att.startswith("flags=(") and not match.group(3):
            att = ""
        att_s = f" {att}" if att else ""
        flag_s = f" flags=({','.join(new_flags)})" if new_flags else ""
        return f"profile {name}{att_s}{flag_s} {{"

    if _PROFILE_KW_RE.search(raw):
        return _PROFILE_KW_RE.sub(_replace_kw, raw, count=1)

    def _replace_path(match: re.Match[str]) -> str:
        att = match.group(1).strip()
        flag_s = f" flags=({','.join(new_flags)})" if new_flags else ""
        return f"{att}{flag_s} {{"

    if _PATH_PROFILE_RE.search(raw):
        return _PATH_PROFILE_RE.sub(_replace_path, raw, count=1)

    return raw


def validate_profile_text(
    profile_text: str,
    staged_rel_files: dict[str, str] | None = None,
) -> tuple[bool, str]:
    """Compile AppArmor profile in memory without root using apparmor_parser -S -K."""
    if not shutil.which("apparmor_parser"):
        return True, "apparmor_parser not found; skipped pre-flight check."

    with tempfile.TemporaryDirectory(prefix="blocker-aa-check-") as tmpdir:
        tmp_path = Path(tmpdir)
        if staged_rel_files:
            for rel, content in staged_rel_files.items():
                dest = tmp_path / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")

        cmd = ["apparmor_parser", "-S", "-K", "-I", str(tmp_path), "-I", str(APPARMOR_DIR)]
        try:
            res = subprocess.run(
                cmd,
                input=profile_text.encode("utf-8"),
                capture_output=True,
                timeout=8,
                check=False,
            )
            stderr = res.stderr.decode("utf-8", errors="replace").strip()
            clean_lines = [ln for ln in stderr.splitlines() if "cannot use or update cache" not in ln]
            return res.returncode == 0, "\n".join(clean_lines).strip()
        except (OSError, subprocess.SubprocessError) as exc:
            return False, str(exc)


def scan_running_processes() -> dict[str, list[tuple[int, str]]]:
    """Map executable realpaths to [(pid, apparmor_label)] for readable processes in /proc."""
    by_exe: dict[str, list[tuple[int, str]]] = {}
    proc = Path("/proc")
    if not proc.exists():
        return by_exe

    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            exe = str((entry / "exe").readlink()).removesuffix(" (deleted)")
        except OSError:
            continue
        label = ""  # no AppArmor in this kernel (or no label): the process still counts as running
        for attr_path in (entry / "attr" / "apparmor" / "current", entry / "attr" / "current"):
            try:
                label = attr_path.read_text(encoding="utf-8", errors="replace").strip()
                break
            except OSError:
                continue
        by_exe.setdefault(exe, []).append((pid, label))
    return by_exe
