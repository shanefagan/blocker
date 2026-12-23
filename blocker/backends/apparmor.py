"""AppArmor 4.x parser, local override serializer, and unprivileged policy validator."""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from blocker import scan_cache
from blocker.models import (
    AppArmorManagedOverrides,
    AppArmorMode,
    AppArmorProfile,
    CustomAppArmorPath,
    PrivilegedAction,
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
    """(core_apparmor_files, apparmor_d_files) in /etc/apparmor.d owned by packages; asked again
    only after a package changed."""

    def ask() -> list[list[str]]:
        found = [sorted(names) for names in _query_repo_owned_profiles()]
        return found if any(found) else []

    core, aa_d = scan_cache.remember("packages", "apparmor-files", scan_cache.packages_stamp(), ask) or ([], [])
    return set(core), set(aa_d)


def _query_repo_owned_profiles() -> tuple[set[str], set[str]]:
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


AA_D_SUFFIX = ".apparmor.d"


def flags_key(filename: str) -> str:
    """The name aa-install knows a profile by in flags.d.

    apparmor.d installs a profile as `<name>.apparmor.d` when another package already owns
    /etc/apparmor.d/<name> (brave, signal-desktop, thunderbird); its flags.d entries still use
    `<name>`, so an entry with the suffix is ignored and updates reset the mode.
    """
    return filename.removesuffix(AA_D_SUFFIX)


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
            entries[flags_key(parts[0])] = parts[1].strip()  # older Blocker wrote file names
    profile_name = flags_key(profile_name)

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


PACMAN_SYNC_DIR = Path("/var/lib/pacman/sync")


def is_apparmor_d_in_repos() -> bool:
    """Whether a pacman repository offers apparmor.d. Asked again only after the repositories were
    synced: `pacman -Si` starts GPGME and probes the network, which Blocker's own profile refuses
    and logs."""
    if not shutil.which("pacman"):
        return False

    def ask() -> str:
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            res = subprocess.run(["pacman", "-Si", "apparmor.d"], capture_output=True, timeout=4, check=False)
            return "yes" if res.returncode == 0 else "no"
        return ""

    stamp = scan_cache.file_stamp([PACMAN_SYNC_DIR, Path("/etc/pacman.conf")])
    return scan_cache.remember("packages", "apparmor.d-in-repos", stamp, ask) == "yes"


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


_META_BOOL_KEYS = (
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


def _meta_lines(o: AppArmorManagedOverrides) -> list[str]:
    """The `# @blocker:` lines that let Blocker read its own rules back."""
    lines = [f"{META_PREFIX}audit_denials={'true' if o.audit_denials else 'false'}"]
    lines += [f"{META_PREFIX}{k}=true" for k in _META_BOOL_KEYS if getattr(o, k)]
    lines += [f"{META_PREFIX}xdg.{folder}={state}" for folder, state in o.xdg_access.items() if state != "default"]
    for cp in o.custom_paths:
        clean = cp.path.replace("\n", "").replace("\r", "").replace("|", "").replace(",", "").strip()
        if clean:
            lines.append(f"{META_PREFIX}custom_path={cp.access}|{clean}")
    return lines


def _network_rules(o: AppArmorManagedOverrides, deny: str) -> list[str]:
    lines = [
        f"  {deny} network {fam},"
        for flag, fam in ((o.deny_network_ipv4, "inet"), (o.deny_network_ipv6, "inet6"), (o.deny_network_raw, "raw"))
        if flag
    ]
    if o.allow_network_inet and not (o.deny_network_ipv4 and o.deny_network_ipv6):
        for denied, fam in ((o.deny_network_ipv4, "inet"), (o.deny_network_ipv6, "inet6")):
            if not denied:
                lines += [f"  network {fam} stream,", f"  network {fam} dgram,"]
    return lines


def _display_rules(o: AppArmorManagedOverrides, deny: str) -> list[str]:
    lines: list[str] = []
    if o.allow_wayland and not o.deny_wayland:
        lines.append("  include <abstractions/wayland>")
    if o.deny_wayland:
        lines.append(f"  {deny} @{{run}}/user/*/wayland-* rw,")
    if o.allow_x11 and not o.deny_x11:
        lines.append("  include <abstractions/X>")
    if o.deny_x11:
        lines += [
            f"  {deny} /tmp/.X11-unix/* rw,",
            # Xwayland also listens on the abstract address, reachable from any process sharing the netns
            f'  {deny} unix (connect, send) type=stream peer=(addr="@/tmp/.X11-unix/X[0-9]*"),',
            f"  {deny} @{{HOME}}/.Xauthority r,",
        ]
    if o.allow_dbus_session:
        lines.append("  include <abstractions/dbus-session>")
    return lines


def _device_rules(o: AppArmorManagedOverrides, deny: str) -> list[str]:
    lines: list[str] = []
    if o.allow_gpu:
        lines += [f"  include <abstractions/{a}>" for a in ("dri-common", "mesa", "opengl", "vulkan")]
    if o.allow_audio and not o.deny_audio:
        lines += [
            "  include <abstractions/audio>",
            "  owner @{run}/user/*/pipewire-* rw,",
            "  owner @{run}/user/*/pulse/{,**} rw,",
        ]
    if o.deny_audio:
        lines += [
            f"  {deny} {p} rwlkm," for p in ("/dev/snd/{,**}", "@{run}/user/*/pipewire-*", "@{run}/user/*/pulse/{,**}")
        ]
    if o.allow_camera and not o.deny_camera:
        lines.append("  include <abstractions/video>")
    if o.deny_camera:
        lines.append(f"  {deny} /dev/video* rwlkm,")
    if o.allow_usb and not o.deny_usb:
        lines.append("  include <abstractions/devices-usb>")
    if o.deny_usb:
        lines.append(f"  {deny} /dev/bus/usb/** rwlkm,")
    return lines


def _file_rules(o: AppArmorManagedOverrides, deny: str) -> list[str]:
    lines: list[str] = []
    if o.deny_ssh_gpg:
        lines += [f"  {deny} @{{HOME}}/{d}/{{,**}} rwlkm," for d in (".ssh", ".gnupg", ".aws", ".kube")]
    if o.deny_private_files:
        lines.append("  include <abstractions/private-files-strict>")
    for folder, state in o.xdg_access.items():
        globs = XDG_APPARMOR_GLOBS.get(folder, ())
        if state == "deny":
            lines += [f"  {deny} {g} rwlkm," for g in globs]
        elif state == "allow_ro":
            lines += [f"  owner {g} r," for g in globs]
        elif state == "allow_rw":
            lines += [f"  owner {apparmor_dir_expr(folder)}/ r,", f"  owner {apparmor_dir_expr(folder)}/** rwk,"]
    for cp in o.custom_paths:
        clean = cp.path.replace("\n", "").replace("\r", "").replace(",", "").replace(";", "").strip()
        if not clean:
            continue
        needs_quotes = " " in clean and not (clean.startswith('"') and clean.endswith('"'))
        fmt_path = f'"{clean}"' if needs_quotes else clean
        lines.append(f"  {deny} {fmt_path} rwlkm," if cp.access == "deny" else f"  owner {fmt_path} {cp.access},")
    return lines


def _extra_rules(o: AppArmorManagedOverrides) -> list[str]:
    if not o.extra_raw_rules.strip():
        return []
    body = [f"  {r.strip()}" if not r.startswith("  ") else r for r in o.extra_raw_rules.strip().splitlines()]
    return ["  # @blocker:begin_extra", *body, "  # @blocker:end_extra"]


def serialize_local_override(unmanaged: str, overrides: AppArmorManagedOverrides) -> str:
    """Render /etc/apparmor.d/local/<name> preserving unmanaged lines and formatting Blocker rules."""
    parts = [unmanaged.strip()] if unmanaged.strip() else []
    if not overrides.has_any_rule():
        return ("\n".join(parts) + "\n") if parts else ""
    deny = "audit deny" if overrides.audit_denials else "deny"
    lines = [
        BEGIN_MARKER,
        "# Managed by Blocker — local AppArmor policy rules.",
        *_meta_lines(overrides),
        "",
        *_network_rules(overrides, deny),
        *_display_rules(overrides, deny),
        *_device_rules(overrides, deny),
        *_file_rules(overrides, deny),
        *_extra_rules(overrides),
        END_MARKER,
    ]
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


# ---------------------------------------------------------------------------
# Copies of packaged profiles: changing a package's file would leave .pacnew/.rpmnew files or dpkg
# prompts and stop upstream fixes, so Blocker writes blocker.<name> with only the mode changed,
# disables the packaged file, and flags the copy when the package updates the original.
# ---------------------------------------------------------------------------
COPY_PREFIX = "blocker."
_COPY_HEADER_RE = re.compile(r"^# Blocker: copy of (/\S+) \(sha256 ([0-9a-f]{64})\)")


def _sha256_file(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def _copy_origin(raw: str) -> tuple[str, bool]:
    """(packaged file this is a copy of, whether that file changed since) from a copy's first line."""
    m = _COPY_HEADER_RE.match(raw)
    if not m:
        return "", False
    return m.group(1), _sha256_file(Path(m.group(1))) != m.group(2)


def copy_path_for(profile: AppArmorProfile) -> Path:
    return Path(profile.file_path).parent / f"{COPY_PREFIX}{profile.filename}"


def is_minimal_stub(profile: AppArmorProfile) -> bool:
    return "unconfined" in profile.flags and not profile.abstractions and not profile.file_rules


def needs_copy(profile: AppArmorProfile, target_mode: AppArmorMode) -> bool:
    """True when reaching target_mode would mean editing a package's own file (and no other way exists)."""
    return (
        profile.is_repo_owned
        and not profile.copy_of
        and not has_aa_install()
        and target_mode in (AppArmorMode.ENFORCE, AppArmorMode.COMPLAIN)
        and target_mode != profile.file_mode
        and mode_switch_by_link(profile, target_mode) is None
        and not is_minimal_stub(profile)  # stubs become Blocker's own template profile, not a copy
    )


def build_profile_copy(profile: AppArmorProfile, target_mode: AppArmorMode) -> str:
    """The packaged profile's own text with only its mode changed, under a line saying where it came from."""
    original = Path(profile.copy_of or profile.file_path)
    body = update_profile_mode_in_text(profile, target_mode)
    return (
        f"# Blocker: copy of {original} (sha256 {_sha256_file(original)}) in {target_mode.value} mode.\n"
        "# The packaged file is unchanged and disabled; Blocker flags this copy when a package update changes it.\n"
        + body
    )


def copy_actions(
    profile: AppArmorProfile, target_mode: AppArmorMode, tag: str = "", *, reload: bool = True
) -> list[PrivilegedAction]:
    """Write blocker.<name> in target_mode, stop loading the packaged file, load the copy in its place.

    The packaged file is disabled without unloading (same profile name), so running instances stay
    confined and simply switch to the copy's mode.
    """
    path = copy_path_for(profile)
    old = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    sfx = f" {tag}" if tag else ""
    actions = [
        PrivilegedAction(
            kind="write_file",
            description=f"Copy packaged profile {profile.filename} to {path.name} in {target_mode.value} mode{sfx}",
            target_path=str(path),
            old_content=old,
            new_content=build_profile_copy(profile, target_mode),
        ),
        PrivilegedAction(
            kind="set_disable_symlink",
            description=f"Stop loading the packaged {profile.filename} at boot (its copy replaces it){sfx}",
            target_path=profile.file_path,
            enabled=True,
            keep_loaded=True,
        ),
    ]
    if reload:
        actions.append(
            PrivilegedAction(
                kind="reload_apparmor",
                description=f"Load {path.name} in {target_mode.value} mode{sfx}",
                target_path=str(path),
            )
        )
    return actions


def original_file_mode(copy: AppArmorProfile) -> AppArmorMode | None:
    """The mode the packaged file of a Blocker copy says, or None when it is gone."""
    original = Path(copy.copy_of)
    if not copy.copy_of or not original.is_file():
        return None
    return parse_profile_file(original).file_mode


def revert_copy_actions(copy: AppArmorProfile, tag: str = "") -> list[PrivilegedAction]:
    """Back to the packaged profile: load it again (it replaces the copy by name), then remove the copy."""
    sfx = f" {tag}" if tag else ""
    name = Path(copy.copy_of).name
    return [
        PrivilegedAction(
            kind="set_disable_symlink",
            description=f"Load the packaged {name} again{sfx}",
            target_path=copy.copy_of,
            enabled=False,
        ),
        PrivilegedAction(
            kind="delete_file",
            description=f"Remove Blocker's copy {copy.filename}{sfx}",
            target_path=copy.file_path,
        ),
    ]


def refresh_copy_actions(copy: AppArmorProfile) -> list[PrivilegedAction]:
    """Rebuild a stale copy from the packaged file as it is now, keeping the copy's mode."""
    original = parse_profile_file(Path(copy.copy_of))
    new = build_profile_copy(original, copy.file_mode)
    return [
        PrivilegedAction(
            kind="write_file",
            description=f"Refresh {copy.filename} from the updated packaged {original.filename}",
            target_path=copy.file_path,
            old_content=copy.raw_content,
            new_content=new,
        ),
        PrivilegedAction(
            kind="reload_apparmor", description=f"Load the refreshed {copy.filename}", target_path=copy.file_path
        ),
    ]


def _parse_variables(raw: str) -> dict[str, list[str]]:
    """@{VAR} = ... and @{VAR} += ... definitions, in order."""
    variables: dict[str, list[str]] = {}
    for line in raw.splitlines():
        m = _VAR_RE.match(line)
        if m:
            tokens = [t.strip('"') for t in m.group(2).split() if not t.startswith("#")]
            variables.setdefault(m.group(1), []).extend(tokens)
    return variables


def _split_flags(text: str) -> list[str]:
    return [f.strip() for f in text.split(",") if f.strip()]


def _parse_profile_header(raw: str, filename: str) -> tuple[str, str, list[str]]:
    """(profile name, attachment, flags) from the first profile line; the filename when there is none."""
    m_kw = _PROFILE_KW_RE.search(raw)
    if m_kw:
        name = m_kw.group(1).strip()
        maybe_att = (m_kw.group(2) or "").strip()
        if maybe_att.startswith("flags=(") and not m_kw.group(3):
            return name, "", _split_flags(maybe_att[len("flags=(") : -1])
        return name, maybe_att, _split_flags(m_kw.group(3)) if m_kw.group(3) else []
    m_path = _PATH_PROFILE_RE.search(raw)
    if m_path:
        attachment = m_path.group(1).strip()
        return attachment, attachment, _split_flags(m_path.group(2)) if m_path.group(2) else []
    return filename, "", []


def _parse_includes(raw: str, filename: str) -> tuple[list[str], list[str], str]:
    """(abstractions, missing includes, local include) of a profile."""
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
    return abstractions, missing_includes, local_include or f"local/{filename}"


def _read_local_override(local_file: Path) -> tuple[str, AppArmorManagedOverrides]:
    """The hand-written part and Blocker's managed part of a local/ override; empty when absent."""
    if local_file.exists():
        with contextlib.suppress(OSError):
            return parse_local_override_file(local_file.read_text(encoding="utf-8", errors="replace"))
    return "", AppArmorManagedOverrides()


def _parse_file_rules(raw: str) -> list[str]:
    rules: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "include", "abi")):
            continue
        if s.startswith(("owner /", "owner @{", "/", "@{")) and s.endswith(","):
            rules.append(s)
    return rules


def _profile_origin(raw: str, filename: str, is_core: bool, is_aa_d_pkg: bool) -> ProfileOrigin:
    head_txt = raw[:400]
    if is_core:
        return ProfileOrigin.CORE_REPO
    if (
        is_aa_d_pkg
        or filename.endswith(".apparmor.d")
        or "apparmor.d - Full set of apparmor profiles" in head_txt
        or "abstractions/base-strict" in raw
    ):
        return ProfileOrigin.APPARMOR_D
    if "# Blocker custom baseline profile" in head_txt or "# Generated by Blocker" in head_txt:
        return ProfileOrigin.BLOCKER
    return ProfileOrigin.CUSTOM


def _link_exists(link: Path) -> bool:
    return link.exists() or link.is_symlink()


def parse_profile_file(
    path: Path,
    repo_owned: set[str] | None = None,
    apparmor_d_owned: set[str] | None = None,
) -> AppArmorProfile:
    """Parse a single AppArmor profile in /etc/apparmor.d/."""
    filename = path.name
    is_disabled = _link_exists(DISABLE_DIR / filename)
    is_core = repo_owned is not None and filename in repo_owned
    is_aa_d_pkg = apparmor_d_owned is not None and filename in apparmor_d_owned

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

    copy_of, copy_stale = _copy_origin(raw)
    profile_name, attachment, flags = _parse_profile_header(raw, filename)
    abstractions, missing_includes, local_include = _parse_includes(raw, filename)
    local_file = APPARMOR_DIR / local_include
    local_unmanaged, managed_overrides = _read_local_override(local_file)

    return AppArmorProfile(
        filename=filename,
        file_path=str(path),
        profile_name=profile_name,
        attachment=attachment,
        flags=flags,
        is_disabled=is_disabled,
        force_complain=_link_exists(FORCE_COMPLAIN_DIR / filename),
        is_repo_owned=is_core or is_aa_d_pkg,
        origin=_profile_origin(raw, filename, is_core, is_aa_d_pkg),
        readable=True,
        abstractions=abstractions,
        capabilities=sorted(set(_CAP_RE.findall(raw))),
        network_rules=[m.group(0).strip() for m in _NET_RE.finditer(raw)],
        deny_rules=[m.group(0).strip() for m in _DENY_RE.finditer(raw)],
        file_rules=_parse_file_rules(raw),
        variables=_parse_variables(raw),
        local_include=local_include,
        local_file_path=str(local_file),
        local_unmanaged_content=local_unmanaged,
        managed_overrides=managed_overrides,
        raw_content=raw,
        missing_includes=missing_includes,
        copy_of=copy_of,
        copy_stale=copy_stale,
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


_ANY_INCLUDE_RE = re.compile(r'^\s*#?include\s+(?:if\s+exists\s+)?[<"]([^>"]+)[>"]', re.MULTILINE)


def _included_files(profile_text: str) -> list[Path]:
    """Every file and folder a profile includes, directly or not; also those that don't exist (yet)."""
    seen: dict[Path, None] = {}
    todo = [profile_text]
    while todo:
        for rel in _ANY_INCLUDE_RE.findall(todo.pop()):
            path = APPARMOR_DIR / rel  # an absolute path stays itself
            found = [path]
            if path.is_dir():
                with contextlib.suppress(OSError):
                    found += sorted(path.iterdir())
            for item in found:
                if item in seen:
                    continue
                seen[item] = None
                if item.is_file():
                    with contextlib.suppress(OSError):
                        todo.append(item.read_text(encoding="utf-8", errors="replace"))
    return sorted(seen)


def check_installed_profiles(texts: dict[str, str]) -> dict[str, tuple[bool, str]]:
    """validate_profile_text for installed profiles, as {name: (valid, error)}.

    Compiling takes most of a second each, so a profile that passed isn't compiled again until it,
    a file it includes, apparmor_parser or the kernel changes. Failures are always checked again.
    """
    parser = shutil.which("apparmor_parser")
    if not parser:
        return {name: validate_profile_text(text) for name, text in texts.items()}
    base = [Path(parser), Path("/etc/apparmor/parser.conf")]
    release = os.uname().release

    def check(item: tuple[str, str]) -> tuple[str, tuple[bool, str]]:
        name, text = item
        content = hashlib.sha256(text.encode()).hexdigest()
        stamp = f"{release} {content} {scan_cache.file_stamp(base + _included_files(text))}"
        if scan_cache.get("profile-checks", name, stamp):
            return name, (True, "")
        result = validate_profile_text(text)
        if result[0]:
            scan_cache.put("profile-checks", name, stamp, True)
        return name, result

    with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 1)) as pool:
        return dict(pool.map(check, texts.items()))


_NOT_THE_APPS = ("", "unconfined", "blocker-sandbox", "bwrap", "unpriv_bwrap")


def label_profile(label: str) -> str:
    """The profile name in a process's AppArmor label: 'brave (complain)' -> 'brave'; '' if unconfined.

    In a sandbox there can be several, 'blocker-sandbox//&brave': the app's own is the one that isn't
    there for the sandbox."""
    names = (label.rsplit(" (", 1)[0] if label.endswith(")") else label).split("//&")
    return next((n.split("//", 1)[0] for n in names if n not in _NOT_THE_APPS), "")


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
