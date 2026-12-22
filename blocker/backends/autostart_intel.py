"""XDG Autostart (`~/.config/autostart`, `/etc/xdg/autostart`) and `systemd --user` background scanner."""

from __future__ import annotations

import configparser
import contextlib
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

USER_AUTOSTART_DIR = Path.home() / ".config" / "autostart"
SYS_AUTOSTART_DIR = Path("/etc/xdg/autostart")
USER_SYSTEMD_DIRS = (
    Path.home() / ".config" / "systemd" / "user",
    Path("/etc/systemd/user"),
)
UNIT_SEARCH_DIRS = (
    Path.home() / ".config" / "systemd" / "user",
    Path("/etc/systemd/user"),
    Path("/usr/lib/systemd/user"),
)


@dataclass
class BackgroundUnitInfo:
    """Autostart `.desktop` entry or enabled `systemd --user` service linked to an app."""

    kind: str  # "autostart" or "systemd_user"
    name: str
    source_path: str
    exec_line: str
    enabled: bool = True
    is_user_owned: bool = False
    bwrap_wrapped: bool = False


def _extract_exec_tokens(exec_line: str) -> tuple[str, str]:
    """Return (binary_basename_lower, full_exec_lower)."""
    s = exec_line.strip()
    if not s:
        return "", ""
    try:
        parts = shlex.split(s)
    except ValueError:
        parts = s.split()
    for tok in parts:
        if tok in ("env", "ExecStart=") or ("=" in tok and not tok.startswith("/")):
            continue
        clean = tok.lstrip("-+@!")
        if clean:
            return Path(clean).name.lower(), s.lower()
    return "", s.lower()


def scan_background_units(
    user_autostart: Path = USER_AUTOSTART_DIR,
    sys_autostart: Path = SYS_AUTOSTART_DIR,
) -> list[BackgroundUnitInfo]:
    """Discover XDG autostart entries and enabled `systemd --user` services without subprocesses."""
    units: list[BackgroundUnitInfo] = []

    # 1. XDG Autostart (.config/autostart overrides /etc/xdg/autostart on matching filename)
    autostart_files: dict[str, tuple[Path, bool]] = {}
    if sys_autostart.is_dir():
        with contextlib.suppress(OSError):
            for p in sorted(sys_autostart.glob("*.desktop")):
                autostart_files[p.name] = (p, False)
    if user_autostart.is_dir():
        with contextlib.suppress(OSError):
            for p in sorted(user_autostart.glob("*.desktop")):
                autostart_files[p.name] = (p, True)

    for fname, (path, is_user) in sorted(autostart_files.items()):
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            cp.read(path, encoding="utf-8")
        except (OSError, configparser.Error):
            continue
        if "Desktop Entry" not in cp:
            continue
        sec = cp["Desktop Entry"]
        hidden = sec.get("Hidden", "false").lower() == "true"
        x_gnome_en = sec.get("X-GNOME-Autostart-enabled", "true").lower() != "false"
        exec_ln = sec.get("Exec", "").strip()
        if not exec_ln:
            continue
        wrapped = "blocker-bwrap-exec" in exec_ln or sec.get("X-Blocker-Bwrap", "false").lower() == "true"
        units.append(
            BackgroundUnitInfo(
                kind="autostart",
                name=fname,
                source_path=str(path),
                exec_line=exec_ln,
                enabled=(not hidden) and x_gnome_en,
                is_user_owned=is_user,
                bwrap_wrapped=wrapped,
            )
        )

    # 2. Enabled systemd --user services (*.wants/*.service symlinks)
    seen_services: set[str] = set()
    for base_dir in USER_SYSTEMD_DIRS:
        if not base_dir.is_dir():
            continue
        is_user = str(base_dir).startswith(str(Path.home()))
        with contextlib.suppress(OSError):
            for wants_dir in sorted(base_dir.glob("*.wants")):
                if not wants_dir.is_dir():
                    continue
                for link in sorted(wants_dir.glob("*.service")):
                    if link.name in seen_services:
                        continue
                    seen_services.add(link.name)
                    unit_file = _resolve_user_unit_file(link)
                    exec_ln = _read_systemd_exec_start(unit_file) if unit_file else ""
                    if exec_ln:
                        units.append(
                            BackgroundUnitInfo(
                                kind="systemd_user",
                                name=link.name,
                                source_path=str(unit_file or link),
                                exec_line=exec_ln,
                                enabled=True,
                                is_user_owned=is_user,
                                bwrap_wrapped="blocker-bwrap-exec" in exec_ln,
                            )
                        )
    return units


def _resolve_user_unit_file(link: Path) -> Path | None:
    with contextlib.suppress(OSError):
        resolved = link.resolve()
        if resolved.is_file():
            return resolved
    for d in UNIT_SEARCH_DIRS:
        cand = d / link.name
        if cand.is_file():
            return cand
    return None


def _read_systemd_exec_start(unit_path: Path) -> str:
    with contextlib.suppress(OSError):
        for line in unit_path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s.startswith("ExecStart="):
                val = s.split("=", 1)[1].strip()
                if val:
                    return val
    return ""


def _has_word(text: str, word: str, *, at_start: bool = False) -> bool:
    """`word` in `text` as a whole word: "signal" is in "signal-tray", not in "signalrgb"."""
    before = "^" if at_start else r"(?<![a-z0-9])"
    return re.search(rf"{before}{re.escape(word)}(?![a-z0-9])", text) is not None


def _wrapped_app_id(exec_line: str) -> str:
    """The app a blocker-bwrap-exec command starts ("" for any other command)."""
    try:
        argv = shlex.split(exec_line)
    except ValueError:
        return ""
    if not argv or Path(argv[0]).name != "blocker-bwrap-exec" or "--app-id" not in argv[:-1]:
        return ""
    return argv[argv.index("--app-id") + 1]


def match_background_units_for_app(
    app_id: str,
    desktop_filename: str,
    binary_name: str,
    all_units: list[BackgroundUnitInfo],
) -> list[BackgroundUnitInfo]:
    """Match XDG autostart entries and systemd --user services belonging to a DesktopApp."""
    app_id_low = app_id.lower()
    desk_low = desktop_filename.lower()
    bin_low = binary_name.lower()
    tail_tok = app_id_low.rsplit(".", 1)[-1]

    matched: list[BackgroundUnitInfo] = []
    for u in all_units:
        u_name_low = u.name.lower()
        u_stem = u_name_low.removesuffix(".desktop").removesuffix(".service")
        u_bin, _ = _extract_exec_tokens(u.exec_line)
        if wrapped_for := _wrapped_app_id(u.exec_line):  # Blocker wrote whose entry it is
            if wrapped_for.lower() == app_id_low:
                matched.append(u)
            continue

        is_match = (
            u_name_low == desk_low
            or u_stem == app_id_low
            or (len(bin_low) >= 4 and (u_bin == bin_low or _has_word(u_stem, bin_low, at_start=True)))
            or (len(app_id_low) >= 6 and _has_word(u_stem, app_id_low))
            or (len(tail_tok) >= 5 and (u_bin == tail_tok or u_stem == tail_tok))
        )
        if is_match:
            matched.append(u)
    return matched


def set_user_autostart_enabled(unit: BackgroundUnitInfo, enabled: bool) -> tuple[bool, str]:
    """Toggle `Hidden=true/false` on an XDG autostart `.desktop` entry via `~/.config/autostart/`."""
    if unit.kind != "autostart":
        return False, "Only XDG autostart (.desktop) entries can be toggled directly here."

    USER_AUTOSTART_DIR.mkdir(parents=True, exist_ok=True)
    dest = USER_AUTOSTART_DIR / unit.name
    src = Path(unit.source_path)

    try:
        if dest.is_file():
            lines = dest.read_text(encoding="utf-8", errors="replace").splitlines()
        elif src.is_file():
            lines = src.read_text(encoding="utf-8", errors="replace").splitlines()
        else:
            return False, f"Autostart file not found: {unit.source_path}"

        out: list[str] = []
        replaced_hidden = False
        in_entry = False
        val_str = "false" if enabled else "true"
        for ln in lines:
            s = ln.strip()
            if s.startswith("[") and s.endswith("]"):
                if in_entry and not replaced_hidden:
                    out.append(f"Hidden={val_str}")
                    replaced_hidden = True
                in_entry = s == "[Desktop Entry]"
                out.append(ln)
                continue
            if in_entry and s.startswith("Hidden="):
                out.append(f"Hidden={val_str}")
                replaced_hidden = True
                continue
            if in_entry and s.startswith("X-GNOME-Autostart-enabled=") and enabled:
                out.append("X-GNOME-Autostart-enabled=true")
                continue
            out.append(ln)

        if not replaced_hidden:
            out.append(f"Hidden={val_str}")

        tmp = dest.with_suffix(".tmp")
        tmp.write_text("\n".join(out) + "\n", encoding="utf-8")
        tmp.replace(dest)
        verb = "Enabled" if enabled else "Disabled"
        return True, f"{verb} login autostart for {unit.name} in ~/.config/autostart/."
    except OSError as exc:
        return False, str(exc)
