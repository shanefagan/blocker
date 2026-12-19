"""Similar-application recommender and header-preserving AppArmor / Bubblewrap profile cloner."""

from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass
from pathlib import Path

from blocker.backends.apparmor import extract_header_comments
from blocker.backends.net_intel import resolve_wrapper_targets
from blocker.models import AppArmorMode, AppArmorProfile, BwrapProfile, DesktopApp, ProfileOrigin

# High-signal freedesktop.org functional categories weighted much higher than generic toolkit tags
SPECIFIC_CATEGORY_WEIGHTS: dict[str, int] = {
    "TerminalEmulator": 32,
    "WebBrowser": 32,
    "InstantMessaging": 30,
    "Chat": 28,
    "IRCClient": 26,
    "Email": 30,
    "VideoConference": 28,
    "FileManager": 30,
    "TextEditor": 28,
    "IDE": 28,
    "Player": 26,
    "Video": 24,
    "Music": 22,
    "Audio": 18,
    "AudioVideoEditing": 26,
    "Recorder": 24,
    "RasterGraphics": 26,
    "VectorGraphics": 26,
    "3DGraphics": 26,
    "Photography": 24,
    "Viewer": 22,
    "Office": 22,
    "WordProcessor": 26,
    "Spreadsheet": 26,
    "Presentation": 26,
    "P2P": 30,
    "FileTransfer": 26,
    "RemoteAccess": 28,
    "Game": 26,
    "Emulator": 26,
    "Monitor": 24,
    "Security": 22,
    "Calculator": 26,
    "Archiving": 26,
    "PackageManager": 26,
}

BROAD_CATEGORY_WEIGHTS: dict[str, int] = {
    "Network": 8,
    "AudioVideo": 10,
    "Graphics": 10,
    "Development": 10,
    "System": 5,
    "Utility": 4,
    "Settings": 6,
    "Qt": 4,
    "GTK": 4,
    "KDE": 3,
    "GNOME": 3,
}

# Built-in fallback category hints for common /etc/apparmor.d/ profiles whose .desktop app
# might not be installed on the machine (so e.g. `konsole` or `foot` or `mpv` still match!)
KNOWN_PROFILE_ARCHETYPES: dict[str, tuple[str, ...]] = {
    "konsole": ("TerminalEmulator", "System", "Qt", "KDE"),
    "foot": ("TerminalEmulator", "System"),
    "kitty": ("TerminalEmulator", "System"),
    "alacritty": ("TerminalEmulator", "System"),
    "wezterm": ("TerminalEmulator", "System"),
    "tilix": ("TerminalEmulator", "System", "GTK"),
    "terminator": ("TerminalEmulator", "System", "GTK"),
    "xfce4-terminal": ("TerminalEmulator", "System", "GTK"),
    "gnome-terminal": ("TerminalEmulator", "System", "GTK", "GNOME"),
    "xterm": ("TerminalEmulator", "System"),
    "urxvt": ("TerminalEmulator", "System"),
    "yakuake": ("TerminalEmulator", "System", "Qt", "KDE"),
    "firefox": ("WebBrowser", "Network", "GTK"),
    "chromium": ("WebBrowser", "Network", "GTK"),
    "brave": ("WebBrowser", "Network", "GTK"),
    "epiphany": ("WebBrowser", "Network", "GTK", "GNOME"),
    "falkon": ("WebBrowser", "Network", "Qt", "KDE"),
    "qutebrowser": ("WebBrowser", "Network", "Qt"),
    "signal-desktop": ("InstantMessaging", "Chat", "Network"),
    "element-desktop": ("InstantMessaging", "Chat", "Network"),
    "telegram-desktop": ("InstantMessaging", "Chat", "Network", "Qt"),
    "discord": ("InstantMessaging", "Chat", "Network"),
    "thunderbird": ("Email", "Network", "GTK"),
    "evolution": ("Email", "Network", "GTK"),
    "kmail": ("Email", "Network", "Qt", "KDE"),
    "mpv": ("Video", "Player", "AudioVideo"),
    "vlc": ("Video", "Player", "AudioVideo", "Qt"),
    "celluloid": ("Video", "Player", "AudioVideo", "GTK"),
    "totem": ("Video", "Player", "AudioVideo", "GTK"),
    "elisa": ("Music", "Player", "AudioVideo", "Qt", "KDE"),
    "rhythmbox": ("Music", "Player", "AudioVideo", "GTK"),
    "dolphin": ("FileManager", "System", "Qt", "KDE"),
    "nautilus": ("FileManager", "System", "GTK", "GNOME"),
    "thunar": ("FileManager", "System", "GTK"),
    "pcmanfm": ("FileManager", "System", "GTK"),
    "nemo": ("FileManager", "System", "GTK"),
    "gimp": ("RasterGraphics", "Graphics", "GTK"),
    "inkscape": ("VectorGraphics", "Graphics", "GTK"),
    "krita": ("RasterGraphics", "Graphics", "Qt"),
    "blender": ("3DGraphics", "Graphics"),
    "okular": ("Viewer", "Office", "Qt", "KDE"),
    "evince": ("Viewer", "Office", "GTK", "GNOME"),
    "zathura": ("Viewer", "Office", "GTK"),
    "loupe": ("Viewer", "Graphics", "GTK", "GNOME"),
    "gwenview": ("Viewer", "Graphics", "Photography", "Qt", "KDE"),
    "kate": ("TextEditor", "Development", "Qt", "KDE"),
    "gedit": ("TextEditor", "Utility", "GTK", "GNOME"),
    "gnome-text-editor": ("TextEditor", "Utility", "GTK", "GNOME"),
    "mousepad": ("TextEditor", "Utility", "GTK"),
    "qbittorrent": ("P2P", "FileTransfer", "Network", "Qt"),
    "transmission-gtk": ("P2P", "FileTransfer", "Network", "GTK"),
    "transmission-qt": ("P2P", "FileTransfer", "Network", "Qt"),
    "btop": ("Monitor", "System"),
    "htop": ("Monitor", "System"),
    "kcalc": ("Calculator", "Utility", "Qt", "KDE"),
    "gnome-calculator": ("Calculator", "Utility", "GTK", "GNOME"),
    "ark": ("Archiving", "Utility", "Qt", "KDE"),
    "file-roller": ("Archiving", "Utility", "GTK", "GNOME"),
}

_HELPER_PROFILE_SUFFIXES = (
    "-sandbox",
    "-wrapper",
    "-helper",
    "-daemon",
    "-service",
    "-cache-gen",
    "-crashpad",
)

_VAR_LINE_RE = re.compile(r"^(\s*@\{(name|exec_path|att|lib_dirs|config_dirs|cache_dirs)\}\s*=\s*)(.*)$")
_PROFILE_DECL_RE = re.compile(r"^(\s*profile\s+)(\S+)(.*?)(?:\s+flags=\(([^)]*)\))?\s*(\{\s*(?:#.*)?)$")
_LOCAL_INC_RE = re.compile(r"^(\s*include\s+if\s+exists\s+<local/)([^>]+)(>.*)$")


@dataclass
class ProfileSuggestion:
    """Ranked candidate AppArmor profile from a similar application."""

    profile: AppArmorProfile
    score: int
    matched_app_name: str
    reasons: list[str]

    @property
    def label(self) -> str:
        app_part = f" ({self.matched_app_name})" if self.matched_app_name else ""
        why = ", ".join(self.reasons[:3]) if self.reasons else "confined desktop profile"
        return f"★ {self.profile.filename}{app_part} — matches {why} [{self.profile.origin.value}]"


def is_usable_donor_profile(profile: AppArmorProfile, exclude_filenames: set[str] | None = None) -> bool:
    """Return True if `profile` is a healthy, genuinely confined top-level application profile."""
    if exclude_filenames and profile.filename in exclude_filenames:
        return False
    if not profile.is_healthy or not profile.raw_content.strip():
        return False
    if profile.mode in (AppArmorMode.UNCONFINED, AppArmorMode.DISABLED):
        return False
    base = profile.filename.removesuffix(".apparmor.d").lower()
    if base == "blocker" or base.startswith(("lsb_", "nvidia_", "snap.", "docker")):
        return False
    return not base.endswith(_HELPER_PROFILE_SUFFIXES)


def _infer_target_categories(app: DesktopApp) -> set[str]:
    cats = set(app.categories)
    low = f"{app.name} {app.generic_name} {app.comment} {app.binary_name}".lower()
    if app.terminal and "TerminalEmulator" not in cats and any(w in low for w in ("terminal", "emulator")):
        cats.add("TerminalEmulator")
    if any(w in low for w in ("terminal", "alacritty", "ghostty", "kitty", "wezterm", "konsole", "foot")):
        cats.add("TerminalEmulator")
    if any(w in low for w in ("web browser", "browser")):
        cats.add("WebBrowser")
    if any(w in low for w in ("messenger", "chat", "matrix", "discord", "slack", "telegram", "signal")):
        cats.add("InstantMessaging")
    if any(w in low for w in ("media player", "video player")):
        cats.add("Video")
        cats.add("Player")
    if any(w in low for w in ("text editor", "code editor")):
        cats.add("TextEditor")
    if any(w in low for w in ("file manager",)):
        cats.add("FileManager")
    return cats


def suggest_similar_profiles(
    target_app: DesktopApp,
    all_profiles: list[AppArmorProfile],
    all_apps: list[DesktopApp],
    *,
    limit: int = 6,
) -> list[ProfileSuggestion]:
    """Rank healthy confined AppArmor profiles on the host by similarity to `target_app`."""
    exclude = set(target_app.matched_apparmor)
    exclude.add(target_app.binary_name)

    # Map profile filename -> DesktopApp if installed
    apps_by_prof: dict[str, DesktopApp] = {}
    for a in all_apps:
        if a.app_id == target_app.app_id:
            continue
        for fn in a.matched_apparmor:
            apps_by_prof.setdefault(fn, a)
        # Also match `foo.apparmor.d` to app whose binary_name is `foo`
        if a.binary_name:
            apps_by_prof.setdefault(f"{a.binary_name}.apparmor.d", a)

    target_cats = _infer_target_categories(target_app)
    target_mimes = {m.split("/", 1)[0] if not m.startswith("x-scheme-handler/") else m for m in target_app.mime_types}
    target_uses_net = target_app.net_report.uses_network

    # Deduplicate `foo` vs `foo.apparmor.d` (prefer `.apparmor.d` or repo-owned confined one)
    best_by_pname: dict[str, AppArmorProfile] = {}
    for p in all_profiles:
        if not is_usable_donor_profile(p, exclude):
            continue
        existing = best_by_pname.get(p.profile_name)
        if existing is None or (p.filename.endswith(".apparmor.d") and not existing.filename.endswith(".apparmor.d")):
            best_by_pname[p.profile_name] = p

    scored: list[ProfileSuggestion] = []
    for p in best_by_pname.values():
        peer_app = apps_by_prof.get(p.filename)
        base_key = p.filename.removesuffix(".apparmor.d").lower()

        peer_cats: set[str] = set(KNOWN_PROFILE_ARCHETYPES.get(base_key, ()))
        peer_mimes: set[str] = set()
        peer_name = ""
        if peer_app is not None:
            peer_cats.update(_infer_target_categories(peer_app))
            peer_mimes = {
                m.split("/", 1)[0] if not m.startswith("x-scheme-handler/") else m for m in peer_app.mime_types
            }
            peer_name = peer_app.name

        score = 0
        reasons: list[str] = []

        # 1. Specific functional categories (TerminalEmulator, WebBrowser, InstantMessaging, etc.)
        shared_specific = [c for c in (target_cats & peer_cats) if c in SPECIFIC_CATEGORY_WEIGHTS]
        shared_specific.sort(key=lambda c: SPECIFIC_CATEGORY_WEIGHTS[c], reverse=True)
        for c in shared_specific:
            score += SPECIFIC_CATEGORY_WEIGHTS[c]
            reasons.append(c)

        # 2. Broad categories (Network, AudioVideo, Graphics, Qt/GTK)
        shared_broad = [c for c in (target_cats & peer_cats) if c in BROAD_CATEGORY_WEIGHTS]
        shared_broad.sort(key=lambda c: BROAD_CATEGORY_WEIGHTS[c], reverse=True)
        for c in shared_broad:
            score += BROAD_CATEGORY_WEIGHTS[c]
            if len(reasons) < 3:
                reasons.append(c)

        # 3. MIME / URL handler overlap
        shared_mimes = sorted(target_mimes & peer_mimes)
        if shared_mimes:
            score += min(18, 6 * len(shared_mimes))
            if len(reasons) < 3:
                reasons.append(shared_mimes[0])

        # 4. Electron / Chromium / network posture alignment
        if "<abstractions/common/electron>" in p.raw_content and any(
            "Electron" in s for s in target_app.net_report.signals
        ):
            score += 22
            reasons.insert(0, "Electron runtime")

        peer_has_net = bool(p.network_rules) or "nameservice" in " ".join(p.abstractions)
        if target_uses_net == peer_has_net and score > 0:
            score += 4

        # Prefer curated upstream/community profiles over generic Blocker baseline templates
        if score >= 12 and p.origin != ProfileOrigin.BLOCKER:
            score += 10

        if score >= 12:
            scored.append(
                ProfileSuggestion(
                    profile=p,
                    score=score,
                    matched_app_name=peer_name,
                    reasons=reasons,
                )
            )

    scored.sort(key=lambda s: (s.score, s.profile.origin.value == "apparmor.d", s.profile.filename), reverse=True)
    return scored[:limit]


def suggest_similar_bwrap_apps(
    target_app: DesktopApp,
    all_apps: list[DesktopApp],
) -> list[tuple[DesktopApp, str]]:
    """Return other installed apps that have a saved Bubblewrap profile, ranked by category similarity."""
    target_cats = _infer_target_categories(target_app)
    ranked: list[tuple[int, str, DesktopApp]] = []
    for a in all_apps:
        if a.app_id == target_app.app_id or not a.has_saved_bwrap:
            continue
        peer_cats = _infer_target_categories(a)
        shared = [c for c in (target_cats & peer_cats) if c in SPECIFIC_CATEGORY_WEIGHTS or c in BROAD_CATEGORY_WEIGHTS]
        shared.sort(key=lambda c: SPECIFIC_CATEGORY_WEIGHTS.get(c, BROAD_CATEGORY_WEIGHTS.get(c, 1)), reverse=True)
        pts = sum(SPECIFIC_CATEGORY_WEIGHTS.get(c, BROAD_CATEGORY_WEIGHTS.get(c, 2)) for c in shared)
        reason = ", ".join(shared[:2]) if shared else "saved sandbox"
        ranked.append((pts, reason, a))

    ranked.sort(key=lambda item: (item[0], item[2].name.lower()), reverse=True)
    return [(app, reason) for _, reason, app in ranked]


def clone_bwrap_profile_for_app(donor_profile: BwrapProfile, target_app: DesktopApp) -> BwrapProfile:
    """Copy sandbox flags and folder rules from `donor_profile` onto `target_app`."""
    return dataclasses.replace(
        donor_profile,
        app_id=target_app.app_id,
        app_name=target_app.name,
        exec_cmd=target_app.exec_line,
        desktop_filename=target_app.desktop_filename,
        xdg_folders=dict(donor_profile.xdg_folders),
        extra_binds=list(donor_profile.extra_binds),
        custom_args=list(donor_profile.custom_args),
    )


def _attachment_pattern_for_binary(bin_path: str, wrapper_targets: list[str]) -> str:
    """Build a clean AppArmor attachment pattern covering `bin_path` (and `/{,usr/}bin/` idiom)."""
    paths: list[str] = []
    if bin_path.startswith("/usr/bin/"):
        paths.append(f"/{{,usr/}}bin/{Path(bin_path).name}")
    elif bin_path.startswith("/"):
        paths.append(bin_path)
    for wt in wrapper_targets:
        if wt.startswith("/") and wt not in paths:
            paths.append(wt)
    if not paths:
        return bin_path
    if len(paths) == 1:
        return paths[0]
    return "{" + ",".join(paths) + "}"


@dataclass
class _CloneTarget:
    """What a cloned profile says about the app it is for."""

    name: str  # the new profile name
    bin_path: str
    wrappers: list[str]
    attachment: str
    exec_val: str
    lib_dirs: list[str]
    cfg_slugs: list[str]  # sorted

    @classmethod
    def for_app(cls, app: DesktopApp, name: str) -> _CloneTarget:
        bin_path = app.binary_path
        wrappers = resolve_wrapper_targets(bin_path)
        exec_entries = [bin_path] + [w for w in wrappers if w != bin_path]
        lib_dirs = [f"@{{lib}}/{name}"]
        for wt in wrappers:
            parent = str(Path(wt).parent)
            if parent.startswith(("/opt/", "/usr/lib/", "/usr/share/")) and parent not in lib_dirs:
                lib_dirs.append(parent)
        slugs = {name}
        if app.binary_name:
            slugs.add(app.binary_name)
        app_slug = re.sub(r"[^A-Za-z0-9._-]+", "", app.name.replace(" ", ""))
        if app_slug and app_slug.lower() != name.lower():
            slugs.add(app_slug)
        return cls(
            name=name,
            bin_path=bin_path,
            wrappers=wrappers,
            attachment=_attachment_pattern_for_binary(bin_path, wrappers),
            exec_val=" ".join(p for p in exec_entries if p.startswith("/")) or bin_path,
            lib_dirs=lib_dirs,
            cfg_slugs=sorted(slugs),
        )

    def extra_rules(self) -> list[str]:
        """The app's own binary and per-user config, cache and data paths."""
        rules = [
            "",
            f"  # Target binary & user config/cache paths added by Blocker for {self.name}",
            f"  {self.bin_path} mrix,",
        ]
        rules += [f"  {wt} mrix," for wt in self.wrappers if wt != self.bin_path]
        for slug in self.cfg_slugs:
            rules += [
                f"  owner @{{HOME}}/.config/{slug}/{{,**}} rwk,",
                f"  owner @{{HOME}}/.cache/{slug}/{{,**}} rwk,",
                f"  owner @{{HOME}}/.local/share/{slug}/{{,**}} rwk,",
            ]
        return rules

    def variable_line(self, line: str, prefix: str, vname: str, old_val: str) -> str | None:
        """A donor @{variable} line rewritten for the app; None drops variables Blocker does not set."""
        if vname == "att":
            return line if old_val.strip() == '""' else f"{prefix}/att/{self.name}/"
        values = {
            "name": self.name,
            "exec_path": self.exec_val,
            "lib_dirs": " ".join(self.lib_dirs),
            "config_dirs": " ".join(f"@{{user_config_dirs}}/{s}" for s in self.cfg_slugs),
            "cache_dirs": " ".join(f"@{{user_cache_dirs}}/{s}" for s in self.cfg_slugs),
        }
        return f"{prefix}{values[vname]}" if vname in values else None


def _cloned_header(donor: AppArmorProfile, app: DesktopApp) -> list[str]:
    """The donor's copyright and licence header (or an SPDX line) followed by Blocker's banner."""
    banner = (
        f"# Adapted by Blocker for {app.name} ({app.binary_path})\n"
        f"# Cloned from template peer: {donor.file_path} (original copyright & license preserved above)"
    )
    orig_header = extract_header_comments(donor.raw_content)
    if orig_header:
        return [orig_header, "#", banner, ""]
    return ["# SPDX-License-Identifier: GPL-2.0-only", banner, ""]


def _body_start(lines: list[str]) -> int:
    """Index of the first line after the leading comments and blank lines."""
    for idx, ln in enumerate(lines):
        s = ln.strip()
        if s and not s.startswith("#"):
            return idx
    return len(lines)


def _profile_decl(match: re.Match[str], target: _CloneTarget, mode: AppArmorMode) -> str:
    p_kw, _old_name, _old_att, old_flags_csv, brace_tail = match.groups()
    flags = [f.strip() for f in (old_flags_csv or "").split(",") if f.strip()]
    flags = [f for f in flags if f not in ("unconfined", "complain")] or ["attach_disconnected"]
    if mode == AppArmorMode.COMPLAIN:
        flags.append("complain")
    return f"{p_kw}{target.name} {target.attachment} flags=({','.join(flags)}) {brace_tail}"


def _insert_before_last_brace(out_lines: list[str], block: list[str]) -> None:
    for r_idx in range(len(out_lines) - 1, -1, -1):
        if out_lines[r_idx].strip() == "}":
            out_lines[r_idx:r_idx] = block
            return


def adapt_profile_for_app(
    donor: AppArmorProfile,
    target_app: DesktopApp,
    *,
    new_profile_name: str,
    mode: AppArmorMode = AppArmorMode.COMPLAIN,
) -> str:
    """Clone `donor` AppArmor profile for `target_app`, preserving upstream copyright/license headers."""
    target = _CloneTarget.for_app(target_app, new_profile_name)
    extra_rules = target.extra_rules()
    lines = donor.raw_content.splitlines()
    out_lines = _cloned_header(donor, target_app)
    wrote_local_inc = in_profile_body = False

    for ln in lines[_body_start(lines) :]:
        if not in_profile_body:
            if vm := _VAR_LINE_RE.match(ln):
                if (rewritten := target.variable_line(ln, *vm.groups())) is not None:
                    out_lines.append(rewritten)
                continue
            if pm := _PROFILE_DECL_RE.match(ln):
                out_lines.append(_profile_decl(pm, target, mode))
                in_profile_body = True
                continue
        if in_profile_body and (lm := _LOCAL_INC_RE.match(ln)):
            out_lines += [*extra_rules, "", f"{lm.group(1)}{new_profile_name}{lm.group(3)}"]
            wrote_local_inc = True
            continue
        out_lines.append(ln)

    if in_profile_body and not wrote_local_inc:
        _insert_before_last_brace(out_lines, [*extra_rules, "", f"  include if exists <local/{new_profile_name}>"])
    return "\n".join(out_lines) + "\n"
