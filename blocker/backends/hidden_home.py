"""Whose hidden folders are whose, in a sandbox that shows your real home (files.private: own).

Your documents are what you open apps for. The hidden folders are another matter: they hold every
other app's settings, sessions, tokens and game libraries, and an app has no business in them. So
the ones that aren't the app's own, or the desktop's, look empty to it.

What is the app's own is told by its name, the way apps name their folders. When in doubt an entry
is hidden, which loses nothing: the real one is untouched, and `files.extra` shows it again.
"""

from __future__ import annotations

import json
import os
from fnmatch import fnmatchcase
from pathlib import Path

from blocker.models import BwrapProfile

# What the desktop and its toolkits read or keep up in every app: looks, fonts, file dialogs, the
# trash, recent files, drivers' caches and plug-ins. Nothing here says who you are or lets anyone in.
SHARED: dict[str, tuple[str, ...]] = {
    "": (
        ".icons", ".themes", ".fonts", ".fonts.conf*", ".gtkrc*", ".Xauthority", ".Xdefaults", ".Xresources",
        ".XCompose", ".nv", ".drirc", ".asoundrc", ".pulse*", ".face*", ".hidden", ".directory", ".Trash*",
        ".aspell*", ".hunspell*", ".ladspa", ".lv2", ".vst", ".vst3", ".clap", ".frei0r-1",
    ),
    ".config": (
        "kdeglobals", "kdedefaults", "kcminputrc", "kwinrc", "kiorc", "kioslaverc", "klocalerc", "ktimezonedrc",
        "plasma-localerc", "plasmarc", "breezerc", "oxygenrc", "auroraerc", "darklyrc", "klassy*", "Kvantum",
        "sonnetrc", "kfilepropertiesrc", "baloofilerc", "QtProject.conf", "Trolltech.conf", "qt5ct", "qt6ct", "gtk-*",
        "gtkrc*", "xsettingsd", "fontconfig", "dconf", "glib-2.0", "mimeapps.list", "*-mimeapps.list", "user-dirs.*",
        "pulse", "pipewire", "enchant", "libpaper*", "cups", "MangoHud", "vkBasalt", "frei0r-1", "session",
    ),
    ".local/share": (
        "applications", "icons", "themes", "fonts", "mime", "sounds", "color-schemes", "aurorae", "wallpapers",
        "desktop-directories", "desktoptheme", "kxmlgui5", "kstyle", "sonnet", "hunspell", "glib-2.0", "gvfs-metadata",
        "user-places.xbel*", "recently-used.xbel*", "RecentDocuments", "Trash", "knewstuff3", "gtksourceview-*",
        "vulkan", "ladspa", "lv2", "gstreamer-*", "frei0r-1", "mlt", "mlt-*", "gegl-*", "babl-*", "lensfun",
    ),
    ".local/state": (),
    ".cache": (
        "fontconfig", "fontconfig-*", "mesa_shader_cache*", "radv_builtin_shaders*", "nvidia", "AMD", "amdvlk",
        "vulkan", "thumbnails", "icon-cache.kcache", "plasma_theme_*", "plasma-svgelements*", "ksycoca*",
        "qtshadercache*", "gstreamer-*", "gtk-*", "gegl-*", "babl*", "event-sound-cache*",
    ),
    ".var/app": (),
}  # fmt: skip
# What an editor's terminal and language servers need: shells, version control, toolchains. Tokens and
# history in them stay hidden all the same (bwrap.PRIVATE_HOME_PATHS)
DEV_TOOLS = (
    ".bash*", ".profile", ".zsh*", ".inputrc", "fish", "starship.toml", ".gitconfig", "git", "direnv", "mise",
    ".asdf", ".tool-versions", ".editorconfig", ".clang*", "clangd", "*ccache", ".cmake", ".cargo", ".rustup", ".npm",
    ".nvm", ".bun", ".deno", ".yarn*", "yarn", "pnpm", ".pyenv", "uv", "pip", "pipx", "virtualenv*", "ruff",
    "go-build", "gopls", ".m2", ".gradle", ".sdkman", ".jdks", ".ghcup", ".cabal", ".stack", ".opam", ".rbenv", ".gem",
    ".bundle", ".dotnet", ".nuget", "NuGet", ".vim", ".vimrc", "nvim",
)  # fmt: skip
# Apps that keep things under a name that isn't theirs
ALSO_OWN: dict[str, tuple[str, ...]] = {
    "kate": ("kate*", *DEV_TOOLS),
    "kwrite": ("kate*",),
    "haruna": ("mpv", "yt-dlp*"),
    "mpv": ("yt-dlp*",),
    "shotcut": ("Meltytech",),
    "kdenlive": ("glaxnimate*", "whisper", "huggingface"),
    "code": (".vscode*", *DEV_TOOLS),
    "codium": (".vscode-oss*", "VSCodium", *DEV_TOOLS),
    **dict.fromkeys(("kdevelop", "geany", "zed", "gnomebuilder", "qtcreator"), DEV_TOOLS),
}
_FOLDERS = (".config", ".local", ".cache", ".var")  # looked into, not hidden as a whole
WRITABLE = (".cache", ".local/state")  # an app writes here even when your files are read-only to it
# Programs that run other programs, and last words of an ID that name nobody
_NOBODY = {"python", "python3", "java", "electron", "bash", "env", "node", "wine", "app", "desktop", "client", "gui"}


def _plain(name: str) -> str:
    return "".join(c for c in name.lower() if c.isalnum())


def own_names(profile: BwrapProfile) -> set[str]:
    """The names the app's own folders start with: its program, and what its ID ends with."""
    from blocker.backends.desktop_apps import _clean_exec_to_binary

    _path, binary = _clean_exec_to_binary(profile.exec_cmd)
    binary = binary.lower()
    for suffix in (".sh", ".appimage", "-stable", "-bin", "-desktop", "-gtk", "-qt"):
        binary = binary.removesuffix(suffix)
    last = profile.app_id.rsplit(".", 1)[-1]
    names = {_plain(n) for n in (binary, binary.rstrip("0123456789.-"), last, profile.app_id)}
    return {n for n in names if len(n) >= 3 and n not in _NOBODY}


def _starts_with(entry: str, name: str) -> bool:
    """`obs-studio` and `obsrc` are obs's, `obsidian` isn't; longer names may go on (`kritadisplayrc`)."""
    at = 0
    for ch in name:
        while at < len(entry) and not entry[at].isalnum():
            at += 1
        if at == len(entry) or entry[at] != ch:
            return False
        at += 1
    rest = entry[at:]
    return not rest or not rest[0].isalpha() or rest.startswith("rc") or len(name) >= 5


def is_own(entry: str, names: set[str]) -> bool:
    return any(_starts_with(entry.lower(), n) or any(fnmatchcase(entry, p) for p in ALSO_OWN.get(n, ())) for n in names)


def _entries(home: Path, base: str) -> list[str]:
    """Paths under the home folder of the hidden entries of one of the folders in SHARED."""
    try:
        with os.scandir(home / base) as found:
            return sorted(f"{base}/{e.name}" if base else e.name for e in found if base or e.name.startswith("."))
    except OSError:
        return []


class _Mine:
    """Which entries are an app's own: by name, by Blocker's list of private paths, or because it made
    them in an earlier run."""

    def __init__(self, profile: BwrapProfile) -> None:
        from blocker.backends.bwrap import PRIVATE_HOME_PATHS, _app_owner_tokens

        tokens = _app_owner_tokens(profile)
        self.names = own_names(profile)
        self.paths = {rel for rel, owners in PRIVATE_HOME_PATHS if any(o in tokens for o in owners)}
        self.paths |= set(_made().get(profile.app_id, []))

    def __contains__(self, rel: str) -> bool:
        return rel not in _FOLDERS and (rel in self.paths or is_own(_name(rel), self.names))


def _name(rel: str) -> str:
    return rel.rsplit("/", 1)[-1]


def _is_shared(rel: str) -> bool:
    base = rel.rpartition("/")[0]
    return any(fnmatchcase(_name(rel), pattern) for pattern in SHARED[base])


def own(profile: BwrapProfile, home: Path | None = None) -> list[Path]:
    """The app's own settings and data that exist."""
    home, mine = home or Path.home(), _Mine(profile)
    return [home / rel for base in SHARED for rel in _entries(home, base) if rel in mine]


def others(profile: BwrapProfile, home: Path | None = None) -> list[Path]:
    """The hidden entries of the home folder that belong to other apps."""
    from blocker.backends.bwrap import SENSITIVE_HOME_DIRS, _resolve_private_target

    home = home or Path.home()
    try:
        home_res = home.resolve(strict=True)
    except OSError:
        return []
    mine = _Mine(profile)
    out: list[Path] = []
    for base in SHARED:
        for rel in _entries(home, base):
            if rel in SENSITIVE_HOME_DIRS or rel in _FOLDERS or rel in mine or _is_shared(rel):
                continue  # (keys have a setting of their own)
            if any(k.startswith(f"{rel}/") for k in mine.paths):
                continue
            target = _resolve_private_target(home / rel, home, home_res)  # a link: what it leads to
            if target is not None and (target.is_dir() or target.is_file()):
                out.append(target)  # (nothing to hide in a socket or a pipe)
    return out


def linked_away(profile: BwrapProfile, hidden: list[Path], home: Path | None = None) -> list[tuple[Path, bool]]:
    """Where visible entries lead when that is in a hidden folder, as with a folder of dotfiles that
    ~/.config links into: (the real path, whether it is the app's own)."""
    home, mine = home or Path.home(), _Mine(profile)
    out = []
    for base in SHARED:
        for rel in _entries(home, base):
            if (home / rel).is_symlink() and (rel in mine or _is_shared(rel)):
                target = (home / rel).resolve()
                if target.exists() and any(target.is_relative_to(h) for h in hidden):
                    out.append((target, rel in mine))
    return out


# ---------------------------------------------------------------------------
# Folders an app makes under a name nobody would connect with it. Hiding one at the next start would
# lose what it saved there, so what appears while the app runs, and no other app here explains, is its
# own from then on.
# ---------------------------------------------------------------------------
def _made_file() -> Path:
    return Path.home() / ".local" / "share" / "blocker" / "own_folders.json"


def _made() -> dict[str, list[str]]:
    try:
        data = json.loads(_made_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return (
        {str(k): [str(x) for x in v] for k, v in data.items() if isinstance(v, list)} if isinstance(data, dict) else {}
    )


def entries(home: Path | None = None) -> set[str]:
    home = home or Path.home()
    return {rel for base in SHARED for rel in _entries(home, base)}


def _known_names() -> set[str]:
    from blocker.backends.desktop_apps import SYSTEM_APPS_DIRS, USER_APPS_DIR

    ids = (f.stem for d in (USER_APPS_DIR, *SYSTEM_APPS_DIRS) if d.is_dir() for f in d.glob("*.desktop"))
    return {n for i in ids for n in own_names(BwrapProfile(app_id=i, exec_cmd=i))}


def learn(profile: BwrapProfile, before: set[str]) -> list[str]:
    """After a run: remember which hidden entries the app made. `before` is `entries()` at its start."""
    from blocker.backends.bwrap import PRIVATE_HOME_PATHS, SENSITIVE_HOME_DIRS

    mine = _Mine(profile)
    private = {part for rel, _ in PRIVATE_HOME_PATHS for part in (rel, *map(str, Path(rel).parents))}
    new = [
        rel
        for rel in sorted(entries() - before)
        if rel not in mine and not _is_shared(rel) and rel not in private and rel not in SENSITIVE_HOME_DIRS
    ]
    if new:
        known = _known_names()
        new = [rel for rel in new if not is_own(_name(rel), known)]
    if new:
        made = _made()
        made[profile.app_id] = sorted({*made.get(profile.app_id, []), *new})
        path = _made_file()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = path.with_suffix(f".{os.getpid()}")
        tmp.write_text(json.dumps(made, indent=1), encoding="utf-8")
        tmp.replace(path)
    return new
