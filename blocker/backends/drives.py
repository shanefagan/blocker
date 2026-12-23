"""Other drives and network folders mounted on this machine (files.drives)."""

from __future__ import annotations

import contextlib
import os
import re
from pathlib import Path

MOUNTS = Path("/proc/self/mounts")
USUAL = ("/mnt", "/media", "/run/media")  # where drives show up, plugged in later ones included
_FILESYSTEMS = re.compile(
    r"^(btrfs|ext[234]|xfs|f2fs|bcachefs|zfs|ntfs3?|fuseblk|exfat|vfat|hfsplus|apfs|iso9660|udf|nfs4?|cifs|smb3"
    r"|9p|virtiofs|ceph|fuse\.(sshfs|rclone|mergerfs|gvfsd-fuse|ntfs-3g|s3fs|glusterfs))$"
)
_SYSTEM = ("/boot", "/efi", "/etc", "/home", "/nix", "/opt", "/root", "/run", "/snap", "/srv", "/tmp", "/usr", "/var")  # noqa: S108  # nosec B108
# Game libraries and another system's leftovers: nothing an app needs to open a file of yours
GAME_LAUNCHERS = {"steam", "lutris", "heroic", "bottles", "gamehub", "protonup", "protontricks", "winetricks"}
_NOT_YOURS = ("SteamLibrary", "steamapps", "lost+found", "System Volume Information", "$RECYCLE.BIN")


def _unescape(field: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), field)


def find() -> list[Path]:
    """The folders that hold other drives: the usual places, and drives mounted anywhere else."""
    out = [Path(p) for p in USUAL if Path(p).is_dir()]
    with contextlib.suppress(OSError):
        for line in MOUNTS.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) < 3 or not _FILESYSTEMS.match(parts[2]):
                continue
            where = _unescape(parts[1])
            if where == "/" or where.startswith(tuple(f"{p}/" for p in (*USUAL, *_SYSTEM))) or where in _SYSTEM:
                continue
            out.append(Path(where))
    return list(dict.fromkeys(out))


def mounted_below(folder: Path) -> list[Path]:
    found = [folder]
    with contextlib.suppress(OSError):
        for line in MOUNTS.read_text(encoding="utf-8", errors="replace").splitlines():
            where = _unescape(line.split()[1]) if line.count(" ") >= 3 else ""
            if where.startswith(f"{folder}/"):
                found.append(Path(where))
    return found


def private_on(folder: Path) -> list[Path]:
    """What files.private: own hides on the drives below a folder: game libraries and hidden folders."""
    out = []
    for drive in mounted_below(folder):
        with contextlib.suppress(OSError):
            for entry in os.scandir(drive):
                hidden = entry.name.startswith(".") and not entry.name.startswith(".Trash")
                if (hidden or entry.name in _NOT_YOURS) and entry.is_dir(follow_symlinks=False):
                    out.append(Path(entry.path))
    return sorted(out)


def holding(path: Path) -> Path | None:
    """The drive a path is on: the innermost mount that counts as one, or None for the system's own."""
    if (top := next((d for d in find() if path.is_relative_to(d)), None)) is None:
        return None
    return max((m for m in mounted_below(top) if path.is_relative_to(m)), key=lambda m: len(m.parts))
