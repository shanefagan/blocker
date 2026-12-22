"""What a saved screen-sharing grant covers: the whole screen, or which windows.

Each desktop's portal keeps this in its own format inside the permission store. KDE's is a Qt data
stream, GNOME's plain D-Bus values; for others the grant is shown without saying what it covers.
"""

from __future__ import annotations

import struct
from typing import Any

from blocker.i18n import tr

SCREEN, WINDOW, REGION = "screen", "window", "region"


class _QtStream:
    """The few QDataStream types KDE's portal writes (big-endian, Qt 6)."""

    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.at + n > len(self.data):
            raise ValueError("cut short")
        self.at += n
        return self.data[self.at - n : self.at]

    def uint(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def string(self) -> str:
        size = self.uint()
        return "" if size == 0xFFFFFFFF else self.take(size).decode("utf-16-be", errors="replace")

    def variant(self) -> Any:
        kind = self.uint()
        self.take(1)  # "is null"
        if kind == 9:  # QVariantList
            return [self.variant() for _ in range(min(self.uint(), 1000))]
        if kind == 10:
            return self.string()
        if kind == 0x13:  # QRect: left, top, right, bottom
            left, top, right, bottom = struct.unpack(">4i", self.take(16))
            return (right - left + 1, bottom - top + 1)
        if kind == 0x15:  # QSize
            return struct.unpack(">2i", self.take(8))
        if kind == 0x10000:  # a type of KDE's own: QList<WindowRestoreInfo>, (app ID, title) pairs
            if b"WindowRestoreInfo" not in self.take(self.uint()):
                raise ValueError("unknown type")
            return [(self.string(), self.string()) for _ in range(min(self.uint(), 1000))]
        raise ValueError("unknown type")


def _kde(blob: bytes) -> list[tuple[str, str]]:
    stream = _QtStream(blob)
    found = {stream.string(): stream.variant() for _ in range(min(stream.uint(), 50))}
    out = [(WINDOW, title or app) for app, title in found.get("windows", ())]
    region = found.get("region", (0, 0))
    if found.get("outputs"):
        out.append((REGION, "") if region[0] > 0 and region[1] > 0 else (SCREEN, ""))
    return out


def _gnome(streams: Any) -> list[tuple[str, str]]:
    out = []
    for _id, kind, (_sig, value) in streams[2]:
        out.append((WINDOW, value[1] or value[0]) if kind == 2 else (SCREEN, ""))
    return out


def describe(covers: list[tuple[str, str]]) -> str:
    """'the whole screen', 'the window "Inbox"'; '' when unknown."""
    words = {SCREEN: tr("the whole screen"), REGION: tr("part of the screen")}
    return ", ".join(words.get(kind) or tr("the window “{title}”").format(title=title) for kind, title in covers)


def scope(data: Any) -> list[tuple[str, str]]:
    """[(SCREEN | WINDOW | REGION, window title)] from a grant's data as jeepney gives it; [] if unknown."""
    try:
        signature, (desktop, _version, (_kind, payload)) = data
        if signature != "(suv)":
            return []
        found = _kde(bytes(payload)) if desktop == "KDE" else _gnome(payload) if desktop == "GNOME" else []
    except (ValueError, TypeError, IndexError, KeyError, struct.error):
        return []
    return list(dict.fromkeys(found))
