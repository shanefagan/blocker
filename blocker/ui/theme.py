"""Blocker's colours in one place.

Status tones (green for protected, amber for a warning, red for a problem...) carry meaning, so
they are fixed pairs for dark and light themes. Everything else (borders, panel tints, muted
text, the selected-page accent) comes from the desktop's palette, so Blocker follows the
desktop's colour scheme and accent, including high-contrast schemes, and restyles when they change.
"""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

from PySide6.QtCore import SLOT, QObject, Qt, QTimer, Slot
from PySide6.QtDBus import QDBus, QDBusConnection, QDBusMessage, QDBusVariant
from PySide6.QtGui import QColor, QGuiApplication, QIcon, QPainter, QPalette
from PySide6.QtWidgets import QApplication

TONES: dict[str, tuple[str, str, str, str]] = {
    # variant: (dark background, dark text, light background, light text)
    "green": ("#153928", "#6ee7b7", "#dcfce7", "#166534"),
    "teal": ("#113841", "#5eead4", "#ccfbf1", "#115e59"),
    "amber": ("#423112", "#fcd34d", "#fef3c7", "#92400e"),
    "blue": ("#193250", "#93c5fd", "#dbeafe", "#1e40af"),
    "purple": ("#33214b", "#d8b4fe", "#f3e8ff", "#6b21a8"),
    "red": ("#471c21", "#fca5a5", "#fee2e2", "#991b1b"),
    "gray": ("#2b303a", "#9ca3af", "#e5e7eb", "#374151"),
}

# Data-visualisation hues for the flow map (lines and dots on the canvas, not text)
VIZ: dict[str, tuple[str, str]] = {
    # name: (on dark, on light)
    "cyan": ("#06b6d4", "#0891b2"),
    "teal": ("#14b8a6", "#0d9488"),
    "emerald": ("#10b981", "#059669"),
    "blue": ("#3b82f6", "#2563eb"),
    "purple": ("#a855f7", "#7e22ce"),
    "amber": ("#f59e0b", "#d97706"),
    "green": ("#22c55e", "#16a34a"),
    "gray": ("#94a3b8", "#64748b"),
}


def palette() -> QPalette:
    return QApplication.palette()


def is_dark(pal: QPalette | None = None) -> bool:
    return (pal or palette()).color(QPalette.ColorRole.Window).lightness() < 128


def tone(variant: str) -> tuple[str, str]:
    """(background, text) of a status tone for the current theme."""
    dbg, dfg, lbg, lfg = TONES.get(variant, TONES["gray"])
    return (dbg, dfg) if is_dark() else (lbg, lfg)


def tone_color(variant: str) -> QColor:
    return QColor(tone(variant)[1])


def viz(name: str) -> QColor:
    on_dark, on_light = VIZ.get(name, VIZ["gray"])
    return QColor(on_dark if is_dark() else on_light)


def rgba(color: QColor, alpha: float) -> str:
    return f"rgba({color.red()}, {color.green()}, {color.blue()}, {alpha:.3f})"


def role(r: QPalette.ColorRole) -> QColor:
    return palette().color(r)


def muted() -> str:
    """Secondary text: the palette's placeholder colour."""
    return role(QPalette.ColorRole.PlaceholderText).name()


def text() -> QColor:
    return role(QPalette.ColorRole.WindowText)


def hairline() -> str:
    """Panel borders: the text colour, faint, so they follow light, dark and high-contrast schemes."""
    return rgba(text(), 0.14 if is_dark() else 0.16)


def tint(alpha: float = 0.03) -> str:
    """A panel surface slightly set off from the window, in the scheme's own text colour."""
    return rgba(text(), alpha)


def accent() -> QColor:
    """The desktop's accent (selection) colour."""
    return role(QPalette.ColorRole.Highlight)


def accent_text() -> str:
    """The accent, readable as text on the window background."""
    a = accent()
    win = role(QPalette.ColorRole.Window)
    if abs(a.lightness() - win.lightness()) < 90:  # too close to the background to read
        a = a.lighter(150) if is_dark() else a.darker(150)
    return a.name()


def accent_soft(alpha: float = 0.20) -> str:
    return rgba(accent(), alpha)


def ensure_icons() -> None:
    """Choose an installed icon theme where the desktop names none, as on Sway and other small ones."""
    if QIcon.themeName().lower() not in ("", "hicolor") or QIcon.hasThemeIcon("user-trash"):
        return
    for name in ("breeze-dark" if is_dark() else "breeze", "breeze", "Adwaita", "Papirus", "Yaru", "elementary"):
        if any((Path(folder) / name / "index.theme").is_file() for folder in QIcon.themeSearchPaths()):
            QIcon.setThemeName(name)
            return


def icon(*names: str) -> QIcon:
    """The first of these the icon theme has. Themes share few names: Breeze has a firewall, Adwaita
    (GNOME) has `-symbolic` icons. Its others are left from older days, in another style, so there the
    symbolic ones come first."""
    if QIcon.themeName().lower().startswith(("adwaita", "yaru", "gnome", "hicolor")):
        for name in names:
            if not (found := _symbolic(name)).isNull():
                return found
    for name in names:
        for look in (QIcon.fromTheme, _symbolic):
            if not (found := look(name)).isNull():
                return found
    return QIcon()


def _symbolic(name: str) -> QIcon:
    """An icon that is only a shape, drawn in the text colour as GTK does."""
    found = QIcon.fromTheme(f"{name}-symbolic")
    if found.isNull():
        return found
    out = QIcon()
    for size in (16, 22, 32, 64):
        pixmap = found.pixmap(size, size)
        painter = QPainter(pixmap)
        painter.setCompositionMode(QPainter.CompositionMode.CompositionMode_SourceIn)
        painter.fillRect(pixmap.rect(), text())
        painter.end()
        out.addPixmap(pixmap)
    return out


class DesktopScheme(QObject):
    """Keeps Blocker dark or light with the desktop where Qt doesn't: on GNOME it goes by GTK 3's theme,
    which stays light when you choose the dark style. Qt may then say that it is dark while its colours are
    light, so this goes by the colours."""

    _SETTINGS = "org.freedesktop.portal.Settings"
    _PATH = "/org/freedesktop/portal/desktop"
    _WANTED: ClassVar = {1: Qt.ColorScheme.Dark, 2: Qt.ColorScheme.Light}  # anything else: no preference
    SETTLE_MS = 400  # what the desktop changes by itself comes first; GNOME also announces it twice

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._ours = self._own_colours = False
        self._wanted: object = 0
        self._settle = QTimer(self, singleShot=True, interval=self.SETTLE_MS)
        self._settle.timeout.connect(self._follow)
        bus = QDBusConnection.sessionBus()
        if not bus.isConnected():
            return
        ask = QDBusMessage.createMethodCall("org.freedesktop.portal.Desktop", self._PATH, self._SETTINGS, "Read")
        ask.setArguments(["org.freedesktop.appearance", "color-scheme"])
        answer = bus.call(ask, QDBus.CallMode.Block, 1000).arguments()
        value = answer[0] if answer else 0
        while isinstance(value, QDBusVariant):
            value = value.variant()
        self._wanted = value
        self._follow()
        self._settle.start()  # Qt asks the desktop as well, and hears back later
        bus.connect(
            "", self._PATH, self._SETTINGS, "SettingChanged", self, SLOT("changed(QString,QString,QDBusVariant)")
        )

    @Slot(str, str, QDBusVariant)
    def changed(self, group: str, key: str, value: QDBusVariant) -> None:
        if (group, key) == ("org.freedesktop.appearance", "color-scheme"):
            self._wanted = value.variant()
            self._settle.start()

    def _follow(self) -> None:
        hints = QGuiApplication.styleHints()
        scheme = self._WANTED.get(self._wanted)  # type: ignore[call-overload]
        if self._own_colours:
            QApplication.setPalette(QPalette())  # back to the desktop's, to see whether they are right now
            self._own_colours = False
        if scheme is None:
            if self._ours:
                hints.setColorScheme(Qt.ColorScheme.Unknown)
            self._ours = False
        elif is_dark() == (scheme == Qt.ColorScheme.Dark):
            pass
        elif hints.colorScheme() != scheme:
            hints.setColorScheme(scheme)
            self._ours = True
            self._settle.start()  # and see what came of it
        else:
            QApplication.setPalette(QApplication.style().standardPalette())
            self._own_colours = True


def repolish(root) -> None:
    """Re-apply every style sheet under `root` so they pick up a new palette.

    Qt resolves a style-sheeted widget's palette once, when it is polished; after a colour-scheme
    switch such widgets (and the plain ones inside them) keep the old colours until re-polished.
    Only top-level windows are told about the switch, so the main window calls this for the rest.
    """
    from PySide6.QtWidgets import QWidget

    for w in [root, *root.findChildren(QWidget)]:
        restyle = getattr(w, "restyle", None)
        if callable(restyle):
            restyle()  # Blocker's own widgets rebuild their sheets from the new palette
        elif sheet := w.styleSheet():
            w.setStyleSheet(sheet)
