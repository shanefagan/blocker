"""One Blocker at a time: its window, its place in the system tray, and being brought up from outside."""

from __future__ import annotations

import contextlib
import ctypes
import gc
import json
import logging
import os
import shlex
import socket
import time

from PySide6.QtCore import QFileSystemWatcher, QObject, QSocketNotifier, Qt, QThread, QTimer, Signal
from PySide6.QtDBus import QDBusConnection, QDBusServiceWatcher
from PySide6.QtGui import QAction, QColor, QIcon, QPainter
from PySide6.QtWidgets import QApplication, QMenu, QSystemTrayIcon

from blocker import preferences
from blocker.backends import app_link, apparmor_lost, missing_files
from blocker.backends.bwrap import _resolve_bwrap_exec_command
from blocker.backends.mac import detect_mac_support
from blocker.cli import GUI_PAGES
from blocker.i18n import tr
from blocker.ui import theme

PAGE_INDEX = {
    "apps": 0, "radar": 1, "apparmor": 2, "ufw": 3, "history": 4, "posture": 5, "unused": 6, "review": 7, "settings": 8,
}  # fmt: skip


TIDY_AFTER_MS = 2000  # after the window closed: Qt deletes it once it gets round to it
GLANCE_AFTER_MS = 5000  # the desktop is busy enough at login, and may not show notifications yet
TRAY = "org.kde.StatusNotifierWatcher"  # what every tray on Wayland goes by, not only KDE's


def tray_available() -> bool:
    """Whether the desktop shows tray icons now. (Qt asks once and remembers the answer for good.)"""
    if QApplication.platformName() == "xcb":
        return QSystemTrayIcon.isSystemTrayAvailable()
    bus = QDBusConnection.sessionBus()
    return bus.isConnected() and bool(bus.interface().isServiceRegistered(TRAY).value())


def give_back_memory() -> None:
    """What the window used, back to the system. Freed memory otherwise stays with the process."""
    gc.collect()
    with contextlib.suppress(OSError, AttributeError):  # musl has no malloc_trim
        ctypes.CDLL(None).malloc_trim(0)


class Doorbell(QObject):
    """Listens for `app_link.show`: a second `blocker`, or a notification you clicked."""

    rang = Signal(str, str, str)  # page, what to show on it, activation token

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        path = app_link.socket_path()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.unlink(missing_ok=True)  # nobody answered on it: it is from a Blocker that crashed
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(path))
        self._sock.listen(4)
        self._sock.setblocking(False)
        self._path = path
        self._notifier = QSocketNotifier(self._sock.fileno(), QSocketNotifier.Type.Read, self)
        self._notifier.activated.connect(self._answer)

    def _answer(self) -> None:
        with contextlib.suppress(OSError, ValueError, AttributeError):
            conn, _ = self._sock.accept()
            with conn:
                conn.settimeout(0.5)
                asked = json.loads(conn.makefile("rb").readline(4096))
                conn.sendall(b"ok")
            if not asked:
                return  # it only wanted to know whether we are here
            page = str(asked.get("page", ""))
            self.rang.emit(page if page in GUI_PAGES else "", str(asked.get("show", "")), str(asked.get("token", "")))

    def close(self) -> None:
        self._notifier.setEnabled(False)
        self._sock.close()
        self._path.unlink(missing_ok=True)


class _DenialWatch(QThread):
    """Looks through AppArmor's log now and then for files of yours that an app was refused."""

    EVERY_MS = 120_000
    found = Signal(list)  # app IDs

    def __init__(self, parent: QObject) -> None:
        super().__init__(parent)
        self._since = time.time()

    def run(self) -> None:
        from blocker.backends import log_digest
        from blocker.cli import _discover
        from blocker.suggestion_apply import target_profile

        try:
            started = time.time()
            denials = log_digest.suggestions(log_digest.update(), 1)
            if not missing_files.concerns_you(denials, self._since):
                return
            self._since = started
            apps, profiles = _discover()
            news = missing_files.note_denials(
                apps, lambda a: target_profile([profiles[f] for f in a.matched_apparmor if f in profiles], a), denials
            )
            self.found.emit([app_id for app_id in news if not missing_files.put_away(app_id)])
        except Exception:
            logging.getLogger(__name__).exception("Could not look through AppArmor's log")


class _AppArmorGlance(QThread):
    """At login: does AppArmor still work? Says so once if it doesn't, and keeps its note fresh if it does."""

    done = Signal(object)

    def run(self) -> None:
        try:
            lost = apparmor_lost.look()
            if lost is not None:
                apparmor_lost.announce(apparmor_lost.launcher_command())
            self.done.emit(lost)
        except Exception:
            logging.getLogger(__name__).exception("Could not look whether AppArmor works")


class Presence(QObject):
    """Shows the window when asked, and stays in the tray without one while that is turned on. The
    window is built when it is needed and dropped when it closes, so staying costs little."""

    def __init__(self, app: QApplication, *, stay: bool) -> None:
        super().__init__(app)
        self._app = app
        self.window = None
        self.tray: QSystemTrayIcon | None = None
        self._stay = False
        self._watch: _DenialWatch | None = None
        self._lost: apparmor_lost.Lost | None = None
        self._glance: _AppArmorGlance | None = None
        self._scheme: theme.DesktopScheme | None = None
        app.setQuitOnLastWindowClosed(False)
        self.bell = Doorbell(self)
        self.bell.rang.connect(self.show)
        app.aboutToQuit.connect(self.bell.close)
        self.set_stay(stay)

    def set_stay(self, stay: bool) -> None:
        """Follow "Keep Blocker running in the background"."""
        if stay == self._stay:
            return
        self._stay = stay
        if not stay:
            if self._watch is not None:
                self._stop_watching()
            self._drop_tray()
            return
        self._icon = QApplication.windowIcon()
        self._build_menu()
        # The panel with the tray may start after us at login, or be restarted
        self._trays = QDBusServiceWatcher(TRAY, QDBusConnection.sessionBus(), parent=self)
        self._trays.serviceRegistered.connect(lambda _name: QTimer.singleShot(500, self._add_tray))
        self._watcher = QFileSystemWatcher(self)
        folder = missing_files.folder()
        with contextlib.suppress(OSError):
            folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            self._watcher.addPath(str(folder))
        self._watcher.directoryChanged.connect(lambda _path: self._soon.start())
        self._soon = QTimer(self, interval=1000, singleShot=True)
        self._soon.timeout.connect(self.update_tray)
        self._add_tray()
        self._glance = _AppArmorGlance(self)
        self._glance.done.connect(self._glanced)
        self._app.aboutToQuit.connect(self._glance.wait)
        QTimer.singleShot(GLANCE_AFTER_MS, self._glance.start)
        if detect_mac_support().apparmor:
            self._watch = _DenialWatch(self)
            self._watch.found.connect(self._denied)
            self._every = QTimer(self, interval=_DenialWatch.EVERY_MS)
            self._every.timeout.connect(self._watch.start)
            self._every.start()
            self._app.aboutToQuit.connect(self._stop_watching)

    def _add_tray(self) -> None:
        """Our icon, where there is a tray. Without one Blocker still opens from the menu and from
        notifications."""
        if self.tray is None and self._stay and tray_available():
            self.tray = QSystemTrayIcon(self._icon, self)
            self.tray.setContextMenu(self._menu)
            self.tray.activated.connect(self._tray_clicked)
            self.update_tray()
            self.tray.show()

    def _drop_tray(self) -> None:
        if self.tray is not None:
            self.tray.hide()
            self.tray.deleteLater()
            self.tray = None

    def _stop_watching(self) -> None:
        self._every.stop()
        self._watch.wait(5000)

    def _glanced(self, lost: apparmor_lost.Lost | None) -> None:
        self._lost = lost
        self.update_tray()

    def _denied(self, app_ids: list[str]) -> None:
        self.update_tray()
        if preferences.find("missing-files").get():
            for app_id in app_ids[:3]:
                missing_files.announce(app_id, shlex.split(_resolve_bwrap_exec_command()))

    def _build_menu(self) -> None:
        menu = self._menu = QMenu()  # the tray doesn't own it
        self._news = QAction(menu)
        self._news.triggered.connect(lambda: self.show("review", self._news.data() or ""))
        menu.addAction(self._news)
        menu.addAction(tr("Open Blocker"), lambda: self.show())
        menu.addAction(tr("Settings"), lambda: self.show("settings"))
        menu.addSeparator()
        menu.addAction(tr("Quit"), self._app.quit)

    def update_tray(self) -> None:
        """Say in the tray that AppArmor is gone or which app can't get at your files, until you have
        looked at it."""
        if self.tray is None:
            return
        lost = apparmor_lost.news(self._lost)
        waiting = lost or missing_files.waiting()
        self._news.setVisible(bool(waiting))
        if lost is not None:
            self._news.setText(tr("{what}…").format(what=lost.title))
            self._news.setData(lost.key)
        elif waiting:
            app_id, name = waiting[0]
            self._news.setText(tr("{name} can't open some of your files…").format(name=name).replace("&", "&&"))
            self._news.setData(f"{missing_files.CARD}{app_id}")
        self.tray.setIcon(_with_dot(self._icon) if waiting else self._icon)
        self.tray.setToolTip(self._news.text() if waiting else tr("Blocker"))

    def _tray_clicked(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason != QSystemTrayIcon.ActivationReason.Trigger:
            return
        if self.window is not None and self.window.isActiveWindow():
            self.window.close()
        else:
            self.show("review" if self._news.isVisible() else "", self._news.data() if self._news.isVisible() else "")

    def show(self, page: str = "", what: str = "", activation: str = "") -> None:
        if activation:
            os.environ["XDG_ACTIVATION_TOKEN"] = activation  # Qt uses it to come to the front on Wayland
        if self.window is None:
            from blocker.ui.main_window import MainWindow

            if self._scheme is None:
                self._scheme = theme.DesktopScheme(self)
                theme.ensure_icons()
            self.window = MainWindow()
            self.window.closed.connect(self._window_closed)
            self.window.settings_page.changed.connect(self._setting_changed)
        if page:
            self.window.switch_to_page(PAGE_INDEX[page])
        if what:
            self.window.show_card(what)
        self.window.setWindowState(self.window.windowState() & ~Qt.WindowState.WindowMinimized)
        self.window.show()
        self.window.raise_()
        self.window.activateWindow()

    def _window_closed(self) -> None:
        window, self.window = self.window, None
        if window is not None:
            window.deleteLater()
        if not self._stay:
            self._app.quit()
        else:
            self.update_tray()
            QTimer.singleShot(TIDY_AFTER_MS, self, self._tidy)

    def _tidy(self) -> None:
        if self.window is None:
            give_back_memory()

    def _setting_changed(self, key: str, on: bool) -> None:
        if key == "background":
            self.set_stay(on)


def _with_dot(icon: QIcon) -> QIcon:
    out = QIcon()
    for size in (22, 32, 48, 64):
        pixmap = icon.pixmap(size, size)
        p = QPainter(pixmap)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(theme.TONES["amber"][1]))
        p.drawEllipse(int(size * 0.58), int(size * 0.58), int(size * 0.42), int(size * 0.42))
        p.end()
        out.addPixmap(pixmap)
    return out
