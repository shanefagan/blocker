"""Entry point: `blocker` or `python -m blocker`."""

from __future__ import annotations

import argparse
import os
import signal
import sys
from pathlib import Path

from blocker import APP_ID, APP_NAME
from blocker.cli import GUI_PAGES, build_parser, is_cli_argv, normalize_argv, run

HERE = Path(__file__).resolve().parent


def _install_qt_translations(app) -> None:
    """Qt's own words (OK, Cancel, Yes, No in standard dialogs) in the user's language."""
    from PySide6.QtCore import QLibraryInfo, QLocale, QTranslator

    translator = QTranslator(app)
    path = QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)
    if translator.load(QLocale.system(), "qtbase", "_", path):
        app.installTranslator(translator)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv if argv is None else argv)
    rest = args[1:]
    if is_cli_argv(rest):
        parser = build_parser("blocker", include_gui=True)
        ns = parser.parse_args(normalize_argv(rest))
        if ns.page:
            parser.error("--page launches the GUI and cannot be combined with CLI actions")
        return run(ns)

    gui_parser = argparse.ArgumentParser(add_help=False)
    gui_parser.add_argument("--page", choices=GUI_PAGES)
    gui_parser.add_argument("--show", default="")
    gui_parser.add_argument("--background", action="store_true")
    ns, qt_args = gui_parser.parse_known_args(rest)

    from blocker.backends import app_link

    shot = os.environ.get("BLOCKER_SCREENSHOT")
    if not shot and app_link.socket_path().exists():  # one Blocker is enough: bring that one up
        page = "" if ns.background else ns.page or ""
        if app_link.show_in_open_app(page, ns.show, os.environ.get("XDG_ACTIVATION_TOKEN", ""), quiet=ns.background):
            return 0

    # GUI only from here on: Qt is imported lazily so the CLI works without a display
    from PySide6.QtCore import Qt, QTimer
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    QApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication([args[0], *qt_args])  # leave Qt's own options (-platform, -style) to Qt
    app.setApplicationName(APP_NAME)
    app.setOrganizationName("blocker")
    app.setDesktopFileName(APP_ID)

    icon_file = HERE / "icons" / "blocker.svg"
    if icon_file.is_file():
        app.setWindowIcon(QIcon(str(icon_file)))
    _install_qt_translations(app)

    from blocker import preferences
    from blocker.ui.presence import Presence

    stay = not shot and (ns.background or bool(preferences.find("background").get()))
    presence = Presence(app, stay=stay)
    if not ns.background:
        presence.show(ns.page or "", ns.show)

    signal.signal(signal.SIGINT, lambda *_: app.quit())
    if sys.stdin is not None and sys.stdin.isatty():  # so that Ctrl+C gets a chance; not worth waking up for otherwise
        tick = QTimer(app, interval=250)
        tick.timeout.connect(lambda: None)
        tick.start()

    if shot:

        def grab() -> None:
            presence.window.grab().save(shot)
            app.quit()

        QTimer.singleShot(int(os.environ.get("BLOCKER_SCREENSHOT_DELAY_MS", "400")), grab)

    return app.exec()
