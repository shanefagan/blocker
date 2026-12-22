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
PAGE_INDEX = {"apps": 0, "radar": 1, "apparmor": 2, "ufw": 3, "history": 4, "posture": 5, "unused": 6, "review": 7}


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
    ns, qt_args = gui_parser.parse_known_args(rest)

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

    from blocker.ui.main_window import MainWindow

    win = MainWindow()
    if ns.page:
        win.switch_to_page(PAGE_INDEX[ns.page])
    win.show()

    signal.signal(signal.SIGINT, lambda *_: app.quit())
    tick = QTimer(interval=250, timeout=lambda: None)
    tick.start()

    shot = os.environ.get("BLOCKER_SCREENSHOT")
    if shot:

        def grab() -> None:
            win.grab().save(shot)
            app.quit()

        QTimer.singleShot(int(os.environ.get("BLOCKER_SCREENSHOT_DELAY_MS", "400")), grab)

    return app.exec()
