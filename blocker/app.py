"""Entry point: `blocker` or `python -m blocker`."""

from __future__ import annotations

import os
import signal
import sys
import time
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from blocker import APP_ID, APP_NAME, selfcheck
from blocker.backends.history_db import HistoryDB

HERE = Path(__file__).resolve().parent


def _run_cli_history() -> int:
    db = HistoryDB()
    db.scan_system_for_problematic_changes()
    records = db.list_changes(limit=50)
    if not records:
        print(f"No recorded changes in {db.path}")
        return 0
    for r in records:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r.created_at))
        flag = f"[{r.status.upper()}]"
        extra = f" — {r.problem_reason}" if r.problem_reason and r.status == "problematic" else ""
        print(f"#{r.id:<4} {ts}  {r.layer:<8} {r.subject:<20} {flag:<13} {r.title}{extra}")
    return 0


def _run_cli_revert(target: str) -> int:
    db = HistoryDB()
    db.scan_system_for_problematic_changes()
    if target == "last":
        records = [r for r in db.list_changes(limit=50) if r.can_revert and r.is_revert_of is None]
        if not records:
            print("No active changes available to revert.")
            return 0
        change_id = records[0].id
    elif target == "problematic":
        probs = [r for r in db.list_changes(limit=100) if r.status == "problematic" and r.can_revert]
        if not probs:
            print("No problematic changes found.")
            return 0
        failed = 0
        for rec in probs:
            ok, msg = db.revert_change(rec.id)
            print(msg)
            if not ok:
                failed += 1
        return 1 if failed else 0
    else:
        try:
            change_id = int(target.lstrip("#"))
        except ValueError:
            sys.stderr.write(f"Invalid change ID: {target}\n")
            return 2

    ok, msg = db.revert_change(change_id)
    stream = sys.stdout if ok else sys.stderr
    stream.write(msg + "\n")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv if argv is None else argv)
    if "--version" in args:
        print(f"blocker {selfcheck.blocker_version()}")
        return 0
    if "--check-install" in args:
        return selfcheck.check_install()
    if "--history" in args:
        return _run_cli_history()
    if "--revert-last" in args:
        return _run_cli_revert("last")
    if "--revert-problematic" in args:
        return _run_cli_revert("problematic")
    if "--revert" in args:
        idx = args.index("--revert") + 1
        if idx >= len(args):
            sys.stderr.write("blocker --revert requires a change ID\n")
            return 2
        return _run_cli_revert(args[idx])

    QApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication(args)
    app.setApplicationName(APP_NAME)
    app.setOrganizationName("blocker")
    app.setDesktopFileName(APP_ID)

    icon_file = HERE / "icons" / "blocker.svg"
    if icon_file.is_file():
        app.setWindowIcon(QIcon(str(icon_file)))

    from blocker.ui.main_window import MainWindow

    win = MainWindow()
    if "--page" in args:
        idx_arg = args.index("--page") + 1
        if idx_arg < len(args):
            page_map = {"apps": 0, "radar": 1, "apparmor": 2, "ufw": 3, "history": 4}
            if args[idx_arg] in page_map:
                win.switch_to_page(page_map[args[idx_arg]])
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
