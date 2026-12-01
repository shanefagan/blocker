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


def _run_cli_export_rules(raw_target: str) -> int:
    from blocker.backends.sync_bundle import (
        collect_local_ruleset,
        export_bundle_to_file,
        sync_bundle_to_folder,
    )

    target = Path(raw_target).expanduser()
    bundle = collect_local_ruleset()
    if target.suffix.lower() == ".json":
        export_bundle_to_file(bundle, target)
    else:
        sync_bundle_to_folder(bundle, target)
    print(f"Exported {bundle.summary_counts()} to {target}")
    return 0


def _run_cli_import_rules(raw_source: str) -> int:
    from blocker.backends.polkit import ChangeQueue
    from blocker.backends.sync_bundle import (
        load_bundle_from_file,
        load_bundle_from_folder,
        stage_and_apply_bundle,
    )

    src = Path(raw_source).expanduser()
    try:
        bundle = load_bundle_from_folder(src) if src.is_dir() else load_bundle_from_file(src)
    except (OSError, ValueError, KeyError) as exc:
        sys.stderr.write(f"Failed to load ruleset from {src}: {exc}\n")
        return 1

    db = HistoryDB()
    queue = ChangeQueue(db=db)
    bw_n, priv_n, notes = stage_and_apply_bundle(bundle, queue, db)
    for n in notes:
        print(n)
    if priv_n > 0:
        ok, msg, _ = queue.apply_via_pkexec()
        stream = sys.stdout if ok else sys.stderr
        stream.write(msg + "\n")
        return 0 if ok else 1
    _ = bw_n
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv if argv is None else argv)
    if "--version" in args:
        print(f"blocker {selfcheck.blocker_version()}")
        return 0
    if "--check-install" in args:
        return selfcheck.check_install()
    if "--history" in args:
        return _run_cli_history()
    if "--export-rules" in args:
        idx = args.index("--export-rules") + 1
        if idx >= len(args):
            sys.stderr.write("blocker --export-rules requires a target folder or .json path\n")
            return 2
        return _run_cli_export_rules(args[idx])
    if "--import-rules" in args:
        idx = args.index("--import-rules") + 1
        if idx >= len(args):
            sys.stderr.write("blocker --import-rules requires a source folder or .json path\n")
            return 2
        return _run_cli_import_rules(args[idx])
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
            page_map = {"apps": 0, "radar": 1, "apparmor": 2, "ufw": 3, "history": 4, "posture": 5}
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
