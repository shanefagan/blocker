"""What went wrong after a change, and what can be done: try again, find the limit that is the reason and
lift only that one, say that it's fine, undo, or report it."""

from __future__ import annotations

import subprocess
import threading

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QGridLayout,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from blocker import app_updates, problems
from blocker.backends.bwrap import load_bwrap_profile, save_bwrap_profile
from blocker.backends.history_db import HistoryDB
from blocker.backends.sandbox_try import start
from blocker.i18n import tr
from blocker.ui.widgets import run_off_gui_thread


class ProblemDialog(QDialog):
    showProfile = Signal(str)  # the AppArmor page has more about it
    reportRequested = Signal(str)  # an app's ID, "" for none
    _progress = Signal(int, int)

    def __init__(self, problem: problems.Problem, db: HistoryDB, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.problem, self.db = problem, db
        self.changed = False  # something here was done about it
        self._stop = threading.Event()
        self._finding: problems.Finding | None = None
        self.setWindowTitle(tr("What Can I Do?"))
        self.setMinimumWidth(560)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 18, 18, 18)
        lay.setSpacing(12)

        self.title = QLabel(problem.title)
        font = self.title.font()
        font.setPointSize(font.pointSize() + 3)
        font.setBold(True)
        self.title.setFont(font)
        self.title.setWordWrap(True)
        self.title.setTextFormat(Qt.TextFormat.PlainText)
        self.text = QLabel(problem.detail)
        self.text.setWordWrap(True)
        self.text.setTextFormat(Qt.TextFormat.PlainText)
        lay.addWidget(self.title)
        lay.addWidget(self.text)
        self.said = QPlainTextEdit()
        self.said.setReadOnly(True)
        self.said.setMaximumHeight(110)
        self.said.setAccessibleName(tr("The last it said"))
        lay.addWidget(self.said)
        self._show_said(problems.last_words(problem))

        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setVisible(False)
        lay.addWidget(self.bar)
        self._progress.connect(lambda done, of: (self.bar.setMaximum(of), self.bar.setValue(done)))

        self.line = QFrame()
        self.line.setFrameShape(QFrame.Shape.HLine)
        lay.addWidget(self.line)
        self.rows = QGridLayout()
        self.rows.setHorizontalSpacing(14)
        self.rows.setVerticalSpacing(10)
        self.rows.setColumnStretch(1, 1)
        lay.addLayout(self.rows)
        self.buttons: dict[str, QPushButton] = {}
        self._fill()
        lay.addStretch(1)
        self.close_btn = QPushButton(tr("Close"))
        self.close_btn.clicked.connect(self.reject)
        lay.addWidget(self.close_btn, 0, Qt.AlignmentFlag.AlignRight)

    # -- what there is to do ---------------------------------------------------------------------
    def _row(self, key: str, label: str, text: str, do, *, on: bool = True) -> None:
        button = QPushButton(label)
        button.clicked.connect(do)
        button.setEnabled(on)
        about = QLabel(text)
        about.setWordWrap(True)
        button.setAccessibleDescription(text)
        at = len(self.buttons)
        self.rows.addWidget(button, at, 0, Qt.AlignmentFlag.AlignTop)
        self.rows.addWidget(about, at, 1)
        self.buttons[key] = button

    def _clear(self) -> None:
        while self.rows.count():
            if (w := self.rows.takeAt(0).widget()) is not None:
                w.hide()
                w.deleteLater()
        self.buttons.clear()

    def _fill(self) -> None:
        self._clear()
        p, app = self.problem, self.problem.app
        name = app.name if app is not None else p.change.subject
        if self._finding is not None and self._finding.kind == "found":
            self._row(
                "allow",
                tr("Allow That"),
                tr("{app} keeps its sandbox with every other limit. You can undo it in History.").format(app=name),
                self._allow,
            )
        if p.source == problems.CLOSED and app is not None:
            running = bool(app.running_pids)
            self._row(
                "try",
                tr("Try It Again"),
                tr("It is running now. Close it first.")
                if running
                else tr("Starts it in its sandbox for a few seconds. If it stays open, this is over."),
                self._try,
                on=not running,
            )
            if self._finding is None or self._finding.kind == "stopped":
                self._row(
                    "why",
                    tr("Find the Reason"),
                    tr(
                        "Starts it several times for a few seconds, each time with one limit fewer, and closes it "
                        "again. Its window may come and go. This takes up to two minutes."
                    ),
                    self._find,
                    on=not running,
                )
        if p.source in (problems.DENIED, problems.BROKEN):
            self._row(
                "profile",
                tr("Show the Profile"),
                tr("What it denied, with a button to allow it, and the profile's text to correct."),
                lambda: self._leave(self.showProfile, p.change.subject),
            )
        self._row(
            "undo",
            tr("Undo the Change"),
            tr("Puts back how it was before “{title}”.").format(title=p.change.title),
            self._undo,
        )
        if p.source != problems.BROKEN:
            self._row(
                "fine",
                tr("It's Fine"),
                tr("Takes the mark away and changes nothing. You are told if it happens again."),
                self._fine,
            )
        self._row(
            "report",
            tr("Report a Problem…"),
            tr("Makes the text for a bug report, without names and files in it."),
            lambda: self._leave(self.reportRequested, app.app_id if app is not None else ""),
        )

    def _show_said(self, text: str) -> None:
        self.said.setPlainText(text)
        self.said.setVisible(bool(text))

    def _say(self, title: str, text: str, said: str = "") -> None:
        self.title.setText(title)
        self.text.setText(text)
        self._show_said(said[-1200:])
        self._fill()
        first = next(iter(self.buttons.values()))
        first.setDefault(True)
        first.setFocus()
        self._fit()

    def _fit(self) -> None:
        """As high as what it says now, once Qt has worked out the rows."""
        QTimer.singleShot(0, self, lambda: self.resize(self.width(), self.layout().totalHeightForWidth(self.width())))

    def _leave(self, signal, value: str) -> None:
        self.accept()
        signal.emit(value)

    # -- doing it --------------------------------------------------------------------------------
    def _over(self, title: str, text: str) -> None:
        self.db.settle(change_id=self.problem.change.id)
        self.changed = True
        self.title.setText(title)
        self.text.setText(text)
        self._show_said("")
        self._clear()
        self.line.setVisible(False)
        self.close_btn.setDefault(True)
        self.close_btn.setFocus()
        self._fit()

    def _busy(self, work, *args):
        """Run it off the window's thread. Closing the window, or Stop, ends it after the start it is at."""
        self._stop.clear()
        for button in self.buttons.values():
            button.setEnabled(False)
        self.bar.setMaximum(0)
        self.bar.setVisible(True)
        self.close_btn.setText(tr("Stop"))
        try:
            return run_off_gui_thread(work, *args)
        finally:
            self.bar.setVisible(False)
            self.close_btn.setText(tr("Close"))
            self.close_btn.setEnabled(True)

    def reject(self) -> None:
        if self.bar.isVisible():
            self._stop.set()
            self.close_btn.setEnabled(False)
            return
        super().reject()

    def _try(self) -> None:
        app = self.problem.app
        assert app is not None  # noqa: S101 - there is no button for it without one  # nosec B101
        self.text.setText(tr("Starting {app}…").format(app=app.name))
        self._show_said("")
        try:
            got = self._busy(start, load_bwrap_profile(app))
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            self._say(tr("The sandbox couldn't start"), str(exc))
            return
        if got.up:
            app_updates.note_worked(app.app_id)
            self._over(tr("{app} starts").format(app=app.name), tr("The mark is gone. You don't need to do anything."))
        else:
            how = problems.how_it_ended(got.status or 0)
            self._say(
                tr("It still closes right away"),
                tr("This time {how}. Blocker can find out which limit is the reason.").format(how=how),
                got.said,
            )

    def _find(self) -> None:
        app = self.problem.app
        assert app is not None  # noqa: S101  # nosec B101
        self.text.setText(tr("Starting {app} with one limit fewer each time…").format(app=app.name))
        self._show_said("")
        try:
            found = self._busy(
                problems.find_reason, load_bwrap_profile(app), start, self._progress.emit, self._stop.is_set
            )
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            self._say(tr("The sandbox couldn't start"), str(exc))
            return
        self._finding = found
        if found.kind == "fine":
            self._over(tr("{app} starts").format(app=app.name), tr("The mark is gone. You don't need to do anything."))
        elif found.kind == "found":
            may = "\n".join(f"•  {step.text}" for step in found.steps)
            self._say(tr("Found it"), tr("{app} starts when it may:").format(app=app.name) + "\n" + may)
        elif found.kind == "elsewhere":
            self._say(
                tr("The sandbox probably isn't the reason"),
                tr("{app} doesn't start with its limits lifted either. This is the last it said:").format(app=app.name)
                if found.said
                else tr("{app} doesn't start with its limits lifted either.").format(app=app.name),
                found.said,
            )
        else:
            self._say(self.problem.title, self.problem.detail)

    def _allow(self) -> None:
        app, found = self.problem.app, self._finding
        assert app is not None and found is not None  # noqa: S101  # nosec B101
        names = "; ".join(step.text for step in found.steps)
        title = tr("Let {app} {what}").format(app=app.name, what=names)
        try:
            save_bwrap_profile(found.profile(load_bwrap_profile(app)), title=title, db=self.db)
        except (OSError, ValueError) as exc:
            self._say(tr("Not Saved"), str(exc))
            return
        self._over(tr("Allowed"), tr("{app} has it from its next start on.").format(app=app.name))

    def _fine(self) -> None:
        self.db.settle(change_id=self.problem.change.id)
        self.changed = True
        self.accept()

    def _undo(self) -> None:
        ok, message = self.db.revert_change(self.problem.change.id)
        if ok:
            self.changed = True
            self.accept()
        else:
            self._say(tr("Not Undone"), message)
