"""Report a problem: the text of `blocker.report`, to read, change and copy. Nothing is sent from here."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtDBus import QDBus, QDBusConnection, QDBusMessage
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QFileDialog,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from blocker import report
from blocker.i18n import tr
from blocker.models import DesktopApp
from blocker.ui.widgets import FlowRow, run_off_gui_thread


def open_in_browser(url: str) -> bool:
    """Through the desktop's portal: Blocker's own AppArmor profile lets it start no browser."""
    call = QDBusMessage.createMethodCall(
        "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop", "org.freedesktop.portal.OpenURI", "OpenURI"
    )
    call.setArguments(["", url, {}])
    answer = QDBusConnection.sessionBus().call(call, QDBus.CallMode.Block, 3000)
    return answer.type() == QDBusMessage.MessageType.ReplyMessage


class ReportDialog(QDialog):
    def __init__(self, apps: list[DesktopApp], parent: QWidget | None = None, *, selected: str = "") -> None:
        super().__init__(parent)
        self._found: tuple | None = None  # what the first look at the system found
        self.setWindowTitle(tr("Report a Problem"))
        self.resize(860, 640)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(10)

        intro = QLabel(
            tr(
                "This is what helps to find out why something doesn't work. The names of people, files, folders, "
                "networks and other apps are left out. Read it before you share it: you can change it here. Blocker "
                "sends nothing by itself."
            )
        )
        intro.setWordWrap(True)
        lay.addWidget(intro)

        self.app_cb = QComboBox()
        self.app_cb.setAccessibleName(tr("App with the problem"))
        self.app_cb.addItem(tr("The problem isn't with one app"), "")
        for app in sorted(apps, key=lambda a: a.name.lower()):
            self.app_cb.addItem(app.name, app.app_id)
        self.app_cb.setCurrentIndex(max(0, self.app_cb.findData(selected)))
        self.app_cb.currentIndexChanged.connect(self._make)
        lay.addWidget(self.app_cb)

        self.text = QPlainTextEdit()
        self.text.setAccessibleName(tr("Report"))
        self.text.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        lay.addWidget(self.text, 1)

        self.copy_btn = QPushButton(tr("Copy"))
        self.copy_btn.clicked.connect(self._copy)
        self.save_btn = QPushButton(tr("Save…"))
        self.save_btn.clicked.connect(self._save)
        self.open_btn = QPushButton(tr("Copy and Open GitHub"))
        self.open_btn.setDefault(True)
        self.open_btn.clicked.connect(self._open)
        close = QPushButton(tr("Close"))
        close.clicked.connect(self.reject)
        buttons = FlowRow()
        for button in (self.copy_btn, self.save_btn, self.open_btn, close):
            buttons.addWidget(button)
        lay.addLayout(buttons)
        self.said = QLabel("")
        self.said.setWordWrap(True)
        self.said.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        lay.addWidget(self.said)
        QTimer.singleShot(0, self._make)

    def _collect(self, app_id: str) -> str:
        from blocker.cli import status_data

        if self._found is None:
            self._found = status_data()
        status, apps, profiles = self._found
        return report.make(status, next((a for a in apps if a.app_id == app_id), None), profiles)

    def _make(self) -> None:
        parts = (self.app_cb, self.copy_btn, self.save_btn, self.open_btn)
        for w in parts:
            w.setEnabled(False)
        self.text.setPlainText(tr("Looking at the system…"))
        try:
            text = run_off_gui_thread(self._collect, self.app_cb.currentData())
        except Exception as exc:  # noqa: BLE001 - whoever wants to report a problem shouldn't meet another one
            text = tr("The report couldn't be made: {error}").format(error=exc)
        finally:
            for w in parts:
                w.setEnabled(True)
        self.text.setPlainText(text)
        self.said.setText("")

    def _copy(self) -> None:
        QApplication.clipboard().setText(self.text.toPlainText())
        self.said.setText(tr("Copied."))

    def _open(self) -> None:
        self._copy()
        if open_in_browser(report.NEW_ISSUE):
            self.said.setText(tr("Copied. Paste it into the form on the page that opens."))
        else:
            self.said.setText(tr("Copied. Paste it in a new bug report at {address}").format(address=report.NEW_ISSUE))

    def _save(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, tr("Save Report"), str(Path.home() / "blocker-report.txt"), f"{tr('Text')} (*.txt)"
        )
        if not path:
            return
        try:
            Path(path).write_text(self.text.toPlainText(), encoding="utf-8")
        except OSError as exc:
            QMessageBox.warning(self, tr("Not Saved"), str(exc))
            return
        self.said.setText(tr("Saved to {path}").format(path=path))
