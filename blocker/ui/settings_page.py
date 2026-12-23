"""The Settings page: Blocker's own switches (`blocker.preferences`), each with what it does."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from blocker import preferences
from blocker.i18n import tr
from blocker.ui import theme
from blocker.ui.presence import tray_available
from blocker.ui.widgets import run_off_gui_thread


class SettingsPage(QScrollArea):
    changed = Signal(str, bool)  # a setting's key, and how it is now
    reportRequested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        inner = QWidget()
        self.setWidget(inner)
        lay = QVBoxLayout(inner)
        lay.setContentsMargins(28, 20, 28, 20)
        lay.setSpacing(6)
        self.boxes: dict[str, QCheckBox] = {}
        self._details: list[QLabel] = []
        group = ""
        for pref in preferences.PREFERENCES:
            if not pref.available():
                continue
            if pref.group != group:
                group = pref.group
                lay.addWidget(self._head(tr(group), first=not self.boxes))
            box = QCheckBox(tr(pref.title).replace("&", "&&"))
            box.setAccessibleDescription(tr(pref.detail))
            box.clicked.connect(lambda on, p=pref: self._switch(p, on))
            text = tr(pref.detail) + (" " + tr("Asks for your password.") if pref.password else "")
            if pref.key == "background" and not tray_available():
                text += " " + tr(
                    "This desktop shows no tray, so its icon won't either: open Blocker from the menu or a "
                    "notification. On GNOME, the AppIndicator extension adds a tray."
                )
            lay.addWidget(box)
            lay.addWidget(self._detail(text, indent=26))
            self.boxes[pref.key] = box
        lay.addWidget(self._head(tr("Help")))
        lay.addWidget(
            self._detail(
                tr(
                    "Something doesn't work? This collects what a bug report needs, without your name or your files' "
                    "names. You read it first, and Blocker sends nothing by itself."
                )
            )
        )
        self.report_btn = QPushButton(tr("Report a Problem…"))
        self.report_btn.clicked.connect(self.reportRequested)
        lay.addWidget(self.report_btn, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addStretch(1)
        self.restyle()
        self.refresh()

    @staticmethod
    def _head(text: str, *, first: bool = False) -> QLabel:
        head = QLabel(text)
        f = head.font()
        f.setPointSize(f.pointSize() + 2)
        f.setBold(True)
        head.setFont(f)
        head.setContentsMargins(0, 0 if first else 14, 0, 2)
        return head

    def _detail(self, text: str, *, indent: int = 0) -> QLabel:
        detail = QLabel(text)
        detail.setWordWrap(True)
        detail.setMaximumWidth(760)
        detail.setContentsMargins(indent, 0, 0, 10)
        self._details.append(detail)
        return detail

    def restyle(self) -> None:
        for detail in self._details:
            detail.setStyleSheet(f"color: {theme.muted()};")

    def refresh(self) -> None:
        """Show how things really are; something else may have changed them."""
        for key, box in self.boxes.items():
            box.setChecked(preferences.find(key).get())  # (setChecked doesn't emit clicked)

    def showEvent(self, event) -> None:
        self.refresh()
        super().showEvent(event)

    def _switch(self, pref: preferences.Preference, on: bool) -> None:
        self.setEnabled(False)  # it may wait for a password
        try:
            ok, message = run_off_gui_thread(pref.set, on)
        except OSError as exc:
            ok, message = False, str(exc)
        finally:
            self.setEnabled(True)
        self.refresh()
        if not ok:
            QMessageBox.warning(self, tr("Nothing Changed"), message or tr("It couldn't be changed."))
            return
        self.changed.emit(pref.key, on)
