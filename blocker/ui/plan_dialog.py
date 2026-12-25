"""The plan: changes that bring the system in line with its policy files and Blocker's records."""

from __future__ import annotations

import html

from PySide6.QtCore import Qt
from PySide6.QtGui import QCloseEvent, QFont
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from blocker.backends.history_db import HistoryDB
from blocker.backends.polkit import ChangeQueue, format_actions_diff
from blocker.i18n import tr
from blocker.models import DesktopApp
from blocker.plan import LAYER_LABELS, Plan, PlanItem, finish_apply
from blocker.ui.diff_dialog import DiffHighlighter, PkexecApplyWorker
from blocker.ui.widgets import failure_details, warn_with_details


class PlanDialog(QDialog):
    """Lists every change with its reason; ticked ones are applied as one transaction, then checked."""

    def __init__(self, plan: Plan, apps: list[DesktopApp], db: HistoryDB, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.plan = plan
        self.applied = False
        self._apps = apps
        self._queue = ChangeQueue(db=db)
        self._worker: PkexecApplyWorker | None = None
        self._running: list[PlanItem] = []
        self.setWindowTitle(tr("Plan"))
        self.resize(980, 620)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(10)

        intro = QLabel(
            tr(
                "These changes bring the system in line with its policy files and what you chose in Blocker. Untick "
                "what should stay as it is. Changes to system files ask for your password once, and History can undo "
                "them."
            )
        )
        intro.setWordWrap(True)
        root.addWidget(intro)

        splitter = QSplitter(Qt.Orientation.Vertical, self)
        self.tree = QTreeWidget(splitter)
        self.tree.setColumnCount(3)
        self.tree.setHeaderLabels([tr("Change"), tr("Layer"), tr("Why")])
        self.tree.setRootIsDecorated(False)
        self.tree.setWordWrap(True)
        hdr = self.tree.header()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        hdr.resizeSection(0, 440)
        for item in plan.items:
            row = QTreeWidgetItem([item.change, tr(LAYER_LABELS[item.layer]), item.reason])
            row.setFlags(row.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            row.setCheckState(0, Qt.CheckState.Checked)
            row.setToolTip(2, item.reason)
            self.tree.addTopLevelItem(row)
        self.tree.currentItemChanged.connect(self._show_preview)
        self.tree.itemChanged.connect(lambda *_: self._update_buttons())

        self.preview = QPlainTextEdit(splitter)
        self.preview.setReadOnly(True)
        mono = QFont("JetBrains Mono")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        mono.setPointSize(10)
        self.preview.setFont(mono)
        self._highlighter = DiffHighlighter(self.preview.document())
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 3)
        root.addWidget(splitter, stretch=1)

        self.notes_lbl = QLabel(
            tr("<b>Not covered by this plan:</b><br>") + "<br>".join(f"• {html.escape(n)}" for n in plan.notes)
        )
        self.notes_lbl.setTextFormat(Qt.TextFormat.RichText)
        self.notes_lbl.setWordWrap(True)
        self.notes_lbl.setVisible(bool(plan.notes))
        root.addWidget(self.notes_lbl)

        self.progress = QProgressBar(self)
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(8)
        self.progress.setVisible(False)
        root.addWidget(self.progress)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        self.close_btn = QPushButton(tr("Close"))
        self.close_btn.clicked.connect(self.reject)
        buttons.addWidget(self.close_btn)
        self.apply_btn = QPushButton(tr("Apply"))
        self.apply_btn.setDefault(True)
        self.apply_btn.clicked.connect(self._apply)
        buttons.addWidget(self.apply_btn)
        root.addLayout(buttons)

        if plan.items:
            self.tree.setCurrentItem(self.tree.topLevelItem(0))
        else:
            self.preview.setPlainText(tr("In sync: the system matches its policy files and Blocker's records."))
        self._update_buttons()

    # -- state ---------------------------------------------------------------------------------
    def selected_items(self) -> list[PlanItem]:
        return [
            item
            for idx, item in enumerate(self.plan.items)
            if self.tree.topLevelItem(idx).checkState(0) == Qt.CheckState.Checked
        ]

    def _busy(self) -> bool:
        return self._worker is not None and self._worker.isRunning()

    def _update_buttons(self) -> None:
        chosen = self.selected_items()
        busy = self._busy()
        needs_pw = any(i.needs_root for i in chosen)
        label = tr("Apply {n}…") if needs_pw else tr("Apply {n}")  # … as it asks for a password
        self.apply_btn.setText(label.format(n=len(chosen)) if chosen else tr("Apply"))
        self.apply_btn.setEnabled(bool(chosen) and not busy)
        self.close_btn.setEnabled(not busy)
        self.tree.setEnabled(not busy)
        self.progress.setVisible(busy)

    def _show_preview(self, current: QTreeWidgetItem | None, _prev: object = None) -> None:
        if current is None:
            return
        item = self.plan.items[self.tree.indexOfTopLevelItem(current)]
        text = format_actions_diff(item.actions) if item.actions else item.detail
        why = tr("Why: {reason}").format(reason=item.reason)
        self.preview.setPlainText(f"# {item.change}\n# {why}\n\n{text}")

    def reject(self) -> None:
        if not self._busy():
            super().reject()

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._busy():
            event.ignore()
            return
        super().closeEvent(event)

    # -- apply ---------------------------------------------------------------------------------
    def _apply(self) -> None:
        chosen = self.selected_items()
        if not chosen or self._busy():
            return
        self._running = chosen
        actions = [a for i in chosen for a in i.actions]
        if not actions:
            self._finish(True, "", [], [])
            return
        self._worker = PkexecApplyWorker(self._queue, actions, parent=self)
        self._worker.finishedApply.connect(self._finish)
        self._worker.finished.connect(self._worker.deleteLater)
        self._worker.start()
        self._update_buttons()

    def _finish(self, ok: bool, msg: str, results: list, paired: list) -> None:
        self._worker = None
        res = finish_apply(self._running, self._apps, self._queue, (ok, msg, results, paired))
        self._update_buttons()
        if not res.applied:
            warn_with_details(self, tr("Plan Not Applied"), res.message, failure_details(results))
            return
        self.applied = True
        lines = [res.message]
        lines += [tr("✗ {change}: {err}").format(change=i.change, err=err) for i, err in res.failed]
        lines += res.notes
        if res.verify:
            lines.append(tr("\nAfter applying, the kernel does not match the files:"))
            lines += [f"⚠ {v}" for v in res.verify]
        box = QMessageBox.warning if res.failed or res.verify else QMessageBox.information
        box(self, tr("Plan Applied"), "\n".join(lines))
        self.accept()
