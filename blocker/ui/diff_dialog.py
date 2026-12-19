"""Dialog for reviewing unified diffs, exporting root scripts, and applying changes via Polkit."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QCloseEvent, QFont, QSyntaxHighlighter, QTextCharFormat
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from blocker.backends.polkit import ChangeQueue, collect_batch_warnings
from blocker.i18n import tr
from blocker.models import PrivilegedAction
from blocker.ui import theme
from blocker.ui.widgets import failure_details, warn_with_details


class PkexecApplyWorker(QThread):
    """Runs pkexec / pacman / apparmor_parser off the Qt GUI thread so Wayland stays responsive."""

    finishedApply = Signal(bool, str, list, list)

    def __init__(
        self,
        queue: ChangeQueue,
        actions: list[PrivilegedAction],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._queue = queue
        self._actions = actions

    def run(self) -> None:
        ok, msg, results, paired = self._queue.execute_pkexec_actions(self._actions)
        self.finishedApply.emit(ok, msg, results, paired)


class DiffHighlighter(QSyntaxHighlighter):
    """Highlights unified diff lines (+, -, @@, ===) in the preview pane."""

    def __init__(self, document) -> None:
        super().__init__(document)

        self.fmt_header = QTextCharFormat()
        self.fmt_header.setForeground(theme.tone_color("blue"))
        self.fmt_header.setFontWeight(QFont.Weight.Bold)

        self.fmt_add = QTextCharFormat()
        self.fmt_add.setForeground(theme.tone_color("green"))

        self.fmt_del = QTextCharFormat()
        self.fmt_del.setForeground(theme.tone_color("red"))

        self.fmt_hunk = QTextCharFormat()
        self.fmt_hunk.setForeground(theme.tone_color("purple"))

    def highlightBlock(self, text: str) -> None:
        if text.startswith("==="):
            self.setFormat(0, len(text), self.fmt_header)
        elif text.startswith("+") and not text.startswith("+++"):
            self.setFormat(0, len(text), self.fmt_add)
        elif text.startswith("-") and not text.startswith("---"):
            self.setFormat(0, len(text), self.fmt_del)
        elif text.startswith("@@"):
            self.setFormat(0, len(text), self.fmt_hunk)


class ReviewChangesDialog(QDialog):
    """Modal review dialog before executing privileged AppArmor / UFW updates via pkexec."""

    def __init__(self, queue: ChangeQueue, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.queue = queue
        self.applied = False
        self._worker: PkexecApplyWorker | None = None
        self.setWindowTitle(tr("Review Pending Security Policy Changes"))
        self.resize(920, 620)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        intro = QLabel(
            tr(
                "Review every file diff and system command below. Applying executes a single "
                "atomic Polkit (<b>pkexec</b>) transaction and backs up modified files to "
                "<code>/etc/apparmor.d/.blocker-backups/</code>."
            )
        )
        intro.setWordWrap(True)
        root.addWidget(intro)

        w_bg, w_fg = theme.tone("amber")
        self.warn_lbl = QLabel("")
        self.warn_lbl.setWordWrap(True)
        self.warn_lbl.setStyleSheet(
            f"QLabel {{ background-color: {w_bg}; color: {w_fg}; "
            f"border: 1px solid {w_fg}; border-radius: 6px; padding: 8px 10px; }}"
        )
        self.warn_lbl.setVisible(False)
        root.addWidget(self.warn_lbl)

        splitter = QSplitter(Qt.Orientation.Horizontal, self)

        left_box = QWidget(splitter)
        left_layout = QVBoxLayout(left_box)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(6)

        left_lbl = QLabel(tr("<b>Queued Actions</b>"))
        left_layout.addWidget(left_lbl)

        self.action_list = QListWidget(left_box)
        left_layout.addWidget(self.action_list, stretch=1)

        self.remove_btn = QPushButton(tr("Remove Selected Action"))
        self.remove_btn.clicked.connect(self._remove_selected)
        left_layout.addWidget(self.remove_btn)

        right_box = QWidget(splitter)
        right_layout = QVBoxLayout(right_box)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(6)

        right_lbl = QLabel(tr("<b>Unified Diff & Command Preview</b>"))
        right_layout.addWidget(right_lbl)

        self.diff_edit = QPlainTextEdit(right_box)
        self.diff_edit.setReadOnly(True)
        mono = QFont("JetBrains Mono")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        mono.setPointSize(10)
        self.diff_edit.setFont(mono)
        self._highlighter = DiffHighlighter(self.diff_edit.document())
        right_layout.addWidget(self.diff_edit, stretch=1)

        splitter.addWidget(left_box)
        splitter.addWidget(right_box)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 2)
        root.addWidget(splitter, stretch=1)

        self.progress_box = QWidget(self)
        prog_l = QVBoxLayout(self.progress_box)
        prog_l.setContentsMargins(0, 4, 0, 0)
        prog_l.setSpacing(4)
        self.progress_lbl = QLabel("")
        self.progress_lbl.setWordWrap(True)
        prog_l.addWidget(self.progress_lbl)
        self.progress_bar = QProgressBar(self.progress_box)
        self.progress_bar.setRange(0, 0)  # indeterminate pulsing bar
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedHeight(8)
        prog_l.addWidget(self.progress_bar)
        self.progress_box.setVisible(False)
        root.addWidget(self.progress_box)

        btn_row = QHBoxLayout()
        self.export_btn = QPushButton(tr("Export Shell Script…"))
        self.export_btn.clicked.connect(self._export_script)
        btn_row.addWidget(self.export_btn)

        self.clear_btn = QPushButton(tr("Discard All"))
        self.clear_btn.clicked.connect(self._discard_all)
        btn_row.addWidget(self.clear_btn)

        btn_row.addStretch(1)

        self.close_btn = QPushButton(tr("Keep Staged for Later"))
        self.close_btn.clicked.connect(self.reject)
        btn_row.addWidget(self.close_btn)

        self.apply_btn = QPushButton(tr("Authenticate && Apply (pkexec)"))
        self.apply_btn.setDefault(True)
        self.apply_btn.setStyleSheet("QPushButton { font-weight: bold; padding: 7px 16px; }")
        self.apply_btn.clicked.connect(self._apply_now)
        btn_row.addWidget(self.apply_btn)

        root.addLayout(btn_row)
        self._refresh()

    def _is_busy(self) -> bool:
        return self._worker is not None and self._worker.isRunning()

    def reject(self) -> None:
        if self._is_busy():
            return
        super().reject()

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._is_busy():
            event.ignore()
            return
        super().closeEvent(event)

    def _set_busy(self, busy: bool, status_text: str = "") -> None:
        has_any = len(self.queue) > 0
        self.apply_btn.setEnabled((not busy) and has_any)
        self.remove_btn.setEnabled((not busy) and has_any)
        self.export_btn.setEnabled((not busy) and has_any)
        self.clear_btn.setEnabled((not busy) and has_any)
        self.close_btn.setEnabled(not busy)
        self.progress_box.setVisible(busy)
        if busy:
            self.apply_btn.setText(tr("Applying via Polkit…"))
            self.progress_lbl.setText(status_text)
        else:
            self.apply_btn.setText(tr("Authenticate && Apply (pkexec)"))
            self.progress_lbl.setText("")

    def _refresh(self) -> None:
        self.action_list.clear()
        for idx, act in enumerate(self.queue.actions, start=1):
            item = QListWidgetItem(f"{idx}. {act.description}")
            self.action_list.addItem(item)
        self.diff_edit.setPlainText(self.queue.format_diff_preview())
        batch_warnings = collect_batch_warnings(self.queue.actions)
        if batch_warnings:
            bullets = "<br>".join(f"• {w}" for w in batch_warnings)
            self.warn_lbl.setText(
                tr(
                    "<b>⚠ Impact &amp; Risk Notice:</b><br>{bullets}<br><i>Tip: every applied change is stored "
                    "in History &amp; Rollback (or undo from a terminal with <code>blocker "
                    "--revert-last</code>).</i>"
                ).format(bullets=bullets)
            )
            self.warn_lbl.setVisible(True)
        else:
            self.warn_lbl.setVisible(False)
        has_any = len(self.queue) > 0
        busy = self._is_busy()
        self.apply_btn.setEnabled((not busy) and has_any)
        self.remove_btn.setEnabled((not busy) and has_any)
        self.export_btn.setEnabled((not busy) and has_any)
        self.clear_btn.setEnabled((not busy) and has_any)

    def _remove_selected(self) -> None:
        row = self.action_list.currentRow()
        if row >= 0:
            self.queue.remove_at(row)
            self._refresh()

    def _discard_all(self) -> None:
        if len(self.queue) == 0:
            return
        ans = QMessageBox.question(
            self,
            tr("Discard Pending Changes"),
            tr("Discard all staged AppArmor and UFW changes?"),
        )
        if ans == QMessageBox.StandardButton.Yes:
            self.queue.clear()
            self.reject()

    def _export_script(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self,
            tr("Export Shell Script"),
            str(Path.home() / "blocker-changes.sh"),
            "Shell Scripts (*.sh)",
        )
        if not path:
            return
        Path(path).write_text(self.queue.export_shell_script(), encoding="utf-8")
        QMessageBox.information(self, tr("Exported"), tr("Saved standalone shell script to:\n{path}").format(path=path))

    def _apply_now(self) -> None:
        if self._is_busy() or len(self.queue) == 0:
            return
        actions = self.queue.actions
        has_pkg = any(a.kind == "pacman_install" for a in actions)
        status = (
            "Waiting for Polkit authentication and installing package via pacman… "
            "(downloading and compiling AppArmor profiles may take up to a minute)"
            if has_pkg
            else "Waiting for Polkit authentication and applying security changes…"
        )
        self._set_busy(True, status)

        self._worker = PkexecApplyWorker(self.queue, actions, parent=self)
        self._worker.finishedApply.connect(self._on_apply_finished)
        self._worker.finished.connect(self._worker.deleteLater)
        self._worker.start()

    def _on_apply_finished(
        self,
        ok: bool,
        msg: str,
        results: list,
        paired: list,
    ) -> None:
        self._worker = None
        if ok:
            self.queue.commit_applied_batch(paired)
            self._set_busy(False)
            self.applied = True
            detail_lines = [f"✓ {r['description']}" for r in results]
            QMessageBox.information(
                self,
                tr("Changes Applied"),
                msg + ("\n\n" + "\n".join(detail_lines) if detail_lines else ""),
            )
            self.accept()
        else:
            self._set_busy(False)
            warn_with_details(self, tr("Apply Failed or Cancelled"), msg, failure_details(results))
            self._refresh()
