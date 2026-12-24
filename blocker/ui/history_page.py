"""The History page: every change with its diff, the problems found after it, and undoing it."""

from __future__ import annotations

import time

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from blocker import problems, undo_all
from blocker.backends.history_db import (
    ChangeRecord,
    HistoryDB,
    read_recent_ufw_blocks,
)
from blocker.backends.polkit import ChangeQueue
from blocker.i18n import N_, tr, trn
from blocker.models import DesktopApp
from blocker.ui.diff_dialog import DiffHighlighter
from blocker.ui.widgets import (
    FlowRow,
    MetricTile,
    PanelBox,
    StatusBadge,
    make_filter_tabs,
    notice,
    qcolor_for_variant,
    run_off_gui_thread,
)


class _RevertWorker(QThread):
    """Runs HistoryDB.revert_change off the Qt GUI thread so pkexec never freezes the UI."""

    finishedRevert = Signal(bool, str, list)

    def __init__(
        self, db: HistoryDB, change_ids: list[int], parent: QWidget | None = None, *, force: bool = False
    ) -> None:
        super().__init__(parent)
        self._db = db
        self._change_ids = change_ids
        self._force = force

    def run(self) -> None:
        if len(self._change_ids) == 1:
            ok, msg = self._db.revert_change(self._change_ids[0], force=self._force)
            self.finishedRevert.emit(ok, msg, [] if ok else [msg])
            return
        errors: list[str] = []
        for cid in self._change_ids:
            ok, msg = self._db.revert_change(cid)
            if not ok:
                errors.append(f"#{cid}: {msg}")
        n = len(self._change_ids)
        self.finishedRevert.emit(not errors, trn("Undid {n} change.", "Undid {n} changes.", n).format(n=n), errors)


LAYERS = {
    "bwrap": N_("Sandbox"),
    "launcher": N_("Menu entry"),
    "apparmor": N_("AppArmor"),
    "selinux": N_("SELinux"),
    "ufw": N_("Firewall"),
    "firewalld": N_("Firewall"),
    "auditd": N_("AppArmor log"),
    "monitor": N_("Monitor"),
    "mixed": N_("Several"),
}


def _when(ts: float) -> str:
    """Today 14:03, Yesterday 14:03, or the date and time."""
    then, now = time.localtime(ts), time.time()
    clock = time.strftime("%H:%M", then)
    for days, word in ((0, tr("Today {clock}")), (1, tr("Yesterday {clock}"))):
        if then[:3] == time.localtime(now - days * 86400)[:3]:
            return word.format(clock=clock)
    return time.strftime("%Y-%m-%d %H:%M", then)


class HistoryPage(QWidget):
    """Browse recorded SQLite changes over time, correlate denials/crashes, and revert."""

    stateRestored = Signal()
    problemRequested = Signal(int)  # what can be done about a change, by its ID

    def __init__(self, db: HistoryDB, queue: ChangeQueue, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.db = db
        self.queue = queue
        self._revert_worker: _RevertWorker | None = None
        self._records: list[ChangeRecord] = []
        self._apps: list[DesktopApp] = []  # for their names
        self._displayed: list[ChangeRecord] = []
        self._filter_key = "all"

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)

        # Top KPI Metric Strip
        metrics = QHBoxLayout()
        metrics.setSpacing(10)
        self.tile_total = MetricTile(tr("Changes"), "0", str(self.db.path), "blue")
        self.tile_active = MetricTile(tr("Applied"), "0", tr("Can be undone"), "teal")
        self.tile_prob = MetricTile(tr("Problems"), "0", tr("Followed by a crash, denials or errors"), "gray")
        self.tile_rev = MetricTile(tr("Undone"), "0", tr("Taken back"), "purple")
        for t in (self.tile_total, self.tile_active, self.tile_prob, self.tile_rev):
            metrics.addWidget(t, stretch=1)
        root.addLayout(metrics)

        # Search + Global Scan / Batch Revert Bar, then dedicated Filter Tabs row
        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText(tr("Search changes…"))
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._populate_table)
        bar.addWidget(self.search_edit, stretch=1)

        scan_btn = QPushButton(tr("Look for Problems"))
        scan_btn.setToolTip(tr("Checks the system log for denials and errors that followed a change"))
        scan_btn.clicked.connect(self._run_problem_scan)
        bar.addWidget(scan_btn)

        self.revert_prob_btn = QPushButton(tr("↺ Undo All Problems"))
        self.revert_prob_btn.clicked.connect(self._revert_all_problematic)
        bar.addWidget(self.revert_prob_btn)
        self.undo_all_btn = QPushButton(tr("Put Everything Back…"))
        self.undo_all_btn.setToolTip(tr("Undo all that Blocker has in effect here, for example before removing it"))
        self.undo_all_btn.clicked.connect(self._undo_all)
        bar.addWidget(self.undo_all_btn)
        root.addLayout(bar)

        self.filter_tabs = make_filter_tabs(
            [
                (tr("All"), "all"),
                (tr("⚠ Problems"), "problematic"),
                (tr("Can Be Undone"), "active"),
                (tr("Sandbox"), "bwrap"),
                (tr("AppArmor"), "apparmor"),
                (tr("Firewall"), "firewall"),
                (tr("Undone"), "reverted"),
            ],
            self,
        )
        self.filter_tabs.currentChanged.connect(self._on_tab_changed)
        root.addWidget(self.filter_tabs)

        # Master-Detail Vertical Split: Timeline Table (Top) + Snapshot/Diff Inspector (Bottom)
        splitter = QSplitter(Qt.Orientation.Vertical, self)
        root.addWidget(splitter, stretch=1)

        self.table = QTableWidget(0, 6, splitter)
        self.table.setHorizontalHeaderLabels([tr("#"), tr("When"), tr("Where"), tr("What"), tr("Change"), tr("Status")])
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.table.currentCellChanged.connect(lambda row, *_: self._on_row_selected(row))

        # Bottom Inspector Panel
        insp = PanelBox(tr("Details"))
        head_row = QHBoxLayout()
        head_row.setSpacing(8)
        self.sel_title_lbl = QLabel(tr("Select a change above"))
        tf = self.sel_title_lbl.font()
        tf.setWeight(QFont.Weight.Bold)
        self.sel_title_lbl.setFont(tf)
        self.sel_title_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.sel_title_lbl.setWordWrap(True)
        head_row.addWidget(self.sel_title_lbl, stretch=1)

        self.sel_badge = StatusBadge("—", "gray")
        head_row.addWidget(self.sel_badge)
        insp.body_layout.addLayout(head_row)
        act_row = FlowRow(8)

        self.what_btn = QPushButton(tr("What Can I Do?"))
        self.what_btn.setStyleSheet("QPushButton { font-weight: bold; padding: 5px 14px; }")
        self.what_btn.clicked.connect(
            lambda: (rec := self._selected_record()) is not None and self.problemRequested.emit(rec.id)
        )
        self.what_btn.setVisible(False)
        act_row.addWidget(self.what_btn)

        self.flag_btn = QPushButton(tr("Mark as a Problem…"))
        self.flag_btn.clicked.connect(self._flag_selected_problematic)
        act_row.addWidget(self.flag_btn)

        self.stage_undo_btn = QPushButton(tr("Undo with Other Changes"))
        self.stage_undo_btn.clicked.connect(self._stage_selected_rollback)
        act_row.addWidget(self.stage_undo_btn)

        self.revert_now_btn = QPushButton(tr("↺ Undo This Change"))
        self.revert_now_btn.clicked.connect(self._revert_selected_now)
        act_row.addWidget(self.revert_now_btn)

        insp.body_layout.addLayout(act_row)

        bottom_tabs = QTabWidget()
        bottom_tabs.setUsesScrollButtons(False)
        mono = QFont("JetBrains Mono")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        mono.setPointSize(9)

        self.diff_view = QPlainTextEdit()
        self.diff_view.setReadOnly(True)
        self.diff_view.setFont(mono)
        self._highlighter = DiffHighlighter(self.diff_view.document())
        bottom_tabs.addTab(self.diff_view, tr("What Changed"))

        self.ufw_log_view = QPlainTextEdit()
        self.ufw_log_view.setReadOnly(True)
        self.ufw_log_view.setFont(mono)
        bottom_tabs.addTab(self.ufw_log_view, tr("Blocked by the Firewall"))

        insp.body_layout.addWidget(bottom_tabs, stretch=1)
        splitter.addWidget(insp)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 3)

    def reload_history(self) -> None:
        records = self.db.list_changes(limit=300)
        ufw_blocks = read_recent_ufw_blocks(limit=25)
        self.apply_history_snapshot(records, ufw_blocks)

    def apply_history_snapshot(
        self, records: list[ChangeRecord], ufw_blocks: list[str], apps: list[DesktopApp] | None = None
    ) -> None:
        self._records = records
        self._apps = self._apps if apps is None else apps
        total = len(self._records)
        active = sum(1 for r in self._records if r.can_revert and r.is_revert_of is None)
        prob = sum(1 for r in self._records if r.status == "problematic")
        rev = sum(1 for r in self._records if r.status == "reverted")

        self.tile_total.set_metric(str(total), tr("All that Blocker did here"), "blue")
        self.tile_active.set_metric(str(active), tr("Can be undone"), "teal")
        self.tile_prob.set_metric(
            str(prob),
            tr("Followed by a crash, denials or errors"),
            "red" if prob else "green",
        )
        self.tile_rev.set_metric(str(rev), tr("Taken back"), "purple")
        self.revert_prob_btn.setEnabled(prob > 0)

        self.ufw_log_view.setPlainText(
            "\n".join(ufw_blocks) if ufw_blocks else "# No recent [UFW BLOCK] entries found in current boot journal."
        )
        self._populate_table()

    def set_apparmor_available(self, on: bool) -> None:
        """Past AppArmor changes stay listed under All History; the AppArmor filter only shows when usable."""
        for i in range(self.filter_tabs.count()):
            if self.filter_tabs.tabData(i) == "apparmor":
                self.filter_tabs.setTabVisible(i, on)
                if not on and self.filter_tabs.currentIndex() == i:
                    self.filter_tabs.setCurrentIndex(0)

    def _on_tab_changed(self, index: int) -> None:
        key = self.filter_tabs.tabData(index)
        if key:
            self._filter_key = str(key)
            self._populate_table()

    def _populate_table(self) -> None:
        q = self.search_edit.text().strip().lower()
        self.table.blockSignals(True)
        self.table.setRowCount(0)
        self._displayed.clear()

        bold = QFont()
        bold.setWeight(QFont.Weight.DemiBold)

        for rec in self._records:
            if self._filter_key == "problematic" and rec.status != "problematic":
                continue
            if self._filter_key == "active" and not rec.can_revert:
                continue
            if self._filter_key in ("bwrap", "apparmor") and rec.layer != self._filter_key:
                continue
            if self._filter_key == "firewall" and rec.layer not in ("ufw", "firewalld"):
                continue
            if self._filter_key == "reverted" and rec.status != "reverted":
                continue

            hay = f"{rec.id} {rec.layer} {rec.subject} {rec.title} {rec.problem_reason}".lower()
            if q and q not in hay:
                continue

            row = self.table.rowCount()
            self.table.insertRow(row)
            self._displayed.append(rec)

            self.table.setItem(row, 0, QTableWidgetItem(f"#{rec.id}"))
            when_item = QTableWidgetItem(_when(rec.created_at))
            when_item.setToolTip(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(rec.created_at)))
            self.table.setItem(row, 1, when_item)
            self.table.setItem(row, 2, QTableWidgetItem(tr(LAYERS.get(rec.layer, rec.layer))))
            self.table.setItem(row, 3, QTableWidgetItem(rec.subject))

            summary = rec.title
            if problem := problems.explain(rec, self._apps):
                summary = f"⚠ {problem.title}. {problem.detail}  —  {rec.title}"
            item = QTableWidgetItem(summary)
            item.setToolTip(summary)
            self.table.setItem(row, 4, item)

            st_map = {
                "applied": (tr("● Applied"), "green"),
                "problematic": (tr("⚠ Problem"), "red"),
                "reverted": (tr("↺ Undone"), "gray"),
            }
            st_txt, st_var = st_map.get(rec.status, (rec.status, "gray"))
            st_item = QTableWidgetItem(st_txt)
            st_item.setForeground(qcolor_for_variant(st_var))
            st_item.setFont(bold)
            self.table.setItem(row, 5, st_item)

        self.table.blockSignals(False)
        if self._displayed:
            self.table.selectRow(0)
            self._on_row_selected(0)
        else:
            self._on_row_selected(-1)

    def _selected_record(self) -> ChangeRecord | None:
        row = self.table.currentRow()
        if 0 <= row < len(self._displayed):
            return self._displayed[row]
        return None

    def _on_row_selected(self, row: int) -> None:
        if not (0 <= row < len(self._displayed)):
            self.sel_title_lbl.setText(tr("No changes match"))
            self.sel_badge.set_badge("—", "gray")
            self.diff_view.setPlainText(tr("Everything you change in Blocker is listed here and can be undone."))
            self.revert_now_btn.setEnabled(False)
            self.stage_undo_btn.setEnabled(False)
            self.flag_btn.setEnabled(False)
            self.what_btn.setVisible(False)
            return

        rec = self._displayed[row]
        self.sel_title_lbl.setText(f"#{rec.id} · {rec.title}")
        bmap = {
            "applied": (tr("Applied"), "green"),
            "problematic": (tr("Problem"), "red"),
            "reverted": (tr("Undone"), "gray"),
        }
        self.sel_badge.set_badge(*bmap.get(rec.status, (rec.status, "gray")))
        problem = problems.explain(rec, self._apps)
        said = f"{problem.title}. {problem.detail}" if problem is not None else ""
        self.diff_view.setPlainText(self.db.format_change_diff(rec, said))

        can_undo = rec.can_revert
        self.revert_now_btn.setEnabled(can_undo)
        self.stage_undo_btn.setEnabled(can_undo and rec.layer != "bwrap")
        self.flag_btn.setEnabled(can_undo and rec.status != "problematic")
        self.what_btn.setVisible(rec.status == "problematic")

    def _run_problem_scan(self) -> None:
        findings = self.db.scan_system_for_problematic_changes()
        self.reload_history()
        if findings:
            QMessageBox.warning(
                self,
                tr("Problems Found"),
                tr("These followed a recent change:\n\n") + "\n".join(f"• {f}" for f in findings[:8]),
            )
        else:
            QMessageBox.information(
                self,
                tr("No Problems Found"),
                tr("No new denials in the log, and every profile is valid."),
            )

    def _flag_selected_problematic(self) -> None:
        rec = self._selected_record()
        if rec is None:
            return
        note, ok = QInputDialog.getText(
            self,
            "Flag Change as Problematic",
            f"Describe what broke after change #{rec.id} (optional):",
            text="App failed to work as expected",
        )
        if not ok:
            return
        self.db.mark_change_problematic(rec.id, note.strip())
        self.reload_history()
        self.stateRestored.emit()

    def _stage_selected_rollback(self) -> None:
        rec = self._selected_record()
        if rec is None or rec.layer == "bwrap":
            return
        inv_actions = self.db.build_rollback_privileged_actions(rec)
        if not inv_actions:
            QMessageBox.information(self, tr("Nothing to Undo"), tr("This change left nothing to undo."))
            return
        for act in inv_actions:
            self.queue.stage(act)
        notice(
            self,
            trn(
                "Undoing change #{id} now waits with your other changes ({n} step).",
                "Undoing change #{id} now waits with your other changes ({n} steps).",
                len(inv_actions),
            ).format(n=len(inv_actions), id=rec.id),
        )

    def _start_revert_worker(self, change_ids: list[int], is_bulk: bool, *, force: bool = False) -> None:
        if self._revert_worker is not None and self._revert_worker.isRunning():
            return
        self.revert_now_btn.setEnabled(False)
        self.revert_prob_btn.setEnabled(False)
        self.revert_now_btn.setText(tr("Undoing…"))

        worker = _RevertWorker(self.db, change_ids, parent=self, force=force)
        worker.finishedRevert.connect(
            lambda ok, msg, errors: self._on_revert_finished(ok, msg, errors, is_bulk=is_bulk, change_ids=change_ids)
        )
        worker.finished.connect(worker.deleteLater)
        self._revert_worker = worker
        worker.start()

    def _on_revert_finished(
        self, ok: bool, msg: str, errors: list[str], *, is_bulk: bool, change_ids: list[int] | None = None
    ) -> None:
        self._revert_worker = None
        self.revert_now_btn.setText(tr("↺ Undo This Change"))
        self.reload_history()
        self.stateRestored.emit()
        if is_bulk:
            if errors:
                QMessageBox.warning(
                    self, tr("Not Everything Was Undone"), tr("These couldn't be undone:\n") + "\n".join(errors)
                )
            else:
                notice(self, msg)
        elif ok:
            notice(self, msg)
        elif "changed since this transaction" in msg and change_ids:
            ans = QMessageBox.warning(
                self,
                tr("Files Changed Since"),
                tr("{msg}\n\nUndo it anyway and lose those later changes?").format(msg=msg),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans == QMessageBox.StandardButton.Yes:
                self._start_revert_worker(change_ids, is_bulk=False, force=True)
        else:
            QMessageBox.warning(self, tr("Rollback Failed"), msg)

    def _undo_all(self) -> None:
        self.undo_all_btn.setEnabled(False)
        try:
            undo = run_off_gui_thread(undo_all.find)
            if not undo:
                QMessageBox.information(
                    self, tr("Put Everything Back"), tr("Nothing of Blocker's is in effect on this system.")
                )
                return
            steps = "\n".join(f"• {line}" for line in undo.lines())
            ans = QMessageBox.question(
                self,
                tr("Put Everything Back"),
                tr("This will:\n\n{steps}\n\n{stays}\n\nPut it all back?").format(
                    steps=steps, stays=undo_all.what_stays()
                ),
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
            ok, message = run_off_gui_thread(undo_all.apply, undo, self.db)
            (QMessageBox.information if ok else QMessageBox.warning)(self, tr("Put Everything Back"), message)
        finally:
            self.undo_all_btn.setEnabled(True)
        self.reload_history()
        self.stateRestored.emit()

    def _revert_selected_now(self) -> None:
        rec = self._selected_record()
        if rec is None:
            return
        ans = QMessageBox.question(
            self,
            tr("Undo This Change?"),
            tr("Undo change #{id}?\n\n{title}").format(id=rec.id, title=rec.title),
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        self._start_revert_worker([rec.id], is_bulk=False)

    def _revert_all_problematic(self) -> None:
        prob_list = [r for r in self._records if r.status == "problematic" and r.can_revert]
        if not prob_list:
            return
        ans = QMessageBox.question(
            self,
            tr("Undo All Problems?"),
            trn(
                "Undo the {n} change that was followed by problems?",
                "Undo the {n} changes that were followed by problems, newest first?",
                len(prob_list),
            ).format(n=len(prob_list)),
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        self._start_revert_worker([r.id for r in prob_list], is_bulk=True)
