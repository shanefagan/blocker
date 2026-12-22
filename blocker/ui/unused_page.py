"""Unused Apps workbench: reduce attack surface by finding idle apps and removable packages."""

from __future__ import annotations

import time
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from blocker.backends.unused_apps import (
    UnusedGroup,
    UnusedReport,
    format_size,
    set_group_ignored,
)
from blocker.i18n import tr, trn
from blocker.ui import theme
from blocker.ui.widgets import MetricTile, PanelBox, StatusBadge, make_filter_tabs, qcolor_for_variant


class UnusedAppsPage(QWidget):
    """Read-only surface inspector for idle apps, meta-package protection, and ignore rules."""

    refreshRequested = Signal()
    inspectAppRequested = Signal(str)

    def __init__(self, parent: QWidget | None = None, *, settings_path: Path | None = None) -> None:
        super().__init__(parent)
        self._settings_path = settings_path
        self._report = UnusedReport()
        self._displayed: list[UnusedGroup] = []
        self._filter_key = "removable"
        self._threshold_days: int | None = 30
        self._search_text = ""
        self._sort_col: int | None = None
        self._sort_desc = False

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)

        # Top KPI Metric Strip
        metrics = QHBoxLayout()
        metrics.setSpacing(10)
        self.tile_unused = MetricTile(tr("Unused Targets"), "0", tr("Matched to window"), "amber")
        self.tile_size = MetricTile(tr("Reclaimable Size"), "—", tr("Independently removable packages"), "blue")
        self.tile_risk = MetricTile(tr("High / Medium Risk"), "0", tr("Exposed unused attack surface"), "red")
        self.tile_coverage = MetricTile(tr("History Coverage"), "—", tr("Usage sources active"), "green")
        for t in (self.tile_unused, self.tile_size, self.tile_risk, self.tile_coverage):
            metrics.addWidget(t, stretch=1)
        root.addLayout(metrics)

        # Row 1: Category Filter Tabs (given full width so labels never clip or crowd widgets)
        tab_row = QHBoxLayout()
        tab_row.setSpacing(8)
        self.filter_tabs = make_filter_tabs(
            [
                (tr("Removable"), "removable"),
                (tr("OS && Desktop Defaults"), "protected"),
                (tr("High / Medium Risk"), "risky"),
                (tr("All Unused"), "all"),
                (tr("Outdated && Duplicates"), "cleanup"),
                (tr("Ignored"), "ignored"),
            ],
            self,
        )
        self.filter_tabs.currentChanged.connect(self._on_tab_changed)
        tab_row.addWidget(self.filter_tabs)
        tab_row.addStretch(1)
        root.addLayout(tab_row)

        # Row 2: Search, Threshold Window & Page Actions
        ctrl = QHBoxLayout()
        ctrl.setSpacing(8)

        self.search_edit = QLineEdit(self)
        self.search_edit.setPlaceholderText(tr("Filter by app, package, or binary…"))
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._on_search_changed)
        ctrl.addWidget(self.search_edit, stretch=1)

        self.window_combo = QComboBox(self)
        self.window_combo.addItem(tr("Idle 30+ days"), 30)
        self.window_combo.addItem(tr("Idle 60+ days"), 60)
        self.window_combo.addItem(tr("Idle 90+ days"), 90)
        self.window_combo.addItem(tr("Never opened"), None)
        self.window_combo.currentIndexChanged.connect(self._on_window_changed)
        ctrl.addWidget(self.window_combo)

        self.copy_cmd_btn = QPushButton(tr("Copy Uninstall Command"), self)
        self.copy_cmd_btn.clicked.connect(self._copy_selected_command)
        ctrl.addWidget(self.copy_cmd_btn)

        self.ignore_btn = QPushButton(tr("Ignore"), self)
        self.ignore_btn.clicked.connect(self._toggle_selected_ignored)
        ctrl.addWidget(self.ignore_btn)

        self.refresh_btn = QPushButton(tr("↻ Re-Scan"), self)
        self.refresh_btn.clicked.connect(self.refreshRequested.emit)
        ctrl.addWidget(self.refresh_btn)
        root.addLayout(ctrl)

        # Main Groups Table
        self.table = QTableWidget(0, 6, self)
        self.table.setHorizontalHeaderLabels(
            [
                tr("App / Group"),
                tr("Risk"),
                tr("Last Opened"),
                tr("Package"),
                tr("Size"),
                tr("Removal"),
            ]
        )
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.currentCellChanged.connect(lambda row, *_: self._on_row_selected(row))

        hdr = self.table.horizontalHeader()
        hdr.setSectionsClickable(True)
        hdr.setSortIndicatorShown(True)
        hdr.sectionClicked.connect(self._on_header_clicked)
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(0, 230)
        root.addWidget(self.table, stretch=1)

        # Bottom Inspector Panel
        detail = PanelBox(
            tr("Selected App & Package Details"),
            tr("Read-only audit: Blocker never removes system packages directly"),
            parent=self,
        )
        top_row = QHBoxLayout()
        top_row.setSpacing(8)
        self.sel_title_lbl = QLabel(tr("Select an entry above to inspect details"), detail)
        tf = self.sel_title_lbl.font()
        tf.setWeight(QFont.Weight.Bold)
        self.sel_title_lbl.setFont(tf)
        top_row.addWidget(self.sel_title_lbl)

        self.sel_risk_badge = StatusBadge("—", "gray", detail)
        top_row.addWidget(self.sel_risk_badge)

        self.sel_state_badge = StatusBadge("—", "gray", detail)
        top_row.addWidget(self.sel_state_badge)
        top_row.addStretch(1)

        self.inspect_btn = QPushButton(tr("Inspect in Applications"), detail)
        self.inspect_btn.clicked.connect(self._inspect_selected_app)
        top_row.addWidget(self.inspect_btn)

        self.panel_ignore_btn = QPushButton(tr("Ignore"), detail)
        self.panel_ignore_btn.clicked.connect(self._toggle_selected_ignored)
        top_row.addWidget(self.panel_ignore_btn)
        detail.body_layout.addLayout(top_row)

        self.sel_pkg_lbl = QLabel("", detail)
        self.sel_pkg_lbl.setWordWrap(True)
        detail.body_layout.addWidget(self.sel_pkg_lbl)

        self.sel_apps_lbl = QLabel("", detail)
        self.sel_apps_lbl.setWordWrap(True)
        detail.body_layout.addWidget(self.sel_apps_lbl)

        self.sel_usage_lbl = QLabel("", detail)
        self.sel_usage_lbl.setWordWrap(True)
        detail.body_layout.addWidget(self.sel_usage_lbl)

        cmd_row = QHBoxLayout()
        cmd_row.setSpacing(6)
        self.cmd_edit = QLineEdit(detail)
        self.cmd_edit.setReadOnly(True)
        self.cmd_edit.setPlaceholderText(tr("No automatic uninstall command for this entry"))
        mono = QFont("monospace")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self.cmd_edit.setFont(mono)
        cmd_row.addWidget(self.cmd_edit, stretch=1)

        self.panel_copy_btn = QPushButton(tr("Copy"), detail)
        self.panel_copy_btn.clicked.connect(self._copy_selected_command)
        cmd_row.addWidget(self.panel_copy_btn)
        detail.body_layout.addLayout(cmd_row)

        root.addWidget(detail)
        self._apply_text_styles()
        self._update_metrics()
        self._populate()

    def set_report(self, report: UnusedReport) -> None:
        self._report = report
        self._update_metrics()
        self._populate()

    def restyle(self) -> None:
        self._apply_text_styles()
        self._populate()

    def _apply_text_styles(self) -> None:
        muted_col = theme.muted()
        self.sel_apps_lbl.setStyleSheet(f"color: {muted_col}; background: transparent;")
        self.sel_usage_lbl.setStyleSheet(f"color: {muted_col}; background: transparent;")

    def _on_tab_changed(self, index: int) -> None:
        key = self.filter_tabs.tabData(index)
        if key:
            self._filter_key = str(key)
            self._populate()

    def _on_window_changed(self, index: int) -> None:
        data = self.window_combo.itemData(index)
        self._threshold_days = int(data) if isinstance(data, int) else None
        self._update_metrics()
        self._populate()

    def _on_search_changed(self, text: str) -> None:
        self._search_text = text.strip().lower()
        self._populate()

    def _on_header_clicked(self, col: int) -> None:
        if self._sort_col == col:
            self._sort_desc = not self._sort_desc
        else:
            self._sort_col = col
            self._sort_desc = col in (1, 4)
        self.table.horizontalHeader().setSortIndicator(
            col,
            Qt.SortOrder.DescendingOrder if self._sort_desc else Qt.SortOrder.AscendingOrder,
        )
        self._populate()

    def _update_metrics(self) -> None:
        now = time.time()
        unused = self._report.unused(self._threshold_days, now=now)
        removable = [g for g in unused if g.removable and not g.is_distro_default]
        protected = [g for g in unused if g.is_dependency_locked or g.is_distro_default]
        ignored_n = len(self._report.ignored_groups())
        reclaimable = sum(g.size_bytes for g in removable)
        high_n = sum(1 for g in unused if g.risk.level == "high")
        med_n = sum(1 for g in unused if g.risk.level == "medium")

        self.tile_unused.set_metric(
            str(len(unused)),
            tr("{r} removable · {p} meta/dep · {i} ignored").format(r=len(removable), p=len(protected), i=ignored_n),
            "amber" if removable else "gray",
        )
        self.tile_size.set_metric(
            format_size(reclaimable),
            trn("Across {n} removable package", "Across {n} removable packages", len(removable)).format(
                n=len(removable)
            ),
            "blue" if reclaimable > 0 else "gray",
        )
        self.tile_risk.set_metric(
            str(high_n + med_n),
            tr("{h} high · {m} medium exposure").format(h=high_n, m=med_n),
            "red" if high_n > 0 else ("amber" if med_n > 0 else "green"),
        )
        watched = self._report.watched_since
        if watched is None:
            cov_val = "—"
        else:
            days = max(0, int((now - watched) / 86400))
            cov_val = tr("< 1d") if days == 0 else tr("{d}d").format(d=days)
        srcs = ", ".join(self._report.sources_used) if self._report.sources_used else tr("None yet")
        self.tile_coverage.set_metric(cov_val, srcs, "green" if self._report.sources_used else "gray")

    def _filtered_groups(self) -> list[UnusedGroup]:
        now = time.time()
        key = self._filter_key
        if key == "ignored":
            rows = self._report.ignored_groups()
        elif key == "cleanup":
            rows = self._report.cleanup()
        else:
            base = self._report.unused(self._threshold_days, now=now)
            if key == "removable":
                rows = [g for g in base if g.removable and not g.is_distro_default]
            elif key == "protected":
                rows = [g for g in base if g.is_dependency_locked or g.is_distro_default]
            elif key == "risky":
                rows = [g for g in base if g.risk.level in ("high", "medium")]
            else:
                rows = base

        if self._search_text:
            q = self._search_text
            rows = [
                g
                for g in rows
                if q in g.title.lower()
                or (g.package is not None and (q in g.package.name.lower() or q in g.package.manager.lower()))
                or any(q in a.name.lower() or q in a.app_id.lower() or q in a.binary_name.lower() for a in g.apps)
            ]

        if self._sort_col is not None:
            col = self._sort_col
            rev = self._sort_desc

            def _sort_key(g: UnusedGroup):
                if col == 0:
                    return g.title.lower()
                if col == 1:
                    return g.risk.score
                if col == 2:
                    return g.last_seen
                if col == 3:
                    return g.package.name.lower() if g.package else "~" + g.title.lower()
                if col == 4:
                    return g.size_bytes
                return (g.uninstall_cmd or g.protection_reason).lower()

            rows = sorted(rows, key=_sort_key, reverse=rev)
        return rows

    def _format_last_opened(self, g: UnusedGroup, now: float) -> str:
        idle = g.idle_days(now)
        if idle is None:
            return tr("Never observed")
        d = int(idle)
        when = tr("Today") if d == 0 else tr("{d}d ago").format(d=d)
        if g.sources:
            return f"{when} ({', '.join(g.sources)})"
        return when

    def _kind_label(self, g: UnusedGroup) -> str:
        return {
            "end-of-life": tr("End of life"),
            "duplicate": tr("Installed twice"),
            "old-revision": tr("Old revision"),
        }.get(g.kind, "")

    def _populate(self) -> None:
        now = time.time()
        selected_key = self._selected_group().key if self._selected_group() is not None else ""

        self.table.blockSignals(True)
        self.table.setRowCount(0)
        self._displayed = self._filtered_groups()

        bold = QFont()
        bold.setWeight(QFont.Weight.DemiBold)
        mono = QFont("monospace")
        mono.setStyleHint(QFont.StyleHint.Monospace)

        target_row = 0
        for idx, g in enumerate(self._displayed):
            if g.key == selected_key:
                target_row = idx
            row = self.table.rowCount()
            self.table.insertRow(row)

            title_item = QTableWidgetItem(g.title)
            title_item.setFont(bold)
            self.table.setItem(row, 0, title_item)

            risk_variant = g.risk.tone
            risk_item = QTableWidgetItem(f"{tr(g.risk.label)} ({g.risk.score})")
            risk_item.setForeground(qcolor_for_variant(risk_variant))
            risk_item.setFont(bold)
            self.table.setItem(row, 1, risk_item)

            last_txt = self._format_last_opened(g, now) if g.kind == "unused" or g.last_seen else self._kind_label(g)
            self.table.setItem(row, 2, QTableWidgetItem(last_txt))

            if g.package is not None:
                pkg_txt = f"{g.package.name} ({g.package.manager})"
                if g.is_dependency_locked:
                    pkg_txt = f"{pkg_txt} · [dep]"
                elif g.is_distro_default:
                    pkg_txt = f"{pkg_txt} · [default]"
            else:
                pkg_txt = tr("Local launcher")
            self.table.setItem(row, 3, QTableWidgetItem(pkg_txt))

            sz_item = QTableWidgetItem(format_size(g.size_bytes))
            sz_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.table.setItem(row, 4, sz_item)

            if g.ignored:
                rem_txt = tr("Ignored")
                rem_item = QTableWidgetItem(rem_txt)
                rem_item.setForeground(qcolor_for_variant("gray"))
            elif g.uninstall_cmd:
                rem_item = QTableWidgetItem(g.uninstall_cmd)
                rem_item.setFont(mono)
            elif g.is_dependency_locked:
                if g.package and g.package.required_by:
                    rem_txt = tr("Blocked: required by {deps}").format(deps=", ".join(g.package.required_by[:2]))
                elif g.package and g.package.essential:
                    rem_txt = tr("Blocked: essential system package")
                else:
                    rem_txt = tr("Blocked: core desktop / meta-package")
                rem_item = QTableWidgetItem(rem_txt)
                rem_item.setForeground(qcolor_for_variant("amber"))
            else:
                rem_item = QTableWidgetItem(tr("No package manager owner"))
                rem_item.setForeground(qcolor_for_variant("gray"))
            self.table.setItem(row, 5, rem_item)

        self.table.blockSignals(False)
        if self._displayed:
            self.table.selectRow(target_row)
            self._on_row_selected(target_row)
        else:
            self._on_row_selected(-1)

    def _selected_group(self) -> UnusedGroup | None:
        row = self.table.currentRow()
        if 0 <= row < len(self._displayed):
            return self._displayed[row]
        return None

    def _on_row_selected(self, row: int) -> None:
        if not (0 <= row < len(self._displayed)):
            self.sel_title_lbl.setText(tr("No entries match this filter"))
            self.sel_risk_badge.set_badge("—", "gray")
            self.sel_state_badge.set_badge("—", "gray")
            self.sel_pkg_lbl.setText("")
            self.sel_apps_lbl.setText("")
            self.sel_usage_lbl.setText("")
            self.cmd_edit.clear()
            self.copy_cmd_btn.setEnabled(False)
            self.panel_copy_btn.setEnabled(False)
            self.ignore_btn.setEnabled(False)
            self.panel_ignore_btn.setEnabled(False)
            self.ignore_btn.setText(tr("Ignore"))
            self.panel_ignore_btn.setText(tr("Ignore"))
            self.inspect_btn.setEnabled(False)
            return

        g = self._displayed[row]
        self.sel_title_lbl.setText(g.title)

        self.sel_risk_badge.set_badge(
            tr("{tier} risk ({score})").format(tier=tr(g.risk.label), score=g.risk.score),
            g.risk.tone,
        )
        if g.ignored:
            self.sel_state_badge.set_badge(tr("Ignored"), "gray")
        elif g.is_dependency_locked:
            self.sel_state_badge.set_badge(tr("Meta / Dependency Locked"), "amber")
        elif g.is_distro_default:
            self.sel_state_badge.set_badge(tr("Distro Default (Removable)"), "teal")
        elif g.removable:
            self.sel_state_badge.set_badge(tr("Removable Package"), "green")
        else:
            self.sel_state_badge.set_badge(tr("Standalone Launcher"), "blue")

        if g.package is not None:
            pkg = g.package
            parts = [
                tr("Package: {name} {ver} ({mgr}, {sz})").format(
                    name=pkg.name,
                    ver=pkg.version or "?",
                    mgr=pkg.manager,
                    sz=format_size(pkg.installed_size_bytes),
                )
            ]
            if pkg.required_by:
                parts.append(tr("Required by: {deps}").format(deps=", ".join(pkg.required_by)))
            if pkg.groups:
                parts.append(tr("Groups: {grps}").format(grps=", ".join(pkg.groups)))
            if g.protection_reason:
                parts.append(g.protection_reason)
            self.sel_pkg_lbl.setText("  ·  ".join(parts))
            if g.is_dependency_locked:
                self.sel_pkg_lbl.setStyleSheet(f"color: {theme.tone('amber')[1]}; background: transparent;")
            else:
                self.sel_pkg_lbl.setStyleSheet("background: transparent;")
        else:
            launcher = g.primary_app.desktop_path or g.primary_app.binary_path or g.primary_app.app_id
            self.sel_pkg_lbl.setText(
                tr("Standalone launcher (not owned by a distro package): {path}").format(path=launcher)
            )
            self.sel_pkg_lbl.setStyleSheet("background: transparent;")

        app_names = ", ".join(f"{a.name} ({a.app_id})" for a in g.apps[:5])
        if len(g.apps) > 5:
            app_names = tr("{head} (+{n} more)").format(head=app_names, n=len(g.apps) - 5)
        reasons = ", ".join(r.text(tr) for r in g.risk.parts) if g.risk.parts else tr("Standard desktop profile")
        self.sel_apps_lbl.setText(
            tr("Desktop entries: {entries}  ·  Exposure signals: {reasons}").format(entries=app_names, reasons=reasons)
        )

        now = time.time()
        watched_days = (
            max(0, int((now - self._report.watched_since) / 86400)) if self._report.watched_since is not None else 0
        )
        last_txt = self._format_last_opened(g, now)
        self.sel_usage_lbl.setText(
            tr(
                "Last observed: {last}  ·  Observation window: {days}d "
                "(absence only means unseen since tracking started)"
            ).format(
                last=last_txt,
                days=watched_days,
            )
        )

        if g.kind != "unused":  # not about use: say what it is and why it is here
            self.sel_state_badge.set_badge(self._kind_label(g), "amber" if g.risk.score else "blue")
            self.sel_apps_lbl.setText(g.note)
            self.sel_usage_lbl.setText("")
        cmd = g.uninstall_cmd
        self.cmd_edit.setText(cmd)
        has_cmd = bool(cmd)
        self.copy_cmd_btn.setEnabled(has_cmd)
        self.panel_copy_btn.setEnabled(has_cmd)

        ign_lbl = tr("Stop Ignoring") if g.ignored else tr("Ignore")
        self.ignore_btn.setEnabled(True)
        self.panel_ignore_btn.setEnabled(True)
        self.ignore_btn.setText(ign_lbl)
        self.panel_ignore_btn.setText(ign_lbl)
        in_native_workbench = bool(g.apps) and not (
            (g.package is not None and g.package.manager == "flatpak") or g.primary_app.app_id.startswith("appimage:")
        )
        self.inspect_btn.setEnabled(in_native_workbench)
        self.inspect_btn.setToolTip(
            ""
            if in_native_workbench
            else tr("Flatpaks and unintegrated AppImages are not managed in Blocker's Applications tab")
        )

    def _copy_selected_command(self) -> None:
        g = self._selected_group()
        if g is None or not g.uninstall_cmd:
            return
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(g.uninstall_cmd)

    def _toggle_selected_ignored(self) -> None:
        g = self._selected_group()
        if g is None:
            return
        new_state = not g.ignored
        set_group_ignored(g.key, new_state, settings_path=self._settings_path)
        g.ignored = new_state
        self._update_metrics()
        self._populate()

    def _inspect_selected_app(self) -> None:
        g = self._selected_group()
        if g is not None and g.apps:
            self.inspectAppRequested.emit(g.primary_app.app_id)
