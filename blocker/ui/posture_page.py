"""System Security Posture workbench: UEFI Secure Boot, TPM 2.0, Kernel Lockdown, IOMMU, and sysctls."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTabBar,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from blocker.backends.system_posture import PostureCheck, SystemPostureReport
from blocker.i18n import tr, trn
from blocker.ui.widgets import MetricTile, PanelBox, StatusBadge, qcolor_for_variant


class SystemPosturePage(QWidget):
    """Read-only inspector for UEFI Secure Boot, TPM 2.0, Kernel Lockdown, IOMMU, LSMs, and hardening sysctls."""

    refreshRequested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._report = SystemPostureReport()
        self._displayed: list[PostureCheck] = []
        self._filter_key = "all"

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)

        # Top KPI Metric Strip
        metrics = QHBoxLayout()
        metrics.setSpacing(10)
        self.tile_sb = MetricTile(tr("UEFI Secure Boot"), "—", tr("Verified boot / anti-cheat prerequisite"), "gray")
        self.tile_tpm = MetricTile(tr("TPM 2.0"), "—", tr("Hardware/firmware attestation module"), "gray")
        self.tile_lock = MetricTile(tr("Kernel Lockdown"), "—", tr("Integrity / confidentiality LSM"), "gray")
        self.tile_score = MetricTile(tr("Hardening Checks"), "—", tr("Active kernel & hardware protections"), "blue")
        for t in (self.tile_sb, self.tile_tpm, self.tile_lock, self.tile_score):
            metrics.addWidget(t, stretch=1)
        root.addLayout(metrics)

        # Category Tabs & Actions Row
        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.filter_tabs = QTabBar(self)
        self.filter_tabs.setExpanding(False)
        self.filter_tabs.setDrawBase(True)
        tabs = [
            ("All Checks", "all"),
            ("Platform && Anti-Cheat", "platform"),
            ("Kernel && LSM", "kernel"),
            ("Memory && Hardware", "hardware"),
        ]
        for lbl, key in tabs:
            t_idx = self.filter_tabs.addTab(lbl)
            self.filter_tabs.setTabData(t_idx, key)
        self.filter_tabs.currentChanged.connect(self._on_tab_changed)
        bar.addWidget(self.filter_tabs, stretch=1)

        self.copy_btn = QPushButton(tr("Copy Summary"))
        self.copy_btn.clicked.connect(self._copy_report)
        bar.addWidget(self.copy_btn)

        refresh_btn = QPushButton(tr("↻ Re-Scan"))
        refresh_btn.clicked.connect(self.refreshRequested.emit)
        bar.addWidget(refresh_btn)
        root.addLayout(bar)

        # Main Checks Table
        self.table = QTableWidget(0, 4, self)
        self.table.setHorizontalHeaderLabels([tr("Security Feature"), tr("Status"), tr("Current Value"), tr("Summary")])
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.currentCellChanged.connect(lambda row, *_: self._on_row_selected(row))

        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        root.addWidget(self.table, stretch=1)

        # Bottom Inspector Panel
        detail = PanelBox(
            tr("Feature Details & Guidance"),
            tr("Read from /sys and /proc, without root"),
        )
        top_row = QHBoxLayout()
        self.sel_name_lbl = QLabel(tr("Select a feature above to inspect details"))
        nf = self.sel_name_lbl.font()
        nf.setWeight(QFont.Weight.Bold)
        self.sel_name_lbl.setFont(nf)
        top_row.addWidget(self.sel_name_lbl)
        self.sel_badge = StatusBadge("—", "gray")
        top_row.addWidget(self.sel_badge)
        top_row.addStretch(1)
        self.sel_source_lbl = QLabel("")
        self.sel_source_lbl.setStyleSheet("color: palette(placeholder-text);")
        top_row.addWidget(self.sel_source_lbl)
        detail.body_layout.addLayout(top_row)

        self.sel_summary_lbl = QLabel("")
        self.sel_summary_lbl.setWordWrap(True)
        detail.body_layout.addWidget(self.sel_summary_lbl)

        self.sel_guidance_lbl = QLabel("")
        self.sel_guidance_lbl.setWordWrap(True)
        self.sel_guidance_lbl.setStyleSheet("color: palette(placeholder-text);")
        detail.body_layout.addWidget(self.sel_guidance_lbl)

        root.addWidget(detail)

    def set_report(self, report: SystemPostureReport) -> None:
        self._report = report
        self.tile_sb.set_metric(
            report.secure_boot_state,
            tr("Boot mode: {mode}").format(mode=report.boot_mode),
            report.secure_boot_variant,
        )
        self.tile_tpm.set_metric(
            report.tpm_state,
            tr("Platform attestation and disk unlock"),
            report.tpm_variant,
        )
        self.tile_lock.set_metric(
            report.lockdown_state,
            tr("Kernel integrity and confidentiality"),
            report.lockdown_variant,
        )
        total = len(report.checks)
        hardened = report.hardened_count
        attn = report.attention_count
        self.tile_score.set_metric(
            f"{hardened} / {total}",
            trn("{n} needs attention · {kernel}", "{n} need attention · {kernel}", attn).format(
                n=attn, kernel=report.kernel_release
            ),
            "green" if attn == 0 else "blue",
        )
        self._populate()

    def _on_tab_changed(self, index: int) -> None:
        key = self.filter_tabs.tabData(index)
        if key:
            self._filter_key = str(key)
            self._populate()

    def _populate(self) -> None:
        self.table.blockSignals(True)
        self.table.setRowCount(0)
        self._displayed.clear()

        bold = QFont()
        bold.setWeight(QFont.Weight.DemiBold)

        for chk in self._report.checks:
            if self._filter_key in ("platform", "kernel", "hardware") and chk.category != self._filter_key:
                continue

            row = self.table.rowCount()
            self.table.insertRow(row)
            self._displayed.append(chk)

            name_txt = f"{chk.name}  [EAC/Platform]" if chk.anti_cheat_relevant else chk.name
            n_item = QTableWidgetItem(name_txt)
            n_item.setFont(bold)
            self.table.setItem(row, 0, n_item)

            dot = {"green": "●", "amber": "▲", "red": "✕", "blue": "●", "gray": "○"}.get(chk.variant, "○")
            st_item = QTableWidgetItem(f"{dot} {chk.status_label}")
            st_item.setForeground(qcolor_for_variant(chk.variant))
            st_item.setFont(bold)
            self.table.setItem(row, 1, st_item)

            self.table.setItem(row, 2, QTableWidgetItem(chk.value))
            self.table.setItem(row, 3, QTableWidgetItem(chk.summary))

        self.table.blockSignals(False)
        if self._displayed:
            self.table.selectRow(0)
            self._on_row_selected(0)
        else:
            self._on_row_selected(-1)

    def _on_row_selected(self, row: int) -> None:
        if not (0 <= row < len(self._displayed)):
            self.sel_name_lbl.setText(tr("No checks match this filter"))
            self.sel_badge.set_badge("—", "gray")
            self.sel_source_lbl.setText("")
            self.sel_summary_lbl.setText("")
            self.sel_guidance_lbl.setText("")
            return

        chk = self._displayed[row]
        self.sel_name_lbl.setText(chk.name)
        self.sel_badge.set_badge(chk.status_label, chk.variant)
        self.sel_source_lbl.setText(
            tr("Source: {source_path}").format(source_path=chk.source_path) if chk.source_path else ""
        )
        self.sel_summary_lbl.setText(chk.summary)
        self.sel_guidance_lbl.setText(tr("Guidance: {guidance}").format(guidance=chk.guidance) if chk.guidance else "")

    def _copy_report(self) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self._report.format_text_report())
            self.copy_btn.setText(tr("✓ Copied"))
