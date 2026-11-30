"""System Security Posture workbench: UEFI Secure Boot, TPM 2.0, Kernel Lockdown, IOMMU, and sysctls."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from blocker.backends.system_posture import PostureCheck, SystemPostureReport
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
        self.tile_sb = MetricTile("UEFI Secure Boot", "—", "Verified boot / anti-cheat prerequisite", "gray")
        self.tile_tpm = MetricTile("TPM 2.0", "—", "Hardware/firmware attestation module", "gray")
        self.tile_lock = MetricTile("Kernel Lockdown", "—", "Integrity / confidentiality LSM", "gray")
        self.tile_score = MetricTile("Hardening Checks", "—", "Active kernel & hardware protections", "blue")
        for t in (self.tile_sb, self.tile_tpm, self.tile_lock, self.tile_score):
            metrics.addWidget(t, stretch=1)
        root.addLayout(metrics)

        # Filter & Actions Row
        bar = QHBoxLayout()
        bar.setSpacing(6)
        self.chip_group = QButtonGroup(self)
        self.chip_group.setExclusive(True)
        chips = [
            ("All Checks", "all"),
            ("Platform && Anti-Cheat", "platform"),
            ("Kernel && LSM", "kernel"),
            ("Memory && Hardware", "hardware"),
            ("Needs Attention", "attention"),
        ]
        for idx, (lbl, key) in enumerate(chips):
            btn = QPushButton(lbl)
            btn.setCheckable(True)
            if idx == 0:
                btn.setChecked(True)
            btn.setStyleSheet(
                "QPushButton { padding: 4px 10px; border-radius: 5px; }QPushButton:checked { font-weight: bold; }"
            )
            btn.clicked.connect(lambda _=False, k=key: self._set_filter(k))
            self.chip_group.addButton(btn, idx)
            bar.addWidget(btn)

        bar.addStretch(1)

        self.copy_btn = QPushButton("Copy Posture Summary")
        self.copy_btn.clicked.connect(self._copy_report)
        bar.addWidget(self.copy_btn)

        refresh_btn = QPushButton("↻ Re-Scan")
        refresh_btn.clicked.connect(self.refreshRequested.emit)
        bar.addWidget(refresh_btn)
        root.addLayout(bar)

        # Main Checks Table
        self.table = QTableWidget(0, 4, self)
        self.table.setHorizontalHeaderLabels(["Security Feature", "Status", "Current Value", "Summary"])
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
            "Feature Details & Guidance",
            "Read-only telemetry from /sys and /proc (no root required)",
        )
        top_row = QHBoxLayout()
        self.sel_name_lbl = QLabel("Select a feature above to inspect details")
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
            f"Boot mode: {report.boot_mode}",
            report.secure_boot_variant,
        )
        self.tile_tpm.set_metric(
            report.tpm_state,
            "Platform attestation & LUKS unlock",
            report.tpm_variant,
        )
        self.tile_lock.set_metric(
            report.lockdown_state,
            "Kernel integrity / confidentiality",
            report.lockdown_variant,
        )
        total = len(report.checks)
        hardened = report.hardened_count
        attn = report.attention_count
        self.tile_score.set_metric(
            f"{hardened} / {total}",
            f"{attn} need attention · {report.kernel_release}",
            "green" if attn == 0 else "blue",
        )
        self._populate()

    def _set_filter(self, key: str) -> None:
        self._filter_key = key
        self._populate()

    def _populate(self) -> None:
        self.table.blockSignals(True)
        self.table.setRowCount(0)
        self._displayed.clear()

        bold = QFont()
        bold.setWeight(QFont.Weight.DemiBold)

        for chk in self._report.checks:
            if self._filter_key == "attention" and chk.variant not in ("amber", "red"):
                continue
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
            self.sel_name_lbl.setText("No checks match this filter")
            self.sel_badge.set_badge("—", "gray")
            self.sel_source_lbl.setText("")
            self.sel_summary_lbl.setText("")
            self.sel_guidance_lbl.setText("")
            return

        chk = self._displayed[row]
        self.sel_name_lbl.setText(chk.name)
        self.sel_badge.set_badge(chk.status_label, chk.variant)
        self.sel_source_lbl.setText(f"Source: {chk.source_path}" if chk.source_path else "")
        self.sel_summary_lbl.setText(chk.summary)
        self.sel_guidance_lbl.setText(f"Guidance: {chk.guidance}" if chk.guidance else "")

    def _copy_report(self) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self._report.format_text_report())
            self.copy_btn.setText("✓ Copied")
