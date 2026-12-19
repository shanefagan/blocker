"""System-wide AppArmor profiles browser and editor page (/etc/apparmor.d/)."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from blocker.backends.enforce_advisor import ProfileComplaintStats, assess_promotion, scan_complain_activity
from blocker.backends.log_tuner import AppArmorLogSuggestion
from blocker.backends.polkit import ChangeQueue
from blocker.i18n import tr
from blocker.models import AppArmorMode, AppArmorProfile, ProfileOrigin
from blocker.ui.apparmor_editor import AppArmorProfileEditor


class AppArmorPage(QWidget):
    """Browse, filter, inspect, and edit all profiles in /etc/apparmor.d/."""

    def __init__(self, queue: ChangeQueue, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.queue = queue
        self._profiles: list[AppArmorProfile] = []
        self._filtered: list[AppArmorProfile] = []
        self._complain_activity: dict[str, ProfileComplaintStats] = {}
        self._observed_runs: dict[str, float] = {}
        self._log_suggestions: dict[str, list[AppArmorLogSuggestion]] = {}

        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)

        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        layout.addWidget(splitter)

        # Left sidebar
        sidebar = QWidget(splitter)
        sb_layout = QVBoxLayout(sidebar)
        sb_layout.setContentsMargins(0, 0, 6, 0)
        sb_layout.setSpacing(8)

        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText(tr("Filter /etc/apparmor.d/ profiles…"))
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._apply_filter)
        sb_layout.addWidget(self.search_edit)

        self.filter_combo = QComboBox()
        self.filter_combo.addItem(tr("Valid / Compilable Profiles"), "healthy")
        self.filter_combo.addItem(tr("Core Package (apparmor)"), "core")
        self.filter_combo.addItem(tr("Community Suite (apparmor.d)"), "apparmor_d")
        self.filter_combo.addItem(tr("All Files in /etc/apparmor.d/"), "all")
        self.filter_combo.addItem(tr("Enforce Mode"), "enforce")
        self.filter_combo.addItem(tr("Complain Mode"), "complain")
        self.filter_combo.addItem(tr("Quiet Complain (Ready to Enforce)"), "quiet_complain")
        self.filter_combo.addItem(tr("Has Recent Denials / Complaints"), "has_logs")
        self.filter_combo.addItem(tr("Unconfined Stubs"), "unconfined")
        self.filter_combo.addItem(tr("Disabled Profiles"), "disabled")
        self.filter_combo.addItem(tr("With Local Overrides"), "overridden")
        self.filter_combo.addItem(tr("Missing Shared Includes"), "broken")
        self.filter_combo.currentIndexChanged.connect(self._apply_filter)
        sb_layout.addWidget(self.filter_combo)

        self.count_lbl = QLabel(tr("0 profiles"))
        sb_layout.addWidget(self.count_lbl)

        self.list_widget = QListWidget()
        self.list_widget.currentRowChanged.connect(self._on_row_changed)
        sb_layout.addWidget(self.list_widget, stretch=1)

        # Right editor
        self.editor = AppArmorProfileEditor(queue=self.queue, parent=splitter)

        splitter.addWidget(sidebar)
        splitter.addWidget(self.editor)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 3)
        splitter.setSizes([300, 820])

    def set_profiles(
        self,
        profiles: list[AppArmorProfile],
        complain_activity: dict[str, ProfileComplaintStats] | None = None,
        observed_runs: dict[str, float] | None = None,
        log_suggestions: dict[str, list[AppArmorLogSuggestion]] | None = None,
    ) -> None:
        prev_file = ""
        row = self.list_widget.currentRow()
        if 0 <= row < len(self._filtered):
            prev_file = self._filtered[row].filename

        self._profiles = profiles
        self._complain_activity = (
            complain_activity if complain_activity is not None else scan_complain_activity(window_days=7)
        )
        if observed_runs is not None:
            self._observed_runs = observed_runs
        if log_suggestions is not None:
            self._log_suggestions = log_suggestions
        self.editor.set_complain_activity(self._complain_activity)
        self.editor.set_observed_runs(self._observed_runs)
        self.editor.set_log_suggestions(self._log_suggestions)
        self._apply_filter(restore_filename=prev_file)

    def select_profile_by_filename(self, filename: str) -> None:
        # Ensure filter allows finding it
        if not any(p.filename == filename for p in self._filtered):
            all_idx = self.filter_combo.findData("all")
            if all_idx >= 0:
                self.filter_combo.setCurrentIndex(all_idx)
        for idx, p in enumerate(self._filtered):
            if p.filename == filename:
                self.list_widget.setCurrentRow(idx)
                break

    def _apply_filter(self, *_args, restore_filename: str = "") -> None:
        q = self.search_edit.text().strip().lower()
        mode_filter = self.filter_combo.currentData()

        out: list[AppArmorProfile] = []
        for p in self._profiles:
            if mode_filter == "healthy" and not p.is_healthy:
                continue
            if mode_filter == "core" and p.origin != ProfileOrigin.CORE_REPO:
                continue
            if mode_filter == "apparmor_d" and p.origin != ProfileOrigin.APPARMOR_D:
                continue
            if mode_filter == "enforce" and p.mode != AppArmorMode.ENFORCE:
                continue
            if mode_filter == "complain" and p.mode != AppArmorMode.COMPLAIN:
                continue
            if (
                mode_filter == "quiet_complain"
                and not assess_promotion(p, self._complain_activity, 7, observed_runs=self._observed_runs).ready
            ):
                continue
            if mode_filter == "has_logs" and not (
                self._log_suggestions.get(p.profile_name) or self._log_suggestions.get(p.filename)
            ):
                continue
            if mode_filter == "unconfined" and p.mode != AppArmorMode.UNCONFINED:
                continue
            if mode_filter == "disabled" and p.mode != AppArmorMode.DISABLED:
                continue
            if mode_filter == "overridden" and not (
                p.managed_overrides.has_any_rule() or bool(p.local_unmanaged_content.strip())
            ):
                continue
            if mode_filter == "broken" and p.is_healthy:
                continue

            if q and q not in p.filename.lower() and q not in p.profile_name.lower() and q not in p.attachment.lower():
                continue
            out.append(p)

        self._filtered = out
        self.count_lbl.setText(
            tr("{n_out} of {n_profiles} profiles").format(n_out=len(out), n_profiles=len(self._profiles))
        )

        self.list_widget.blockSignals(True)
        self.list_widget.clear()
        restore_idx = 0
        for idx, p in enumerate(out):
            tag = {
                AppArmorMode.ENFORCE: "● Enforce",
                AppArmorMode.COMPLAIN: "◐ Complain",
                AppArmorMode.UNCONFINED: "○ Stub",
                AppArmorMode.DISABLED: "✕ Disabled",
            }[p.mode]
            if not p.is_healthy:
                tag = "⚠ Missing Inc"
            item = QListWidgetItem(f"{p.filename}   [{tag}]")
            self.list_widget.addItem(item)
            if restore_filename and p.filename == restore_filename:
                restore_idx = idx
        self.list_widget.blockSignals(False)

        if out:
            self.list_widget.setCurrentRow(restore_idx)
            self._on_row_changed(restore_idx)
        else:
            self.editor.load_profile(None)

    def _on_row_changed(self, row: int) -> None:
        if 0 <= row < len(self._filtered):
            self.editor.load_profile(self._filtered[row])
        else:
            self.editor.load_profile(None)
