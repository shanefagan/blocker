"""System-wide AppArmor profiles browser and editor page (/etc/apparmor.d/)."""

from __future__ import annotations

import time
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from blocker.backends.audit_log import (
    RECOMMENDED_RETENTION,
    AuditLogState,
    admin_group,
    log_group_action,
    needs_more_retention,
    retention_action,
)
from blocker.backends.enforce_advisor import ProfileComplaintStats, assess_promotion, scan_complain_activity
from blocker.backends.log_tuner import AppArmorLogSuggestion
from blocker.backends.polkit import ChangeQueue
from blocker.i18n import tr
from blocker.models import AppArmorMode, AppArmorProfile, ProfileOrigin
from blocker.ui.apparmor_editor import AppArmorProfileEditor
from blocker.ui.widgets import BannerBox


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

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)

        # auditd keeps AppArmor's log root-only: say so, and offer to let the admin group read it
        self._audit_state = AuditLogState(running=False, readable=False)
        self._audit_fix = ""  # "group" (let the admin group read it) | "retention" (keep more of it)
        self.audit_banner = BannerBox("", "amber", self)
        self.audit_fix_btn = QPushButton(self.audit_banner)
        self.audit_fix_btn.clicked.connect(self._stage_audit_fix)
        self.audit_banner.add_action_widget(self.audit_fix_btn)
        self.audit_banner.setVisible(False)
        layout.addWidget(self.audit_banner)

        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        layout.addWidget(splitter, stretch=1)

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

    def set_audit_state(self, state: AuditLogState, covered_since: float | None = None) -> None:
        """Show the banner while Blocker can't read AppArmor's log, or auditd deletes log it needs."""
        self._audit_state = state
        group = admin_group()
        self._audit_fix = ""
        if state.blind:
            text = tr(
                "AppArmor's log is kept by auditd in /var/log/audit, which only root can read, so Blocker can't "
                "see what profiles block or would block. Until it can, no profile counts as ready to enforce."
            )
            if group is not None and state.log_group == group:
                text += " " + tr(
                    "auditd is set to let {group} read it, but applies that to the files it rotates only from its "
                    "next start: reboot, or use the button to fix the current files until the next rotation."
                ).format(group=group)
            if group is not None:
                self._audit_fix = "group"
                self.audit_fix_btn.setText(tr("Let {group} Read It…").format(group=group))
                self.audit_fix_btn.setToolTip(
                    tr("Sets log_group = {group} in /etc/audit/auditd.conf; you review the change first").format(
                        group=group
                    )
                )
        elif covered_since is not None and needs_more_retention(state, covered_since):
            hours = max(1, round((time.time() - covered_since) / 3600))
            size, count = RECOMMENDED_RETENTION
            text = tr(
                "auditd keeps {num} files of {size} MB, only the last {hours} hours of AppArmor's log here, and "
                "deletes the rest. Blocker's Enforce check wants 7 days, so it only counts what it reads before "
                "auditd deletes it."
            ).format(num=state.num_logs, size=state.max_log_file, hours=hours)
            self._audit_fix = "retention"
            self.audit_fix_btn.setText(tr("Keep {count} × {size} MB…").format(count=count, size=size))
            self.audit_fix_btn.setToolTip(
                tr("Sets max_log_file and num_logs in /etc/audit/auditd.conf, from auditd's next start")
            )
        if not self._audit_fix and not state.blind:
            self.audit_banner.setVisible(False)
            return
        self.audit_banner.set_text(text)
        self.audit_fix_btn.setVisible(bool(self._audit_fix))
        self.audit_banner.setVisible(True)

    def _stage_audit_fix(self) -> None:
        state = self._audit_state
        if self._audit_fix == "group" and (group := admin_group()) is not None:
            self.queue.stage(log_group_action(group, previous=state.log_group))
        elif self._audit_fix == "retention":
            previous = (state.max_log_file, state.num_logs)
            self.queue.stage(retention_action(*RECOMMENDED_RETENTION, previous=previous))
        else:
            return
        self.editor.reviewRequested.emit()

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

    def _passes(self, p: AppArmorProfile, mode_filter: str) -> bool:
        checks = {
            "healthy": lambda: p.is_healthy,
            "core": lambda: p.origin == ProfileOrigin.CORE_REPO,
            "apparmor_d": lambda: p.origin == ProfileOrigin.APPARMOR_D,
            "enforce": lambda: p.mode == AppArmorMode.ENFORCE,
            "complain": lambda: p.mode == AppArmorMode.COMPLAIN,
            "quiet_complain": lambda: (
                assess_promotion(p, self._complain_activity, 7, observed_runs=self._observed_runs).ready
            ),
            "has_logs": lambda: bool(
                self._log_suggestions.get(p.profile_name) or self._log_suggestions.get(p.filename)
            ),
            "unconfined": lambda: p.mode == AppArmorMode.UNCONFINED,
            "disabled": lambda: p.mode == AppArmorMode.DISABLED,
            "overridden": lambda: p.managed_overrides.has_any_rule() or bool(p.local_unmanaged_content.strip()),
            "broken": lambda: not p.is_healthy,
        }
        check = checks.get(mode_filter)
        return check is None or check()

    @staticmethod
    def _matches(p: AppArmorProfile, q: str) -> bool:
        return not q or q in p.filename.lower() or q in p.profile_name.lower() or q in p.attachment.lower()

    def _row_tag(self, p: AppArmorProfile, copies: dict[str, str]) -> str:
        if not p.is_healthy:
            return tr("⚠ Missing Inc")
        if p.mode == AppArmorMode.DISABLED and p.filename in copies:
            return tr("↪ {copy}").format(copy=copies[p.filename])  # replaced by Blocker's copy
        tag = {
            AppArmorMode.ENFORCE: tr("● Enforce"),
            AppArmorMode.COMPLAIN: tr("◐ Complain"),
            AppArmorMode.UNCONFINED: tr("○ Stub"),
            AppArmorMode.DISABLED: tr("✕ Disabled"),
        }[p.mode]
        if p.copy_of:
            tag += tr(" · stale copy") if p.copy_stale else tr(" · copy")
        return tag

    def _apply_filter(self, *_args, restore_filename: str = "") -> None:
        q = self.search_edit.text().strip().lower()
        mode_filter = self.filter_combo.currentData()
        out = [p for p in self._profiles if self._passes(p, mode_filter) and self._matches(p, q)]
        self._filtered = out
        self.count_lbl.setText(
            tr("{n_out} of {n_profiles} profiles").format(n_out=len(out), n_profiles=len(self._profiles))
        )

        self.list_widget.blockSignals(True)
        self.list_widget.clear()
        restore_idx = 0
        copies = {Path(c.copy_of).name: c.filename for c in self._profiles if c.copy_of}
        for idx, p in enumerate(out):
            item = QListWidgetItem(f"{p.filename}   [{self._row_tag(p, copies)}]")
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
