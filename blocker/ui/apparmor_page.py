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

from blocker import settings
from blocker.backends import log_digest
from blocker.backends.audit_log import AuditLogState, admin_group, log_group_action
from blocker.backends.enforce_advisor import ProfileComplaintStats, assess_promotion, scan_complain_activity
from blocker.backends.log_tuner import AppArmorLogSuggestion
from blocker.backends.polkit import ChangeQueue
from blocker.i18n import tr
from blocker.models import AppArmorMode, AppArmorProfile, ProfileOrigin
from blocker.ui.apparmor_editor import AppArmorProfileEditor
from blocker.ui.audit_log_dialog import AuditLogDialog, LogInfo
from blocker.ui.widgets import BannerBox, run_off_gui_thread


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
        self._log_info = LogInfo(state=AuditLogState(running=False, readable=False))
        self._audit_fix = ""  # "group" (let the admin group read it) | "background" (summarise it)
        self.audit_banner = BannerBox("", "amber", self)
        self.audit_fix_btn = QPushButton(self.audit_banner)
        self.audit_fix_btn.clicked.connect(self._audit_banner_fix)
        self.audit_banner.add_action_widget(self.audit_fix_btn)
        self.audit_settings_btn = QPushButton(tr("Log Settings…"), self.audit_banner)
        self.audit_settings_btn.clicked.connect(self.open_log_settings)
        self.audit_banner.add_action_widget(self.audit_settings_btn)
        self.audit_dismiss_btn = QPushButton(tr("Not Now"), self.audit_banner)
        self.audit_dismiss_btn.clicked.connect(self._dismiss_loss)
        self.audit_banner.add_action_widget(self.audit_dismiss_btn)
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
        self.log_settings_btn = QPushButton(tr("AppArmor Log…"))
        self.log_settings_btn.setToolTip(
            tr("Where AppArmor reports, Blocker's summary of it, and how much auditd keeps")
        )
        self.log_settings_btn.clicked.connect(self.open_log_settings)

        self.list_widget = QListWidget()
        self.list_widget.currentRowChanged.connect(self._on_row_changed)
        sb_layout.addWidget(self.list_widget, stretch=1)
        sb_layout.addWidget(self.log_settings_btn)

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

    def set_log_info(self, info: LogInfo) -> None:
        """Banner while Blocker can't read AppArmor's log, or auditd deleted log before Blocker read it."""
        self._log_info = info
        state, group = info.state, admin_group()
        self._audit_fix = ""
        self.audit_dismiss_btn.setVisible(False)
        if state.blind:
            text = tr(
                "AppArmor's log is kept by auditd in /var/log/audit, which only root can read, so Blocker can't "
                "see what profiles block or would block. Until it can, no profile counts as ready to enforce."
            )
            if group is not None and state.log_group == group:
                text += " " + tr(
                    "auditd is set to let {group} read it, but the folder is root-only again: the audit package "
                    "resets it at boot on some systems. The button fixes it now and keeps it readable after reboots."
                ).format(group=group)
            if group is not None:
                self._audit_fix = "group"
                self.audit_fix_btn.setText(tr("Let {group} Read It…").format(group=group))
        elif info.loss is not None and info.loss[1] > float(settings.get("log_loss_dismissed", 0)):
            start, end = (time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) for t in info.loss)
            text = tr(
                "auditd deleted AppArmor's log from {start} to {end} before Blocker read it, so the Enforce check "
                "only counts from {end}."
            ).format(start=start, end=end)
            if info.loud:
                prof, _per_day, share = info.loud[0]
                text += " " + tr("Most of the log came from {profile} ({share}); see Log Settings.").format(
                    profile=prof, share=f"{share:.0%}"
                )
            if not info.background:
                text += " " + tr("Blocker can summarise the log in the background, whenever auditd rotates it.")
                self._audit_fix = "background"
                self.audit_fix_btn.setText(tr("Summarise in Background"))
            else:
                text += " " + tr(
                    "A system update can do this even with the background summary; keeping more log helps."
                )
            self.audit_dismiss_btn.setVisible(True)
        else:
            self.audit_banner.setVisible(False)
            return
        self.audit_banner.set_text(text)
        self.audit_fix_btn.setVisible(bool(self._audit_fix))
        self.audit_banner.setVisible(True)

    def _audit_banner_fix(self) -> None:
        info = self._log_info
        if self._audit_fix == "group" and (group := admin_group()) is not None:
            self.queue.stage(log_group_action(group, previous=info.state.log_group))
            self.editor.reviewRequested.emit()
        elif self._audit_fix == "background":
            self.audit_fix_btn.setEnabled(False)
            try:
                ok, msg = run_off_gui_thread(log_digest.set_background, True)
            finally:
                self.audit_fix_btn.setEnabled(True)
            if ok:
                info.background = True
                self.set_log_info(info)
            else:
                self.audit_banner.set_text(tr("systemd said: {msg}").format(msg=msg))

    def _dismiss_loss(self) -> None:
        if self._log_info.loss is not None:
            settings.put("log_loss_dismissed", self._log_info.loss[1])
        self.audit_banner.setVisible(False)

    def open_log_settings(self) -> None:
        dlg = AuditLogDialog(self.queue, self._log_info, self)
        dlg.reviewRequested.connect(self.editor.reviewRequested.emit)
        dlg.showProfile.connect(self._show_profile_named)
        dlg.exec()
        self.set_log_info(self._log_info)

    def _show_profile_named(self, name: str) -> None:
        """Select a profile by its name in AppArmor's log (which can differ from its file name)."""
        match = next((p.filename for p in self._profiles if p.profile_name == name or p.filename == name), None)
        if match is not None:
            self.select_profile_by_filename(match)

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
        if not p.readable:
            return tr("🔒 Root Only")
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
