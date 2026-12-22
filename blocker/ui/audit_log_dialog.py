"""AppArmor log settings: where the log is, what Blocker's summary covers, the background job,
and how much log auditd keeps (sized to the disk and to how fast the log grows here)."""

from __future__ import annotations

import shutil
import time
from dataclasses import dataclass, field

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from blocker.backends import audit_log, log_digest
from blocker.backends.audit_log import RETENTION_PRESETS, AuditLogState
from blocker.backends.polkit import ChangeQueue
from blocker.i18n import tr
from blocker.ui.widgets import PanelBox, run_off_gui_thread

MAX_SHARE_OF_FREE = 0.10  # never offer a log size above a tenth of the free space


@dataclass
class LogInfo:
    """What the refresh worker learned about AppArmor's log (computed off the GUI thread)."""

    state: AuditLogState
    watched_since: float | None = None
    loss: tuple[float, float] | None = None  # auditd deleted this stretch before Blocker read it
    background: bool = False
    growth_mb_day: float | None = None
    free_mb: float | None = None
    loud: list[tuple[str, float, float]] = field(default_factory=list)  # (profile, a day, share)


def free_space_mb() -> float | None:
    for where in (audit_log.AUDIT_DIR, audit_log.AUDIT_DIR.parent):
        try:
            return shutil.disk_usage(where).free / 1e6
        except OSError:
            continue
    return None


def _when(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def _span(seconds: float) -> str:
    hours = max(0.0, seconds) / 3600
    if hours < 48:
        return tr("{n} hours").format(n=round(hours))
    return tr("{n} days").format(n=f"{hours / 24:.1f}")


def preset_label(size: int, count: int, info: LogInfo) -> str:
    total = size * count
    text = tr("{count} files of {size} MB ({total} MB)").format(count=count, size=size, total=total)
    if (size, count) == RETENTION_PRESETS[0]:
        text += tr(", auditd's default")
    if info.growth_mb_day:
        text += tr(", about {span} of log here").format(span=_span(total / info.growth_mb_day * 86400))
    if (size, count) == (info.state.max_log_file, info.state.num_logs):
        text += tr(" (current)")
    return text


def preset_fits(size: int, count: int, info: LogInfo) -> bool:
    return info.free_mb is None or size * count <= info.free_mb * MAX_SHARE_OF_FREE


class AuditLogDialog(QDialog):
    reviewRequested = Signal()
    showProfile = Signal(str)  # the AppArmor page selects this profile

    def __init__(self, queue: ChangeQueue, info: LogInfo, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.queue = queue
        self.info = info
        self.setWindowTitle(tr("AppArmor Log"))
        self.setMinimumWidth(620)
        root = QVBoxLayout(self)
        root.setSpacing(10)

        where = PanelBox(tr("Where AppArmor reports"))
        self.status_lbl = QLabel(self._status_text())
        self.status_lbl.setWordWrap(True)
        where.body_layout.addWidget(self.status_lbl)
        root.addWidget(where)

        bg = PanelBox(tr("Blocker's summary"))
        self.bg_check = QCheckBox(tr("Summarise the log in the background"))
        self.bg_check.setChecked(info.background)
        self.bg_check.setEnabled(not info.state.blind)
        self.bg_check.toggled.connect(self._toggle_background)
        bg.body_layout.addWidget(self.bg_check)
        bg_note = QLabel(
            tr(
                "Blocker keeps a small summary of AppArmor's log (per profile and day, for 30 days) so its "
                "Enforce check and rule suggestions outlive auditd's rotation. It updates whenever Blocker or "
                "blockerctl status runs; in the background it also runs when auditd rotates its log and every "
                "hour, as you, without root."
            )
        )
        bg_note.setWordWrap(True)
        bg.body_layout.addWidget(bg_note)
        root.addWidget(bg)

        if info.loud:
            loud_box = PanelBox(tr("What fills the log"))
            loud_note = QLabel(
                tr(
                    "One noisy profile pushes every other profile's messages out of auditd's log before Blocker "
                    "reads them. On its page, allow what it needs or keep the rest blocked without logging; set "
                    "it unconfined if it runs everything you start (a terminal or build tool)."
                )
            )
            loud_note.setWordWrap(True)
            loud_box.body_layout.addWidget(loud_note)
            for prof, per_day, share in info.loud:
                row = QHBoxLayout()
                lbl = QLabel(
                    tr("{profile}: {share} of the log, {n} messages a day").format(
                        profile=prof, share=f"{share:.0%}", n=f"{per_day:,.0f}"
                    )
                )
                row.addWidget(lbl, stretch=1)
                show = QPushButton(tr("Show Profile"))
                show.clicked.connect(lambda _=False, p=prof: self._show_profile(p))
                row.addWidget(show)
                loud_box.body_layout.addLayout(row)
            root.addWidget(loud_box)

        self.size_combo: QComboBox | None = None
        if info.state.running:
            size_box = PanelBox(tr("How much log auditd keeps"))
            note = QLabel(self._size_note())
            note.setWordWrap(True)
            size_box.body_layout.addWidget(note)
            row = QHBoxLayout()
            self.size_combo = QComboBox()
            for size, count in RETENTION_PRESETS:
                self.size_combo.addItem(preset_label(size, count, info), (size, count))
                if not preset_fits(size, count, info):
                    self.size_combo.model().item(self.size_combo.count() - 1).setEnabled(False)
            current = (info.state.max_log_file, info.state.num_logs)
            idx = next((i for i, p in enumerate(RETENTION_PRESETS) if p == current), -1)
            if idx < 0:
                self.size_combo.insertItem(0, preset_label(*current, info), current)
                idx = 0
            self.size_combo.setCurrentIndex(idx)
            row.addWidget(self.size_combo, stretch=1)
            self.size_btn = QPushButton(tr("Change Size…"))
            self.size_btn.clicked.connect(self._stage_size)
            self.size_combo.currentIndexChanged.connect(self._sync_size_btn)
            row.addWidget(self.size_btn)
            size_box.body_layout.addLayout(row)
            root.addWidget(size_box)
            self._sync_size_btn()

        if info.state.blind and (group := audit_log.admin_group()) is not None:
            self.group_btn = QPushButton(tr("Let {group} Read It…").format(group=group))
            self.group_btn.clicked.connect(lambda: self._stage(audit_log.log_group_action(group, info.state.log_group)))
            root.addWidget(self.group_btn)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

    # -- text ---------------------------------------------------------------
    def _status_text(self) -> str:
        info, st = self.info, self.info.state
        if not st.running:
            text = tr("auditd isn't running, so AppArmor reports to the journal, which Blocker reads.")
        elif st.blind:
            text = tr(
                "auditd keeps AppArmor's log in /var/log/audit, which only root can read, so Blocker can't see it."
            )
        else:
            text = tr("auditd keeps AppArmor's log in /var/log/audit, and Blocker can read it.")
        if info.watched_since is not None:
            text += " " + tr("Blocker's summary covers the last {span} without a gap.").format(
                span=_span(time.time() - info.watched_since)
            )
        if info.loss is not None:
            text += " " + tr("auditd deleted log from {start} to {end} before Blocker read it.").format(
                start=_when(info.loss[0]), end=_when(info.loss[1])
            )
        return text

    def _size_note(self) -> str:
        info = self.info
        parts = [
            tr(
                "auditd deletes its oldest file once it has this many. With the background summary on, the default "
                "is usually enough; a bigger log helps when Blocker's summary is off or a system update floods it."
            )
        ]
        if info.growth_mb_day:
            parts.append(tr("Here it grows by about {mb} MB a day.").format(mb=f"{info.growth_mb_day:.0f}"))
        if info.free_mb is not None:
            parts.append(
                tr("Sizes above a tenth of the {free} GB free are greyed out.").format(
                    free=f"{info.free_mb / 1000:.0f}"
                )
            )
        parts.append(tr("auditd uses a new size from its next start (your next boot)."))
        return " ".join(parts)

    # -- actions ------------------------------------------------------------
    def _show_profile(self, profile: str) -> None:
        self.showProfile.emit(profile)
        self.accept()

    def _sync_size_btn(self) -> None:
        if self.size_combo is None:
            return
        chosen = self.size_combo.currentData()
        self.size_btn.setEnabled(chosen != (self.info.state.max_log_file, self.info.state.num_logs))

    def _stage_size(self) -> None:
        if self.size_combo is None:
            return
        size, count = self.size_combo.currentData()
        prev = (self.info.state.max_log_file, self.info.state.num_logs)
        self._stage(audit_log.retention_action(size, count, previous=prev))

    def _stage(self, action) -> None:
        self.queue.stage(action)
        self.reviewRequested.emit()
        self.accept()

    def _toggle_background(self, on: bool) -> None:
        self.bg_check.setEnabled(False)
        try:
            ok, msg = run_off_gui_thread(log_digest.set_background, on)
        finally:
            self.bg_check.setEnabled(True)
        if ok:
            self.info.background = on
            return
        self.bg_check.blockSignals(True)
        self.bg_check.setChecked(not on)
        self.bg_check.blockSignals(False)
        QMessageBox.warning(self, tr("Background Summary"), tr("systemd said: {msg}").format(msg=msg))
