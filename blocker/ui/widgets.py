"""Workbench UI primitives for Blocker (KDE Plasma dark & light adaptive)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QEventLoop, Qt, QThread
from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)


def is_dark_mode(palette: QPalette | None = None) -> bool:
    from PySide6.QtWidgets import QApplication

    pal = palette or QApplication.palette()
    bg = pal.color(QPalette.ColorRole.Window)
    return bg.lightness() < 128


BADGE_COLORS: dict[str, tuple[str, str, str, str]] = {
    # variant: (dark_bg, dark_fg, light_bg, light_fg)
    "green": ("#153928", "#6ee7b7", "#dcfce7", "#166534"),
    "teal": ("#113841", "#5eead4", "#ccfbf1", "#115e59"),
    "amber": ("#423112", "#fcd34d", "#fef3c7", "#92400e"),
    "blue": ("#193250", "#93c5fd", "#dbeafe", "#1e40af"),
    "purple": ("#33214b", "#d8b4fe", "#f3e8ff", "#6b21a8"),
    "red": ("#471c21", "#fca5a5", "#fee2e2", "#991b1b"),
    "gray": ("#2b303a", "#9ca3af", "#e5e7eb", "#374151"),
}


def qcolor_for_variant(variant: str) -> QColor:
    dbg, dfg, lbg, lfg = BADGE_COLORS.get(variant, BADGE_COLORS["gray"])
    _ = (dbg, lbg)
    return QColor(dfg if is_dark_mode() else lfg)


class StatusBadge(QLabel):
    """Compact pill tag for confinement, firewall, and network exposure states."""

    def __init__(self, text: str = "", variant: str = "gray", parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self._variant = variant
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setContentsMargins(8, 2, 8, 2)
        self.setSizePolicy(QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Fixed)
        f = self.font()
        f.setPointSize(max(8, f.pointSize() - 1))
        f.setWeight(QFont.Weight.DemiBold)
        self.setFont(f)
        self._apply_style()

    def set_badge(self, text: str, variant: str = "gray") -> None:
        self.setText(text)
        # Badges often start with a glyph (●, ◆, ⚠): give assistive tech the words only
        self.setAccessibleName(text.lstrip("●○◆▲◐⚠✓✗↺⊘ ").strip() or text)
        self._variant = variant
        self._apply_style()
        self.updateGeometry()

    def _apply_style(self) -> None:
        dbg, dfg, lbg, lfg = BADGE_COLORS.get(self._variant, BADGE_COLORS["gray"])
        bg, fg = (dbg, dfg) if is_dark_mode() else (lbg, lfg)
        self.setStyleSheet(f"QLabel {{ background-color: {bg}; color: {fg}; border-radius: 5px; }}")


class MetricTile(QFrame):
    """Compact posture summary tile used in the Network Radar and Workbench headers."""

    def __init__(
        self,
        label: str,
        value: str = "0",
        detail: str = "",
        accent_variant: str = "blue",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("BlockerMetricTile")
        self._variant = accent_variant

        vbox = QVBoxLayout(self)
        vbox.setContentsMargins(12, 9, 12, 9)
        vbox.setSpacing(2)

        top = QHBoxLayout()
        top.setSpacing(6)
        self.title_lbl = QLabel(label, self)
        tf = self.title_lbl.font()
        tf.setPointSize(max(8, tf.pointSize() - 1))
        tf.setWeight(QFont.Weight.DemiBold)
        self.title_lbl.setFont(tf)
        muted = "#9aa2b1" if is_dark_mode() else "#525b68"
        self.title_lbl.setStyleSheet(f"color: {muted}; background: transparent;")
        top.addWidget(self.title_lbl)
        top.addStretch(1)
        vbox.addLayout(top)

        self.val_lbl = QLabel(value, self)
        vf = self.val_lbl.font()
        vf.setPointSize(vf.pointSize() + 5)
        vf.setWeight(QFont.Weight.Bold)
        self.val_lbl.setFont(vf)
        vbox.addWidget(self.val_lbl)

        self.detail_lbl = QLabel(detail, self)
        df = self.detail_lbl.font()
        df.setPointSize(max(8, df.pointSize() - 1))
        self.detail_lbl.setFont(df)
        self.detail_lbl.setStyleSheet(f"color: {muted}; background: transparent;")
        self.detail_lbl.setWordWrap(True)
        vbox.addWidget(self.detail_lbl)

        self._apply_style()

    def set_metric(self, value: str, detail: str = "", variant: str | None = None) -> None:
        self.val_lbl.setText(value)
        if detail:
            self.detail_lbl.setText(detail)
        if variant:
            self._variant = variant
        self._apply_style()

    def _apply_style(self) -> None:
        dark = is_dark_mode()
        _, dfg, _, lfg = BADGE_COLORS.get(self._variant, BADGE_COLORS["blue"])
        accent = dfg if dark else lfg
        bg = "rgba(255, 255, 255, 0.035)" if dark else "rgba(0, 0, 0, 0.025)"
        border = "rgba(255, 255, 255, 0.10)" if dark else "rgba(0, 0, 0, 0.12)"
        self.setStyleSheet(
            f"QFrame#BlockerMetricTile {{ background-color: {bg}; border: 1px solid {border}; "
            f"border-left: 3px solid {accent}; border-radius: 6px; }}"
        )
        self.val_lbl.setStyleSheet(f"color: {accent}; background: transparent;")


class PanelBox(QFrame):
    """Dense KDE workbench panel box with crisp header bar."""

    def __init__(self, title: str, subtitle: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("BlockerPanelBox")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        dark = is_dark_mode()
        bg = "rgba(255, 255, 255, 0.03)" if dark else "rgba(0, 0, 0, 0.02)"
        border = "rgba(255, 255, 255, 0.10)" if dark else "rgba(0, 0, 0, 0.12)"
        self.setStyleSheet(
            f"QFrame#BlockerPanelBox {{ background-color: {bg}; border: 1px solid {border}; border-radius: 7px; }}"
        )

        self.body_layout = QVBoxLayout(self)
        self.body_layout.setContentsMargins(12, 10, 12, 10)
        self.body_layout.setSpacing(6)

        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        t_lbl = QLabel(title, self)
        tf = t_lbl.font()
        tf.setWeight(QFont.Weight.Bold)
        t_lbl.setFont(tf)
        t_lbl.setStyleSheet("background: transparent;")
        hdr.addWidget(t_lbl)

        if subtitle:
            s_lbl = QLabel(subtitle, self)
            sf = s_lbl.font()
            sf.setPointSize(max(8, sf.pointSize() - 1))
            s_lbl.setFont(sf)
            s_lbl.setWordWrap(True)
            s_lbl.setMinimumWidth(40)
            muted = "#9aa2b1" if dark else "#5b6472"
            s_lbl.setStyleSheet(f"color: {muted}; background: transparent;")
            hdr.addWidget(s_lbl, stretch=1)
        else:
            hdr.addStretch(1)

        self.header_actions = QHBoxLayout()
        self.header_actions.setSpacing(6)
        hdr.addLayout(self.header_actions)
        self.body_layout.addLayout(hdr)


class CheckItem(QWidget):
    """Compact two-line native checkbox item for dense 2-column capability matrices."""

    def __init__(
        self,
        title: str,
        hint: str = "",
        checked: bool = False,
        on_change=None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setStyleSheet("background: transparent;")
        vbox = QVBoxLayout(self)
        vbox.setContentsMargins(2, 2, 2, 2)
        vbox.setSpacing(1)

        self.checkbox = QCheckBox(title.replace("&", "&&"), self)
        self.checkbox.setChecked(checked)
        # Screen readers announce the plain title and the hint line as the description
        self.checkbox.setAccessibleName(title)
        if hint:
            self.checkbox.setAccessibleDescription(hint)
        cf = self.checkbox.font()
        cf.setWeight(QFont.Weight.DemiBold)
        self.checkbox.setFont(cf)
        if on_change is not None:
            self.checkbox.toggled.connect(on_change)
        vbox.addWidget(self.checkbox)

        if hint:
            hint_lbl = QLabel(hint, self)
            hf = hint_lbl.font()
            hf.setPointSize(max(8, hf.pointSize() - 1))
            hint_lbl.setFont(hf)
            muted = "#9aa2b1" if is_dark_mode() else "#5b6472"
            hint_lbl.setStyleSheet(f"color: {muted}; padding-left: 22px; background: transparent;")
            hint_lbl.setWordWrap(True)
            vbox.addWidget(hint_lbl)

    def isChecked(self) -> bool:
        return self.checkbox.isChecked()

    def setChecked(self, val: bool) -> None:
        self.checkbox.setChecked(val)

    def setCheckedSilent(self, val: bool) -> None:
        self.checkbox.blockSignals(True)
        self.checkbox.setChecked(val)
        self.checkbox.blockSignals(False)


class BannerBox(QFrame):
    """Compact callout banner with optional right-aligned action buttons."""

    def __init__(self, text: str = "", variant: str = "blue", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("BlockerBanner")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(10)

        self.label = QLabel(text, self)
        self.label.setWordWrap(True)
        self.label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.label, stretch=1)
        self._action_layout = QHBoxLayout()
        self._action_layout.setSpacing(6)
        layout.addLayout(self._action_layout)
        self.set_variant(variant)

    def add_action_widget(self, w: QWidget) -> None:
        self._action_layout.addWidget(w)

    def set_text(self, text: str) -> None:
        self.label.setText(text)

    def set_variant(self, variant: str) -> None:
        dbg, dfg, lbg, lfg = BADGE_COLORS.get(variant, BADGE_COLORS["blue"])
        bg, fg = (dbg, dfg) if is_dark_mode() else (lbg, lfg)
        self.setStyleSheet(
            f"QFrame#BlockerBanner {{ background-color: {bg}; border: 1px solid {fg}; border-radius: 6px; }}"
        )
        self.label.setStyleSheet(f"color: {fg}; background: transparent;")


class _CallThread(QThread):
    def __init__(self, fn: Callable[..., Any], args: tuple[Any, ...]) -> None:
        super().__init__()
        self._fn = fn
        self._args = args
        self.result: Any = None
        self.error: BaseException | None = None

    def run(self) -> None:
        try:
            self.result = self._fn(*self._args)
        except Exception as exc:  # noqa: BLE001 - re-raised on the GUI thread
            self.error = exc


def run_off_gui_thread(fn: Callable[..., Any], *args: Any) -> Any:
    """Run a blocking call (subprocess, D-Bus) in a worker while the GUI keeps painting.

    Spins a local event loop until the worker finishes and returns its result (or re-raises).
    Callers should disable the triggering control, since the loop processes input events.
    """
    from PySide6.QtWidgets import QApplication

    thread = _CallThread(fn, args)
    loop = QEventLoop()
    thread.finished.connect(loop.quit)
    QApplication.setOverrideCursor(Qt.CursorShape.BusyCursor)
    try:
        thread.start()
        loop.exec()
        thread.wait()
    finally:
        QApplication.restoreOverrideCursor()
    if thread.error is not None:
        raise thread.error
    return thread.result


def failure_details(results: list[dict]) -> str:
    """Raw output of the failed helper steps, for a message box's "Show Details..." section."""
    return "\n\n".join(
        f"{r.get('description', 'Step')}:\n{str(r.get('message', '')).strip()}" for r in results if not r.get("ok")
    )


def warn_with_details(parent: QWidget | None, title: str, text: str, details: str = "") -> None:
    """A warning whose headline stays readable; tool output goes behind "Show Details..."."""
    box = QMessageBox(QMessageBox.Icon.Warning, title, text, QMessageBox.StandardButton.Ok, parent)
    if details.strip():
        box.setDetailedText(details.strip())
    box.exec()
