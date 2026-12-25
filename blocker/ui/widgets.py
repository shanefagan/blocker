"""Workbench UI primitives for Blocker (KDE Plasma dark & light adaptive)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QEventLoop, QRect, QSize, Qt, QThread, QTimer
from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLayout,
    QLayoutItem,
    QMessageBox,
    QSizePolicy,
    QTabBar,
    QVBoxLayout,
    QWidget,
)

from blocker.ui import theme


def is_dark_mode(palette: QPalette | None = None) -> bool:
    return theme.is_dark(palette)


BADGE_COLORS = theme.TONES  # kept for older imports


def qcolor_for_variant(variant: str) -> QColor:
    return theme.tone_color(variant)


def make_filter_tabs(tabs: list[tuple[str, str]], parent: QWidget | None = None) -> QTabBar:
    """Create a horizontal filter tab bar that never collapses its labels into scroll arrows."""
    bar = QTabBar(parent)
    bar.setExpanding(False)
    bar.setUsesScrollButtons(False)
    bar.setDrawBase(True)
    bar.setSizePolicy(QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Fixed)
    for label, key in tabs:
        idx = bar.addTab(label)
        bar.setTabData(idx, key)
    return bar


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
        bg, fg = theme.tone(self._variant)
        self.setStyleSheet(f"QLabel {{ background-color: {bg}; color: {fg}; border-radius: 5px; }}")

    def restyle(self) -> None:
        self._apply_style()


class MetricTile(QFrame):
    """Compact posture summary tile used on the Network page and in an app's header."""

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
        self.title_lbl.setStyleSheet(f"color: {theme.muted()}; background: transparent;")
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
        accent = theme.tone(self._variant)[1]
        self.setStyleSheet(
            f"QFrame#BlockerMetricTile {{ background-color: {theme.tint(0.035)}; border: 1px solid "
            f"{theme.hairline()}; border-left: 3px solid {accent}; border-radius: 6px; }}"
        )
        self.val_lbl.setStyleSheet(f"color: {accent}; background: transparent;")
        for lbl in (self.title_lbl, self.detail_lbl):
            lbl.setStyleSheet(f"color: {theme.muted()}; background: transparent;")

    def restyle(self) -> None:
        self._apply_style()


class FlowRow(QLayout):
    """A row whose last things go on a next line when the window is too narrow for all of them."""

    def __init__(self, spacing: int = 6) -> None:
        super().__init__()
        self._items: list[QLayoutItem] = []
        self.setContentsMargins(0, 0, 0, 0)
        self.setSpacing(spacing)

    def addItem(self, item: QLayoutItem) -> None:
        self._items.append(item)

    def count(self) -> int:
        return len(self._items)

    def itemAt(self, index: int) -> QLayoutItem | None:
        return self._items[index] if 0 <= index < len(self._items) else None

    def takeAt(self, index: int) -> QLayoutItem | None:
        return self._items.pop(index) if 0 <= index < len(self._items) else None

    def expandingDirections(self) -> Qt.Orientation:
        return Qt.Orientation(0)

    def hasHeightForWidth(self) -> bool:
        return True

    def heightForWidth(self, width: int) -> int:
        return self._place(QRect(0, 0, width, 0), move=False)

    def setGeometry(self, rect: QRect) -> None:
        super().setGeometry(rect)
        self._place(rect, move=True)

    def sizeHint(self) -> QSize:
        shown = [i.sizeHint() for i in self._items if not i.isEmpty()]
        width = sum(s.width() for s in shown) + self.spacing() * max(0, len(shown) - 1)
        return QSize(width, max((s.height() for s in shown), default=0))

    def minimumSize(self) -> QSize:
        size = QSize()
        for item in self._items:
            if not item.isEmpty():
                size = size.expandedTo(item.minimumSize())
        return size

    def _place(self, rect: QRect, *, move: bool) -> int:
        lines: list[list[tuple[QLayoutItem, QSize]]] = [[]]
        used = 0
        for item in self._items:
            if item.isEmpty():
                continue
            size = item.sizeHint()
            if lines[-1] and used + size.width() > rect.width():
                lines.append([])
                used = 0
            lines[-1].append((item, size))
            used += size.width() + self.spacing()
        y = rect.y()
        for line in lines:
            height, x = max((s.height() for _i, s in line), default=0), rect.x()
            for item, size in line:
                if move:
                    middle = y + (height - size.height()) // 2
                    item.setGeometry(QRect(x, middle, min(size.width(), rect.width()), size.height()))
                x += size.width() + self.spacing()
            y += height + self.spacing()
        return y - rect.y() - self.spacing()


class PanelBox(QFrame):
    """Dense KDE workbench panel box with crisp header bar."""

    def __init__(self, title: str, subtitle: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("BlockerPanelBox")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self._subtitle_lbl: QLabel | None = None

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
            self._subtitle_lbl = s_lbl
            hdr.addWidget(s_lbl, stretch=1)
        else:
            hdr.addStretch(1)

        if title or subtitle:
            self.body_layout.addLayout(hdr)
        self._apply_style()

    def _apply_style(self) -> None:
        self.setStyleSheet(
            f"QFrame#BlockerPanelBox {{ background-color: {theme.tint(0.03)}; "
            f"border: 1px solid {theme.hairline()}; border-radius: 7px; }}"
        )
        if self._subtitle_lbl is not None:
            self._subtitle_lbl.setStyleSheet(f"color: {theme.muted()}; background: transparent;")

    def restyle(self) -> None:
        self._apply_style()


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
        super().__init__(parent)  # (no style sheet here: it would reach the box to tick and hide it)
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
            hint_lbl.setStyleSheet("color: palette(placeholder-text); padding-left: 22px; background: transparent;")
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
    """Compact callout banner with optional right-aligned action buttons.

    `set_text` shows text as it is; `set_html` takes markup, in which names and paths have to be escaped.
    Qt isn't left to guess: it would show `&#x27;` where escaped text happens to have no tag in it.
    """

    def __init__(self, text: str = "", variant: str = "blue", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("BlockerBanner")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(10)

        self.label = QLabel(self)
        self.set_text(text)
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
        self.label.setTextFormat(Qt.TextFormat.PlainText)
        self.label.setText(text)

    def set_html(self, markup: str) -> None:
        self.label.setTextFormat(Qt.TextFormat.RichText)
        self.label.setText(markup)

    def set_variant(self, variant: str) -> None:
        self._variant = variant
        bg, fg = theme.tone(variant)
        self.setStyleSheet(
            f"QFrame#BlockerBanner {{ background-color: {bg}; border: 1px solid {fg}; border-radius: 6px; }}"
        )
        self.label.setStyleSheet(f"color: {fg}; background: transparent;")

    def restyle(self) -> None:
        self.set_variant(self._variant)


class _Notice(QLabel):
    """One line at the bottom of a window that goes away by itself."""

    SHOWN_MS = 5000

    def __init__(self, window: QWidget) -> None:
        super().__init__(window)
        self.setObjectName("Notice")
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self._timer = QTimer(self, singleShot=True, interval=self.SHOWN_MS)
        self._timer.timeout.connect(self.hide)
        self.hide()

    def say(self, text: str) -> None:
        bg, fg = theme.tone("green")
        self.setStyleSheet(
            f"QLabel#Notice {{ background-color: {bg}; color: {fg}; border: 1px solid {fg}; "
            "border-radius: 6px; padding: 8px 16px; font-weight: 600; }"
        )
        self.setText(text)
        self.adjustSize()
        window = self.parentWidget()
        self.move((window.width() - self.width()) // 2, window.height() - self.height() - 44)
        self.show()
        self.raise_()
        self._timer.start()


def notice(widget: QWidget, text: str) -> None:
    """Say that something was done, without a window to click away. What went wrong gets a real one."""
    window = widget.window()
    label = window.findChild(_Notice) or _Notice(window)
    label.say(text)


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
