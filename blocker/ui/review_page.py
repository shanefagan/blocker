"""The Review page: what is worth doing next, one card at a time, applied together at the end."""

from __future__ import annotations

import html
import shlex
import shutil
import subprocess

from PySide6.QtCore import Property, QEasingCurve, QPropertyAnimation, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QKeySequence, QPainter, QPen, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QStyle,
    QVBoxLayout,
    QWidget,
)

from blocker import review, settings
from blocker.backends.polkit import ChangeQueue
from blocker.i18n import tr, trn
from blocker.ui import theme
from blocker.ui.diff_dialog import DiffHighlighter
from blocker.ui.widgets import BannerBox, StatusBadge, run_off_gui_thread

SEEN_KEY = "review_seen"
KIND_BADGES = {
    "plan": (tr("Put back"), "amber"),
    "lost": (tr("Less protected"), "red"),
    "problem": (tr("Problem"), "red"),
    "fix": (tr("In the way"), "amber"),
    "kept": (tr("In the way"), "amber"),
    "news": (tr("Wants more"), "amber"),
    "ai": (tr("✦ AI suggestion"), "blue"),
    "sandbox": (tr("Sandbox"), "purple"),
    "hold": (tr("Kernel"), "green"),
    "enforce": (tr("Kernel"), "green"),
    "remove": (tr("Unused"), "gray"),
    "cleanup": (tr("Clean up"), "teal"),
    "gone": (tr("Left over"), "amber"),
}
CHANGE_MARKS = {"keeps": ("✓", "green"), "limits": ("✕", "gray"), "loosens": ("⚠", "amber")}
ACCEPT, LATER, NEVER = "accept", "later", "never"
DECISION_TONES = {ACCEPT: "green", LATER: "gray", NEVER: "red"}
TERMINALS = (("konsole", "-e"), ("kgx", "-e"), ("ptyxis", "-x"), ("gnome-terminal", "--"), ("xfce4-terminal", "-x"))
TERMINALS += (("foot",), ("kitty",), ("ghostty", "-e"), ("alacritty", "-e"), ("xterm", "-e"))


def _font(widget: QWidget, *, bigger: int = 0, weight: QFont.Weight | None = None) -> None:
    f = widget.font()
    f.setPointSize(max(8, f.pointSize() + bigger))
    if weight is not None:
        f.setWeight(weight)
    widget.setFont(f)


def _label(text: str = "", *, bigger: int = 0, bold: bool = False, muted: bool = False) -> QLabel:
    lbl = QLabel(text)
    lbl.setWordWrap(True)
    lbl.setTextFormat(Qt.TextFormat.PlainText)  # app names and an assistant's words are never markup
    _font(lbl, bigger=bigger, weight=QFont.Weight.Bold if bold else None)
    lbl.setStyleSheet(f"background: transparent;{' color: palette(placeholder-text);' if muted else ''}")
    return lbl


class LevelBar(QWidget):
    """The protection level, and in a lighter shade where it goes with what you accepted."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._now, self._goal, self._shown = 0, 0, 0.0
        self.setMinimumHeight(46)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self._anim = QPropertyAnimation(self, b"shown", self)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)

    def _get_shown(self) -> float:
        return self._shown

    def _set_shown(self, value: float) -> None:
        self._shown = value
        self.update()

    shown = Property(float, _get_shown, _set_shown)

    def set_levels(self, now: int, goal: int) -> None:
        self._now, self._goal = now, max(goal, now)
        self.setAccessibleName(tr("Protection level {now} of 100").format(now=now))
        self.setAccessibleDescription(
            tr("{goal} with what you accepted so far").format(goal=goal) if goal > now else ""
        )
        self._anim.stop()
        # 0 when the desktop's animations are off
        length = self.style().styleHint(QStyle.StyleHint.SH_Widget_Animation_Duration, None, self)
        if length <= 0 or not self.isVisible():
            self._set_shown(float(self._goal))
            return
        self._anim.setDuration(length * 2)
        self._anim.setStartValue(self._shown)
        self._anim.setEndValue(float(self._goal))
        self._anim.start()

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, bar_h, top = self.width(), 12.0, 24.0
        green = theme.tone_color("green")
        soft = QColor(green)
        soft.setAlphaF(0.45)
        track = QColor(theme.text())
        track.setAlphaF(0.10)
        p.setPen(Qt.PenStyle.NoPen)
        for color, share in ((track, 100.0), (soft, self._shown), (green, min(float(self._now), self._shown))):
            if share > 0:
                p.setBrush(color)
                p.drawRoundedRect(QRectF(0, top, max(bar_h, w * share / 100), bar_h), bar_h / 2, bar_h / 2)
        line = QColor(theme.role(self.palette().ColorRole.Window))
        p.setPen(QPen(line, 2))
        for floor, _name in review.RANKS:
            if floor:
                x = w * floor / 100
                p.drawLine(int(x), int(top), int(x), int(top + bar_h))
        f = p.font()
        f.setWeight(QFont.Weight.Bold)
        p.setFont(f)
        p.setPen(theme.text())
        left = tr("Protection level {now}").format(now=self._now) + f" · {review.rank(self._now)}"
        p.drawText(QRectF(0, 0, w, top - 4), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, left)
        if self._goal > self._now:
            p.setPen(green)
            up = review.rank(self._goal)
            goal = f"→ {self._goal}" + (f" · {up}" if up != review.rank(self._now) else "")
            p.drawText(QRectF(0, 0, w, top - 4), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, goal)
        p.end()


class RoundTrack(QWidget):
    """A dot for each card of this round, coloured by what you decided."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._states: list[str] = []
        self._current = -1
        self.setFixedHeight(16)

    def set_round(self, states: list[str], current: int) -> None:
        self._states, self._current = states, current
        self.setMinimumWidth(20 * len(states))
        self.setAccessibleName(tr("Card {n} of {total}").format(n=current + 1, total=len(states)))
        self.update()

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        for i, state in enumerate(self._states):
            color = theme.tone_color(DECISION_TONES[state]) if state else QColor(theme.text())
            if not state:
                color.setAlphaF(0.18)
            p.setPen(QPen(theme.accent(), 2) if i == self._current else Qt.PenStyle.NoPen)
            p.setBrush(color)
            wide = 18 if i == self._current else 10
            p.drawRoundedRect(QRectF(1 + i * 20 + (18 - wide) / 2, 3, wide, 10), 5, 5)
        p.end()


class CardView(QFrame):
    """One decision: what it is, why, and what changes."""

    itemsChanged = Signal()
    levelPicked = Signal(int)
    tryRequested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ReviewCard")
        self.card: review.Card | None = None
        outer = QVBoxLayout(self)
        outer.setContentsMargins(26, 22, 26, 20)
        outer.setSpacing(12)

        head = QHBoxLayout()
        head.setSpacing(16)
        self.icon = QLabel()
        self.icon.setFixedSize(56, 56)
        self.icon.setStyleSheet("background: transparent;")
        head.addWidget(self.icon, 0, Qt.AlignmentFlag.AlignTop)
        titles = QVBoxLayout()
        titles.setSpacing(4)
        badges = QHBoxLayout()
        badges.setSpacing(8)
        self.kind = StatusBadge()
        self.gain = StatusBadge()
        badges.addWidget(self.kind)
        badges.addWidget(self.gain)
        badges.addStretch(1)
        titles.addLayout(badges)
        self.title = _label(bigger=7, bold=True)
        titles.addWidget(self.title)
        self.lead = _label(bigger=1)
        titles.addWidget(self.lead)
        head.addLayout(titles, 1)
        outer.addLayout(head)

        self.body = QVBoxLayout()
        self.body.setSpacing(10)
        inner = QWidget()
        inner.setObjectName("CardBody")  # by name: a style for everything in it hides radio buttons in Fusion
        inner.setStyleSheet("QWidget#CardBody { background: transparent; }")
        inner.setLayout(self.body)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setStyleSheet("QScrollArea { background: transparent; }")
        self.scroll.setWidget(inner)
        outer.addWidget(self.scroll, 1)

        foot = QHBoxLayout()
        foot.setSpacing(8)
        self.exact_btn = QPushButton(tr("Show Exactly What Changes"))
        self.exact_btn.setCheckable(True)
        self.exact_btn.toggled.connect(lambda on: self.diff.setVisible(on))
        foot.addWidget(self.exact_btn)
        self.try_btn = QPushButton(tr("Try It Now"))
        self.try_btn.setToolTip(tr("Starts the app once in this sandbox. Nothing is saved."))
        self.try_btn.clicked.connect(self.tryRequested)
        foot.addWidget(self.try_btn)
        foot.addStretch(1)
        outer.addLayout(foot)

        self.diff = QPlainTextEdit()
        self.diff.setReadOnly(True)
        mono = QFont("JetBrains Mono")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        mono.setPointSize(9)
        self.diff.setFont(mono)
        self.diff.setMinimumHeight(170)
        self._highlighter = DiffHighlighter(self.diff.document())
        outer.addWidget(self.diff, 1)
        self.restyle()

    def restyle(self) -> None:
        self.setStyleSheet(
            f"QFrame#ReviewCard {{ background-color: {theme.tint(0.045)}; border: 1px solid {theme.hairline()}; "
            "border-radius: 12px; }"
        )

    def _clear_body(self) -> None:
        while (item := self.body.takeAt(0)) is not None:
            if (w := item.widget()) is not None:
                w.setParent(None)
                w.deleteLater()

    def show_card(self, card: review.Card, gain: int) -> None:
        self.card = card
        self.kind.set_badge(*KIND_BADGES[card.kind])
        self.set_gain(gain)
        icon = QIcon(card.icon) if card.icon.startswith("/") else QIcon.fromTheme(card.icon)
        if icon.isNull():
            icon = theme.icon(card.icon)
        if icon.isNull():
            icon = QIcon.fromTheme("application-x-executable")
        self.icon.setPixmap(icon.pixmap(QSize(56, 56)))
        self.title.setText(card.title)
        self.lead.setText(card.lead)
        self._clear_body()
        if len(card.levels) > 1:
            self.body.addWidget(self._levels(card))
        if card.changes:
            self.body.addWidget(self._changes(card.changes))
        for item in card.items:
            self.body.addWidget(self._item(item))
        if card.reason:
            self.body.addSpacing(6)
            self.body.addWidget(_label(card.reason, bold=True))
        for n, step in enumerate(card.steps, 1):
            lbl = _label(f"{n}.  {step}" if len(card.steps) > 1 else step)
            lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self.body.addWidget(lbl)
        for line in card.why:
            self.body.addWidget(_label(line, muted=True))
        self.body.addStretch(1)
        self.scroll.verticalScrollBar().setValue(0)
        self.diff.setPlainText(card.diff)
        self.exact_btn.setVisible(bool(card.diff) and card.kind != "ai")
        self.exact_btn.setChecked(False)
        self.diff.setVisible(card.kind == "ai")  # an assistant's change is never accepted unseen
        self.try_btn.setVisible(card.kind == "sandbox")

    def set_gain(self, gain: int) -> None:
        self.gain.setVisible(gain > 0)
        self.gain.set_badge(tr("+{n} level").format(n=gain), "green")

    def _levels(self, card: review.Card) -> QWidget:
        """How tight, with what each level means next to it."""
        box = QWidget()
        rows = QVBoxLayout(box)
        rows.setContentsMargins(0, 0, 0, 6)
        rows.setSpacing(4)
        for i, lvl in enumerate(card.levels):
            row = QHBoxLayout()
            row.setSpacing(10)
            pick = QRadioButton(lvl.name)
            _font(pick, weight=QFont.Weight.DemiBold)
            pick.setChecked(i == card.level)
            pick.setAccessibleDescription(lvl.detail)
            pick.clicked.connect(lambda _on=False, at=i: self.levelPicked.emit(at))
            row.addWidget(pick)
            row.addWidget(_label(lvl.detail, muted=True), 1)
            rows.addLayout(row)
        return box

    def _changes(self, changes: list[tuple[str, str]]) -> QWidget:
        box = QWidget()
        cols = QHBoxLayout(box)
        cols.setContentsMargins(0, 0, 0, 0)
        cols.setSpacing(28)
        for tones, title in ((("keeps", "loosens"), tr("Can still use")), (("limits",), tr("Kept from it"))):
            rows = [(tone, text) for tone, text in changes if tone in tones]
            if not rows:
                continue
            col = QVBoxLayout()
            col.setSpacing(3)
            if not any(tone == "loosens" for tone, _ in changes):
                col.addWidget(_label(title, bold=True))
            for tone, text in rows:
                mark, color = CHANGE_MARKS[tone]
                lbl = QLabel(
                    f'<span style="color:{theme.tone_color(color).name()}">{mark}</span>&nbsp; {html.escape(text)}'
                )
                lbl.setTextFormat(Qt.TextFormat.RichText)
                lbl.setWordWrap(True)
                lbl.setStyleSheet("background: transparent;")
                col.addWidget(lbl)
            col.addStretch(1)
            cols.addLayout(col, 1)
        return box

    def _item(self, item: review.Item) -> QWidget:
        row = QWidget()
        lay = QVBoxLayout(row)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        cb = QCheckBox(item.title.replace("&", "&&"))
        cb.setAccessibleDescription(item.detail)
        _font(cb, weight=QFont.Weight.DemiBold)
        cb.setChecked(item.on)

        def toggled(on: bool) -> None:
            item.on = on
            self.itemsChanged.emit()

        cb.toggled.connect(toggled)
        lay.addWidget(cb)
        detail = _label(item.detail, muted=True)
        detail.setContentsMargins(26, 0, 0, 0)
        lay.addWidget(detail)
        return row


class ReviewPage(QWidget):
    """Start, cards, what you accepted, and what came of it."""

    refreshRequested = Signal()
    countChanged = Signal(int)
    historyRequested = Signal()
    problemRequested = Signal(int)  # what can be done about a change, by its ID

    INTRO, CARD, LIST, DONE = range(4)

    def __init__(self, queue: ChangeQueue, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._queue = queue  # for its history; changes staged elsewhere are left alone
        self._facts: review.Facts | None = None
        self._failed = ""
        self._waiting: tuple[review.Facts, list[review.Card]] | None = None
        self._all: list[review.Card] = []
        self._round: list[review.Card] = []
        self._decisions: list[str] = []
        self._at = 0
        self._outcome: review.Outcome | None = None
        self._level_before = 0
        self._wanted = ""  # a card to show as soon as it is there
        self._alone = False  # this round is that one card: accepting it does it
        self._copied = ""  # the card from which something was copied

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 20, 28, 20)
        root.setSpacing(14)
        self.level = LevelBar()
        root.addWidget(self.level)
        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)
        self.stack.addWidget(self._build_intro())
        self.stack.addWidget(self._build_cards())
        self.stack.addWidget(self._build_list())
        self.stack.addWidget(self._build_done())
        self._show_intro()

    # -- the four pages -------------------------------------------------------------------------
    def _build_intro(self) -> QWidget:
        page = QWidget()
        across = QHBoxLayout(page)
        column = QWidget()
        column.setMaximumWidth(680)
        across.addStretch(1)
        across.addWidget(column, 8)
        across.addStretch(1)
        lay = QVBoxLayout(column)
        lay.setSpacing(12)
        lay.addStretch(2)
        self.intro_title = _label(bigger=10, bold=True)
        self.intro_text = _label(bigger=1)
        self.intro_note = _label(muted=True)
        for lbl in (self.intro_title, self.intro_text, self.intro_note):
            lay.addWidget(lbl)
        row = QHBoxLayout()
        self.start_btn = QPushButton(tr("Start"))
        _font(self.start_btn, bigger=2, weight=QFont.Weight.Bold)
        self.start_btn.setMinimumWidth(180)
        self.start_btn.clicked.connect(self._start)
        row.addWidget(self.start_btn)
        self.back_btn = QPushButton(tr("Bring Back What I Put Away"))
        self.back_btn.clicked.connect(self._bring_back)
        row.addWidget(self.back_btn)
        row.addStretch(1)
        lay.addSpacing(8)
        lay.addLayout(row)
        lay.addStretch(3)
        return page

    def _build_cards(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)
        top = QHBoxLayout()
        self.track = RoundTrack()
        top.addWidget(self.track)
        top.addStretch(1)
        self.where_lbl = _label(muted=True)
        self.where_lbl.setWordWrap(False)
        top.addWidget(self.where_lbl)
        lay.addLayout(top)
        self.view = CardView()
        self.view.itemsChanged.connect(self._items_changed)
        self.view.tryRequested.connect(self._try)
        self.view.levelPicked.connect(self._pick_level)
        lay.addWidget(self.view, 1)
        row = QHBoxLayout()
        row.setSpacing(8)
        self.prev_btn = QPushButton(tr("← Back"))
        self.prev_btn.clicked.connect(self._back)
        row.addWidget(self.prev_btn)
        row.addStretch(1)
        self.never_btn = QPushButton(tr("Never (N)"))
        self.never_btn.setToolTip(tr("Don't show this again"))
        self.never_btn.clicked.connect(lambda: self._decide(NEVER))
        row.addWidget(self.never_btn)
        self.later_btn = QPushButton(tr("Not Now (S)"))
        self.later_btn.setToolTip(tr("Ask again in a week"))
        self.later_btn.clicked.connect(lambda: self._decide(LATER))
        row.addWidget(self.later_btn)
        self.accept_btn = QPushButton()
        self.accept_btn.setMinimumWidth(170)
        _font(self.accept_btn, bigger=1, weight=QFont.Weight.Bold)
        self.accept_btn.clicked.connect(lambda: self._decide(ACCEPT))
        row.addWidget(self.accept_btn)
        lay.addLayout(row)
        for key, act in (
            ("A", self.accept_btn.click),
            ("S", self.later_btn.click),
            ("N", self.never_btn.click),
            (QKeySequence(Qt.Key.Key_Backspace), self.prev_btn.click),
        ):
            QShortcut(QKeySequence(key), page, context=Qt.ShortcutContext.WidgetWithChildrenShortcut).activated.connect(
                act
            )
        return page

    def _build_list(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        self.list_title = _label(bigger=7, bold=True)
        lay.addWidget(self.list_title)
        self.list_text = _label()
        lay.addWidget(self.list_text)
        self.list_rows = QVBoxLayout()
        self.list_rows.setSpacing(6)
        lay.addWidget(self._scrolling(self.list_rows), 1)
        row = QHBoxLayout()
        back = QPushButton(tr("← Back"))
        back.clicked.connect(self._back)
        row.addWidget(back)
        row.addStretch(1)
        self.apply_btn = QPushButton()
        self.apply_btn.setMinimumWidth(190)
        _font(self.apply_btn, bigger=1, weight=QFont.Weight.Bold)
        self.apply_btn.clicked.connect(self._apply)
        row.addWidget(self.apply_btn)
        lay.addLayout(row)
        return page

    def _build_done(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        self.done_title = _label(bigger=10, bold=True)
        lay.addWidget(self.done_title)
        self.done_rows = QVBoxLayout()
        self.done_rows.setSpacing(8)
        lay.addWidget(self._scrolling(self.done_rows), 1)
        row = QHBoxLayout()
        self.undo_btn = QPushButton(tr("Undo All of This"))
        self.undo_btn.clicked.connect(self._undo)
        row.addWidget(self.undo_btn)
        row.addStretch(1)
        self.again_btn = QPushButton()
        self.again_btn.setMinimumWidth(170)
        _font(self.again_btn, bigger=1, weight=QFont.Weight.Bold)
        self.again_btn.clicked.connect(self._next_round)
        row.addWidget(self.again_btn)
        lay.addLayout(row)
        return page

    @staticmethod
    def _scrolling(rows: QVBoxLayout) -> QScrollArea:
        inner = QWidget()
        inner.setLayout(rows)
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.Shape.NoFrame)
        area.setWidget(inner)
        return area

    @staticmethod
    def _clear(rows: QVBoxLayout) -> None:
        while (item := rows.takeAt(0)) is not None:
            if (w := item.widget()) is not None:
                w.setParent(None)
                w.deleteLater()

    # -- data -----------------------------------------------------------------------------------
    def set_cards(self, facts: review.Facts, cards: list[review.Card]) -> None:
        """New facts. A round you are in the middle of keeps its cards; the level is always true."""
        self.countChanged.emit(len(cards))
        if self.stack.currentIndex() in (self.CARD, self.LIST):
            self._waiting = (facts, cards)
            return
        self._facts, self._all, self._waiting, self._failed = facts, cards, None, ""
        if self._wanted:
            self._show_wanted()
            return
        if self.stack.currentIndex() == self.DONE:
            self._show_done()
        else:
            self._show_intro()

    def set_failed(self, why: str) -> None:
        """Nothing could be found out. What is on the page already stays."""
        self._failed = why
        if self._facts is None:
            self._show_intro()

    def _show_intro(self) -> None:
        self.stack.setCurrentIndex(self.INTRO)
        ready = self._facts is not None
        self.start_btn.setVisible(ready and bool(self._all))
        self.back_btn.setVisible(ready and review.put_away())
        self.level.setVisible(ready)
        if not ready:
            self.intro_title.setText(tr("Could not look at your apps") if self._failed else tr("Looking at your apps…"))
            self.intro_text.setText(self._failed)
            self.intro_note.setText("")
            return
        now = review.level(self._facts)
        self.level.set_levels(now, now)
        labels = list(self._facts.labels.values())
        boxed = sum(label.startswith("Sandbox") for label in labels)
        kernel = sum(label in ("Kernel", "Kernel limits") for label in labels)
        found = tr("Of the {apps} apps here, {boxed} start in a sandbox and {kernel} are limited by the kernel.")
        text = found.format(apps=len(self._facts.apps), boxed=boxed, kernel=kernel)
        n = min(len(self._all), review.ROUND)
        if self._all:
            first = not settings.get(SEEN_KEY, False)
            self.intro_title.setText(tr("Welcome to Blocker") if first else tr("A few things to decide"))
            self.intro_text.setText(
                text
                + " "
                + trn(
                    "There is {n} thing worth a look, the most useful first.",
                    "There are {n} things worth a look, the most useful first.",
                    n,
                ).format(n=n)
            )
            self.intro_note.setText(
                tr(
                    "You see one at a time and decide. Nothing changes until you have seen the list at the end "
                    "and applied it, and all of it can be undone."
                )
            )
            self.start_btn.setFocus()
        else:
            self.intro_title.setText(tr("Nothing left to decide"))
            self.intro_text.setText(text)
            self.intro_note.setText(tr("Blocker shows new things here when it finds them."))

    def _bring_back(self) -> None:
        review.bring_back()
        self.refreshRequested.emit()

    # -- deciding -------------------------------------------------------------------------------
    def _start(self) -> None:
        settings.put(SEEN_KEY, True)
        self._alone = False
        self._round = self._all[: review.ROUND]
        self._decisions = [""] * len(self._round)
        self._level_before = review.level(self._facts)
        self._go(0)

    def show_card(self, key: str) -> None:
        """One card on its own, asked for from outside: a notification you clicked."""
        self._wanted = key
        if self._facts is None:
            self._show_intro()  # it says that it is looking
        else:
            self.stack.setCurrentIndex(self.INTRO)
            self.refreshRequested.emit()  # what it is about just happened

    def _show_wanted(self) -> None:
        key, self._wanted = self._wanted, ""
        card = next((c for c in self._all if c.key == key), None)
        if card is None:
            self._show_intro()
            return
        self._alone = True
        self._round, self._decisions = [card], [""]
        self._level_before = review.level(self._facts)
        self._go(0)

    def _accepted(self) -> list[review.Card]:
        return [c for c, d in zip(self._round, self._decisions, strict=True) if d == ACCEPT]

    def _go(self, at: int) -> None:
        self._at = at
        if at >= len(self._round):
            if self._alone:
                self._apply()
            else:
                self._show_list()
            return
        self.stack.setCurrentIndex(self.CARD)
        self.view.show_card(self._round[at], 0)
        self.prev_btn.setEnabled(at > 0)
        self.where_lbl.setText(tr("Card {n} of {total}").format(n=at + 1, total=len(self._round)))
        self._update_card()
        self.accept_btn.setFocus()

    def _update_card(self) -> None:
        card = self._round[self._at]
        others = [c for c in self._accepted() if c is not card]
        before, after = review.level(self._facts, others), review.level(self._facts, [*others, card])
        self.view.set_gain(after - before)
        self.track.set_round(self._decisions, self._at)
        self.level.set_levels(self._level_before, review.level(self._facts, self._accepted()))
        n = len(card.chosen)
        text = {
            "lost": self._lost_text(card),
            "problem": tr("What Can I Do? (A)"),
            "ai": tr("Accept This (A)"),
            "sandbox": tr("Sandbox It (A)"),
            "fix": trn("Allow {n} (A)", "Allow {n} (A)", n).format(n=n),
            "news": trn("Allow {n} (A)", "Allow {n} (A)", n).format(n=n),
            "kept": trn("Allow {n} (A)", "Allow {n} (A)", n).format(n=n) if card.items else tr("Only Log (A)"),
            "hold": tr("Hold Them (A)"),
            "plan": trn("Put {n} Back (A)", "Put {n} Back (A)", n).format(n=n),
            "enforce": trn("Enforce {n} (A)", "Enforce {n} (A)", n).format(n=n),
            "remove": trn("Remove {n} (A)", "Remove {n} (A)", n).format(n=n),
            "cleanup": trn("Clean Up {n} (A)", "Clean Up {n} (A)", n).format(n=n),
            "gone": trn("Take {n} Away (A)", "Take {n} Away (A)", n).format(n=n),
        }[card.kind]
        self.accept_btn.setText(text if card.ready else tr("Tick What You Want"))
        self.accept_btn.setEnabled(card.ready)

    def _lost_text(self, card: review.Card) -> str:
        if card.kind != "lost" or self._copied == card.key or not (card.data.options or card.data.command):
            return tr("Next (A)")
        return tr("Copy the Boot Options (A)") if card.data.options else tr("Copy the Command (A)")

    def _items_changed(self) -> None:
        if self._decisions[self._at] == ACCEPT and not self._round[self._at].ready:
            self._decisions[self._at] = ""
        self._update_card()

    def _pick_level(self, at: int) -> None:
        card = self._round[self._at]
        exact = self.view.exact_btn.isChecked()
        card.pick(at)
        # The buttons are rebuilt with the card, so not while one of them is still handling its click
        QTimer.singleShot(0, lambda: self._show_level(card, exact))

    def _show_level(self, card: review.Card, exact: bool) -> None:
        if self.stack.currentIndex() == self.CARD and self._round[self._at] is card:
            self.view.show_card(card, 0)
            self.view.exact_btn.setChecked(exact)
            self._update_card()

    def _decide(self, what: str) -> None:
        card = self._round[self._at]
        if card.kind == "lost" and what == ACCEPT:  # nothing to apply: what is to be done is up to you
            text = card.data.options or card.data.command
            if text and self._copied != card.key:
                QApplication.clipboard().setText(text)
                self._copied = card.key  # and the card stays, for what else it says
                self._update_card()
                return
            what = ""
        if card.kind == "problem" and what == ACCEPT:  # that has a window of its own, and nothing to apply later
            self.problemRequested.emit(card.data.change.id)
            what = ""
        self._decisions[self._at] = what
        if card.kind in ("problem", "lost") and self._alone and what == "":
            self._show_intro()
        else:
            self._go(self._at + 1)

    def _back(self) -> None:
        if self._at > 0:
            self._go(self._at - 1)

    def _try(self) -> None:
        from blocker.backends.bwrap import launch_in_bwrap

        card = self._round[self._at]
        profile = card.levels[card.level].profile
        try:
            sp = launch_in_bwrap(profile, once=True)
        except OSError as exc:
            QMessageBox.warning(self, tr("Launch Failed"), str(exc))
            return
        self.view.try_btn.setText(tr("Started: Is It All Right?"))

        def check() -> None:
            self.view.try_btn.setText(tr("Try It Now"))
            if sp.proc.poll() not in (None, 0):
                QMessageBox.warning(
                    self,
                    tr("It Stopped Right Away"),
                    tr("The app doesn't start in this sandbox, so leave it as it is.\n\n{log}").format(
                        log=sp.log_tail()
                    ),
                )

        QTimer.singleShot(3000, check)

    # -- the end of a round ---------------------------------------------------------------------
    def _show_list(self) -> None:
        self.stack.setCurrentIndex(self.LIST)
        self._clear(self.list_rows)
        accepted = self._accepted()
        self.list_title.setText(tr("Ready to apply") if accepted else tr("Nothing accepted this time"))
        password = any(c.needs_password for c in accepted)
        self.list_text.setText(
            ""
            if not accepted
            else tr("This is everything that changes. Untick what you don't want after all.")
            + (" " + tr("You are asked for your password once.") if password else "")
        )
        for card in accepted:
            cb = QCheckBox(card.summary.replace("&", "&&"))
            cb.setChecked(True)
            _font(cb, bigger=1)
            cb.toggled.connect(lambda on, c=card: self._tick(c, on))
            self.list_rows.addWidget(cb)
        self.list_rows.addStretch(1)
        self._update_list()
        self.apply_btn.setFocus()

    def _tick(self, card: review.Card, on: bool) -> None:
        self._decisions[self._round.index(card)] = ACCEPT if on else LATER
        self._update_list()

    def _update_list(self) -> None:
        accepted = self._accepted()
        self.level.set_levels(self._level_before, review.level(self._facts, accepted))
        n = len([c for c in accepted if c.kind not in ("remove", "cleanup")])
        self.apply_btn.setText(trn("Apply {n} Change", "Apply {n} Changes", n).format(n=n) if n else tr("Finish"))

    def _apply(self) -> None:
        for card, decision in zip(self._round, self._decisions, strict=True):
            if decision == LATER:
                review.skip(card)
            elif decision == NEVER:
                review.never(card)
        self.apply_btn.setEnabled(False)
        try:
            self._outcome = run_off_gui_thread(review.apply, self._accepted(), self._facts, self._queue)
        finally:
            self.apply_btn.setEnabled(True)
        self._waiting = None
        self._show_done(checked=False)
        self.refreshRequested.emit()  # the level on the next page is what the system says then

    def _show_done(self, *, checked: bool = True) -> None:
        """What came of it. checked = the system was read again since, so the level is the new one."""
        self.stack.setCurrentIndex(self.DONE)
        self._clear(self.done_rows)
        out = self._outcome or review.Outcome(True)
        now = review.level(self._facts)
        self.level.set_levels(now, now)
        if checked and now > self._level_before:
            self.done_title.setText(tr("Protection level {before} → {now}").format(before=self._level_before, now=now))
        else:
            self.done_title.setText(tr("Done") if out.ok else tr("Not everything worked"))
        for text in out.failed:
            self.done_rows.addWidget(BannerBox(text, "red"))
        for text in out.done:
            self.done_rows.addWidget(_label(f"✓  {text}", bigger=1))
        for text in out.notes:
            self.done_rows.addWidget(_label(text, muted=True))
        if out.commands:
            self.done_rows.addWidget(self._command_box(out.commands))
        if any("sandbox" in c.kind for c in self._accepted()):
            self.done_rows.addWidget(
                _label(
                    tr(
                        "If an app misses something, right-click its icon and choose Launch Without Blocker Sandbox, "
                        "or change what it may use on the Applications page."
                    ),
                    muted=True,
                )
            )
        self.done_rows.addStretch(1)
        self.undo_btn.setVisible(bool(out.changes))
        left = len(self._all) if checked else 0
        self.again_btn.setText(tr("Next Round ({n})").format(n=left) if left else tr("Close"))
        self.again_btn.setEnabled(checked)

    def _command_box(self, commands: list[str]) -> QWidget:
        box = QFrame()
        box.setObjectName("ReviewCard")
        box.setStyleSheet(self.view.styleSheet())
        lay = QVBoxLayout(box)
        lay.addWidget(_label(tr("To remove what you ticked:"), bold=True))
        text = QPlainTextEdit("\n".join(commands))
        text.setReadOnly(True)
        text.setMaximumHeight(30 + 22 * len(commands))
        lay.addWidget(text)
        row = QHBoxLayout()
        copy = QPushButton(tr("Copy"))
        copy.clicked.connect(lambda: QApplication.clipboard().setText("\n".join(commands)))
        row.addWidget(copy)
        if terminal_argv(commands):
            run = QPushButton(tr("Open in a Terminal"))
            run.setToolTip(tr("Your package manager then lists what goes and asks before it removes anything"))
            run.clicked.connect(lambda: self._terminal(commands))
            row.addWidget(run)
        row.addStretch(1)
        lay.addLayout(row)
        return box

    def _terminal(self, commands: list[str]) -> None:
        try:
            subprocess.Popen(terminal_argv(commands), start_new_session=True)
        except OSError as exc:
            QMessageBox.warning(self, tr("Launch Failed"), str(exc))

    def _undo(self) -> None:
        out = self._outcome
        if out is None or not out.changes:
            return

        def undo() -> list[str]:
            return [msg for ok, msg in (self._queue.db.revert_change(i) for i in out.changes) if not ok]

        self.undo_btn.setEnabled(False)
        try:
            errors = run_off_gui_thread(undo)
        finally:
            self.undo_btn.setEnabled(True)
        self._outcome = review.Outcome(
            not errors, failed=errors, notes=[] if errors else [tr("Everything is as it was before.")]
        )
        self._decisions = [""] * len(self._round)
        self._show_done(checked=False)
        self.refreshRequested.emit()

    def _next_round(self) -> None:
        self._outcome = None
        if self._all:
            self._start()
        else:
            self._show_intro()


def terminal_argv(commands: list[str]) -> list[str]:
    """Run the commands in the desktop's terminal, started by the user's systemd: Blocker's own
    confinement must not come along. [] when no terminal is known here."""
    found = next((t for t in (("xdg-terminal-exec",), *TERMINALS) if shutil.which(t[0])), None)
    if found is None or not shutil.which("systemd-run"):
        return []
    close = shlex.quote(tr("Press Enter to close."))
    script = " && ".join(commands) + f"; echo; printf '%s' {close}; read -r _"
    return ["systemd-run", "--user", "--collect", "--quiet", "--", *found, "sh", "-c", script]
