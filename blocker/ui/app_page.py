"""Applications Workbench: app/privilege/network posture table + container, AppArmor, UFW & group inspector."""

from __future__ import annotations

import dataclasses
from html import escape
from pathlib import Path

from PySide6.QtCore import QEvent, QObject, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QFont, QIcon
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from blocker import app_updates, policy_render, problems, recommend
from blocker.backends import seed_home
from blocker.backends.apparmor import (
    AA_INSTALL_FLAGS_FILE,
    APPARMOR_DIR,
    build_confined_desktop_profile,
    has_aa_install,
    update_blocker_flags_conf_text,
    validate_profile_text,
)
from blocker.backends.autostart_intel import BackgroundUnitInfo, set_user_autostart_enabled
from blocker.backends.bwrap import (
    apply_bwrap_preset,
    bwrap_presets,
    delete_bwrap_profile,
    format_bwrap_command_preview,
    install_desktop_override,
    launch_in_bwrap,
    load_bwrap_profile,
    load_bwrap_profile_by_id,
    remove_desktop_override,
    save_bwrap_profile,
)
from blocker.backends.history_db import HistoryDB
from blocker.backends.inbound import FirewallView, InboundReport
from blocker.backends.log_tuner import AppArmorLogSuggestion
from blocker.backends.polkit import ChangeQueue
from blocker.backends.portal_intel import revoke_portal_grant
from blocker.backends.profile_cloner import (
    adapt_profile_for_app,
    clone_bwrap_profile_for_app,
    is_usable_donor_profile,
    suggest_similar_bwrap_apps,
    suggest_similar_profiles,
)
from blocker.backends.risk import Risk
from blocker.backends.ufw import build_ufw_add_argv
from blocker.i18n import tr, trn
from blocker.models import (
    AppArmorMode,
    AppArmorProfile,
    BwrapExtraBind,
    BwrapProfile,
    DesktopApp,
    NetExposure,
    PrivilegedAction,
    PrivilegeTier,
    UfwState,
    format_bytes,
)
from blocker.ui import network_cut
from blocker.ui.apparmor_editor import AppArmorProfileEditor
from blocker.ui.widgets import (
    BannerBox,
    CheckItem,
    FlowRow,
    PanelBox,
    StatusBadge,
    failure_details,
    notice,
    qcolor_for_variant,
    run_off_gui_thread,
    warn_with_details,
)


def _risk_tip(risk: Risk) -> str:
    head = {"low": tr("Low risk"), "medium": tr("Medium risk"), "high": tr("High risk")}[risk.level]
    reasons = "\n".join(f"• {r.text(tr)}" for r in risk.parts) or tr("• Nothing stands out")
    return f"{head} ({risk.score})\n{reasons}"


class _Columns(QObject):
    """Lays panels out in two columns, or in one where two would be cut off."""

    NARROW = 660

    def __init__(self, scroll: QScrollArea, grid: QGridLayout, panels: list[PanelBox]) -> None:
        super().__init__(scroll)
        self.scroll, self.grid, self.panels, self.columns = scroll, grid, panels, 0
        scroll.viewport().installEventFilter(self)
        self.arrange(2)

    def arrange(self, columns: int) -> None:
        if columns == self.columns:
            return
        self.columns = columns
        for i, panel in enumerate(self.panels):
            self.grid.addWidget(panel, *divmod(i, columns))
        self.grid.setColumnStretch(0, 1)
        self.grid.setColumnStretch(1, columns - 1)

    def eventFilter(self, _watched, event) -> bool:
        if event.type() == QEvent.Type.Resize:
            self.arrange(1 if event.size().width() < self.NARROW else 2)
        return False


class _AppTable(QTableWidget):
    """The app list. In a narrow window the names stay longest."""

    NARROW = 380
    NAMES_ONLY = 270

    def resizeEvent(self, event) -> None:
        width = self.viewport().width()
        self.setColumnHidden(2, width < self.NARROW)
        for col in (3, 4):  # Protection and Risk
            self.setColumnHidden(col, width < self.NAMES_ONLY)
        super().resizeEvent(event)


class _PermissionTree(QTreeWidget):
    """The permissions. Their notes get a third of the room, or none in a narrow window; what is cut
    short is whole in its tooltip."""

    NARROW = 560

    def resizeEvent(self, event) -> None:
        width = self.viewport().width()
        self.setColumnHidden(3, width < self.NARROW)
        self.header().resizeSection(3, width // 3)
        super().resizeEvent(event)


def clear_layout(layout) -> None:
    while layout.count():
        child = layout.takeAt(0)
        if child.widget():
            child.widget().hide()  # it goes away a little later, and would show through what comes next
            child.widget().deleteLater()


def _gap_places(app: DesktopApp) -> str:
    """Where a wrapped app's unsandboxed instances came from, without repeats."""
    return ", ".join(dict.fromkeys(g.started_by for g in app.outside_sandbox))


class ApplicationsPage(QWidget):
    """Master-detail application security, privilege, and network workbench."""

    refreshRequested = Signal()
    reviewRequested = Signal()
    cardRequested = Signal(str)  # a card on the Review page, by its key
    problemRequested = Signal(int)  # what can be done about a change that something went wrong after, by its ID

    def __init__(self, queue: ChangeQueue, db: HistoryDB | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.queue = queue
        self.db = db or queue.db
        self._apps: list[DesktopApp] = []
        self._filtered_apps: list[DesktopApp] = []
        self._profiles_by_file: dict[str, AppArmorProfile] = {}
        self._aa_available = True
        self._aa_holds = True  # its profiles are loaded, too
        self._ufw_state = UfwState()
        self._firewall = FirewallView()
        self._risks: dict[str, tuple[Risk, InboundReport]] = {}
        self._net_shown: dict[str, tuple] = {}  # by app: what the list and its page show of its network use
        self._current_app: DesktopApp | None = None
        self._sort_col: int = 0
        self._sort_desc: bool = False
        self._current_bwrap: BwrapProfile | None = None
        self._pending_recommendation = ""  # applied to the toggles, used once saved
        self._bwrap_extra_binds: list[BwrapExtraBind] = []
        self._updating_bwrap = False

        root = QHBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)

        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        root.addWidget(splitter)

        # ================= LEFT MASTER MATRIX =================
        left = QWidget(splitter)
        left_l = QVBoxLayout(left)
        left_l.setContentsMargins(0, 0, 6, 0)
        left_l.setSpacing(6)

        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText(tr("Search apps…"))
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._apply_filter)
        left_l.addWidget(self.search_edit)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(6)
        self.filter_cb = QComboBox()
        self.filter_cb.addItem(tr("All Apps"), "all")
        self.filter_cb.addItem(tr("Root or Extra Privileges"), "priv_elevated")
        self.filter_cb.addItem(tr("Uses the Network"), "net")
        self.filter_cb.addItem(tr("Online Now"), "live")
        self.filter_cb.addItem(tr("Uses the Network, Unprotected"), "unconf_net")
        self.filter_cb.addItem(tr("Has AppArmor Profile"), "aa")
        self.filter_cb.addItem(tr("Sandboxed"), "bwrap")
        self.filter_cb.addItem(tr("Runs at Login or in the Background"), "autostart")
        self.filter_cb.addItem(tr("Uses X11 (XWayland)"), "xwayland")
        self.filter_cb.addItem(tr("Records Sound, Camera or Screen"), "records")
        self.filter_cb.addItem(tr("✦ AI Suggestions to Review"), "ai")
        self.filter_cb.addItem(tr("Running Now"), "running")
        self.filter_cb.addItem(tr("Medium or High Risk"), "risk")
        self.filter_cb.addItem(tr("Accepts Incoming Connections"), "inbound")
        self.filter_cb.addItem(tr("Running Outside Its Sandbox"), "outside")
        self.filter_cb.currentIndexChanged.connect(self._apply_filter)
        filter_row.addWidget(self.filter_cb, stretch=1)

        self.app_count_lbl = QLabel(tr("0 apps"))
        filter_row.addWidget(self.app_count_lbl)
        left_l.addLayout(filter_row)

        self.app_table = _AppTable(0, 5, left)
        self.app_table.setHorizontalHeaderLabels(
            [tr("Application"), tr("Priv"), tr("Network"), tr("Protection"), tr("Risk")]
        )
        self.app_table.setColumnHidden(1, True)  # privileges count in Risk, and have a filter
        self.app_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.app_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.app_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.app_table.setAlternatingRowColors(True)
        self.app_table.verticalHeader().setVisible(False)
        self.app_table.setIconSize(QSize(22, 22))
        self.app_table.setShowGrid(False)
        # Elide long names on one line instead of wrapping them into tall rows
        self.app_table.setWordWrap(False)
        thdr = self.app_table.horizontalHeader()
        thdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        thdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        thdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        thdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        # Risk and Protection read first, right after the name
        thdr.moveSection(thdr.visualIndex(4), 1)
        thdr.moveSection(thdr.visualIndex(3), 2)
        for col, tip in (
            (
                2,
                tr(
                    "Online: it has connections now · Yes: it uses the network · Cut off: its sandbox has none · No: "
                    "none seen"
                ),
            ),
            (3, tr("What confines the app: its sandbox, AppArmor, both, or nothing")),
            (4, tr("Low, medium or high risk; hover a row for the reasons")),
        ):
            self.app_table.horizontalHeaderItem(col).setToolTip(tip)
        thdr.setSectionsClickable(True)
        thdr.setSortIndicatorShown(True)
        thdr.setSortIndicator(0, Qt.SortOrder.AscendingOrder)
        thdr.sectionClicked.connect(self._on_header_clicked)
        self.app_table.currentCellChanged.connect(lambda row, *_: self._on_app_selected(row))
        left_l.addWidget(self.app_table, stretch=1)

        # ================= RIGHT WORKBENCH =================
        right = QWidget(splitter)
        right_l = QVBoxLayout(right)
        right_l.setContentsMargins(8, 0, 0, 0)
        right_l.setSpacing(8)

        # Top Identity, Privilege & Network Telemetry Strip
        hdr_panel = PanelBox("")
        hdr = QHBoxLayout()
        hdr.setSpacing(10)
        self.app_icon_lbl = QLabel()
        self.app_icon_lbl.setFixedSize(40, 40)
        hdr.addWidget(self.app_icon_lbl)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title_row = QHBoxLayout()
        title_row.setSpacing(6)

        self.app_name_lbl = QLabel(tr("Select an Application"))
        nf = self.app_name_lbl.font()
        nf.setPointSize(nf.pointSize() + 3)
        nf.setWeight(QFont.Weight.Bold)
        self.app_name_lbl.setFont(nf)
        self.app_name_lbl.setTextFormat(Qt.TextFormat.PlainText)
        title_row.addWidget(self.app_name_lbl)

        self.run_badge = StatusBadge("", "green")
        self.run_badge.setVisible(False)
        title_row.addWidget(self.run_badge)

        self.display_badge = StatusBadge("", "gray")
        self.display_badge.setVisible(False)
        title_row.addWidget(self.display_badge)
        title_row.addStretch(1)
        title_col.addLayout(title_row)

        badge_row = FlowRow()
        self.risk_badge = StatusBadge(tr("Low risk"), "green")
        badge_row.addWidget(self.risk_badge)
        self.prot_badge = StatusBadge("", "gray")
        badge_row.addWidget(self.prot_badge)
        self.priv_badge = StatusBadge("", "amber")
        badge_row.addWidget(self.priv_badge)
        self.net_badge = StatusBadge("", "gray")
        badge_row.addWidget(self.net_badge)
        title_col.addLayout(badge_row)

        self.app_sub_lbl = QLabel("")
        self.app_sub_lbl.setTextFormat(Qt.TextFormat.RichText)
        self.app_sub_lbl.setWordWrap(True)
        self.app_sub_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        title_col.addWidget(self.app_sub_lbl)

        self.why_lbl = QLabel("")
        self.why_lbl.setWordWrap(True)
        self.why_lbl.setStyleSheet("color: palette(placeholder-text);")
        title_col.addWidget(self.why_lbl)
        hdr.addLayout(title_col, stretch=1)

        btn_col = QVBoxLayout()
        btn_col.setSpacing(4)
        self.launch_bwrap_btn = QPushButton(tr("▶ Run Sandboxed"))
        self.launch_bwrap_btn.setStyleSheet("QPushButton { font-weight: bold; padding: 5px 12px; }")
        self.launch_bwrap_btn.clicked.connect(self._launch_sandboxed_now)
        btn_col.addWidget(self.launch_bwrap_btn)

        self.quick_net_btn = QPushButton(tr("⊘ Cut Network"))
        self.quick_net_btn.clicked.connect(self._toggle_quick_network_cut)
        btn_col.addWidget(self.quick_net_btn)

        self.recommended_btn = QPushButton(tr("★ Recommended…"))
        self.recommended_btn.setToolTip(tr("There is a tried sandbox for this app. See what it keeps and loses."))
        self.recommended_btn.clicked.connect(self._show_recommendation)
        btn_col.addWidget(self.recommended_btn)
        btn_col.addStretch(1)
        hdr.addLayout(btn_col)

        hdr_panel.body_layout.addLayout(hdr)
        right_l.addWidget(hdr_panel)

        # Problematic Change Alert Banner
        self.prob_banner = BannerBox("", variant="red")
        self.prob_btn = QPushButton(tr("What Can I Do?"))
        self.prob_btn.clicked.connect(lambda: self._problem and self.problemRequested.emit(self._problem.change.id))
        self.prob_banner.add_action_widget(self.prob_btn)
        self.prob_banner.setVisible(False)
        right_l.addWidget(self.prob_banner)

        # Blocker's copy of the launch command is older than the system launcher (package update)
        self.stale_banner = BannerBox("", variant="amber")
        self.stale_refresh_btn = QPushButton(tr("Update the Sandbox"))
        self.stale_refresh_btn.clicked.connect(self._refresh_stale_launcher)
        self.stale_banner.add_action_widget(self.stale_refresh_btn)
        self.stale_banner.setVisible(False)
        right_l.addWidget(self.stale_banner)

        # Wrapped app running outside its sandbox (started from a terminal, autostart, D-Bus...)
        self.coverage_banner = BannerBox("", variant="red")
        self.coverage_banner.setVisible(False)
        right_l.addWidget(self.coverage_banner)

        # Pending AI suggestion (opt-in MCP inbox): review-only, never applied from here
        self.ai_banner = BannerBox("", variant="blue")
        self.ai_review_btn = QPushButton(tr("Review Suggestion…"))
        self.ai_review_btn.clicked.connect(self._review_ai_suggestion)
        self.ai_banner.add_action_widget(self.ai_review_btn)
        self.ai_banner.setVisible(False)
        right_l.addWidget(self.ai_banner)
        self._active_ai_suggestion = None

        # XWayland Exposure Alert Banner (shown when running app holds an X11 socket on Wayland)
        self.xwayland_banner = BannerBox(variant="amber")
        self.xwayland_banner.set_html(
            tr(
                "<b>It is using X11.</b> Every app on X11 can read what the others show and what you type in them. "
                "Most apps work without it."
            )
        )
        self.force_wayland_btn = QPushButton(tr("Switch to Wayland"))
        self.force_wayland_btn.setToolTip(tr("Saves a sandbox without X11, and tells the app's toolkit to use Wayland"))
        self.force_wayland_btn.clicked.connect(self._force_wayland_bwrap)
        self.xwayland_banner.add_action_widget(self.force_wayland_btn)
        self.xwayland_banner.setVisible(False)
        right_l.addWidget(self.xwayland_banner)
        self._problem: problems.Problem | None = None

        # Enforcement & Inspection Tabs
        self.detail_tabs = QTabWidget()
        right_l.addWidget(self.detail_tabs, stretch=1)

        self._build_permissions_tab()
        self._build_bwrap_tab()
        self._build_apparmor_tab()
        self._build_privilege_tab()
        self._build_ufw_tab()

        self._splitter, self._list_side = splitter, left
        self._half = False
        left.setMinimumWidth(300)  # keeps app names readable next to the other columns
        splitter.addWidget(left)
        splitter.addWidget(right)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 2)
        splitter.setSizes([420, 780])

    def resizeEvent(self, event) -> None:
        """On half a screen the list keeps only the names, so an app's permissions have room."""
        half = event.size().width() < 760
        if half != self._half:
            self._half = half
            self._list_side.setMinimumWidth(150 if half else 300)
            QTimer.singleShot(0, lambda: self._splitter.setSizes([190, 440] if half else [420, 780]))
        super().resizeEvent(event)

    # ------------------------------------------------------------------
    # Tab 1: Bubblewrap Container Workbench (2-Column Grid)
    # ------------------------------------------------------------------
    def _build_permissions_tab(self) -> None:
        """One read-only list of what the app can reach and which layer enforces each limit."""
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(8)
        self.perm_summary_lbl = QLabel("")
        self.perm_summary_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.perm_summary_lbl.setWordWrap(True)
        lay.addWidget(self.perm_summary_lbl)
        self.perm_policy_lbl = QLabel("")
        self.perm_policy_lbl.setTextFormat(Qt.TextFormat.RichText)
        self.perm_policy_lbl.setWordWrap(True)
        self.perm_policy_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.perm_policy_lbl.setStyleSheet("color: palette(placeholder-text);")
        lay.addWidget(self.perm_policy_lbl)
        self.perm_updated_lbl = QLabel("")
        self.perm_updated_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.perm_updated_lbl.setWordWrap(True)
        self.perm_updated_lbl.setStyleSheet("color: palette(placeholder-text);")
        lay.addWidget(self.perm_updated_lbl)
        self.perm_launch_banner = BannerBox("", variant="amber")
        self.perm_always_btn = QPushButton(tr("Always Use This Sandbox"))
        self.perm_always_btn.setToolTip(tr("From the menu and at login. You can turn it off again in the Sandbox tab."))
        self.perm_always_btn.clicked.connect(lambda: self._apply_permission_edits(always=True))
        self.perm_launch_banner.add_action_widget(self.perm_always_btn)
        lay.insertWidget(1, self.perm_launch_banner)
        self.perm_kernel_banner = BannerBox("", variant="amber")
        self.perm_kernel_btn = QPushButton(tr("Review Kernel Rules"))
        self.perm_kernel_btn.clicked.connect(self._stage_policy_kernel_rules)
        self.perm_kernel_banner.add_action_widget(self.perm_kernel_btn)
        self.perm_kernel_banner.setVisible(False)
        lay.addWidget(self.perm_kernel_banner)
        self.perm_tree = _PermissionTree()
        self.perm_tree.setHeaderLabels([tr("Permission"), tr("Access"), tr("Enforced by"), tr("Notes")])
        self.perm_tree.setRootIsDecorated(False)
        self.perm_tree.setIndentation(14)
        self.perm_tree.setSelectionMode(QTreeWidget.SelectionMode.NoSelection)
        self.perm_tree.setAccessibleName(tr("Permissions of the selected app"))
        self.perm_tree.setStyleSheet("QTreeWidget::item { padding: 3px 2px; }")
        phdr = self.perm_tree.header()
        phdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in (1, 2):
            phdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        phdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        phdr.setStretchLastSection(False)
        self.perm_tree.headerItem().setToolTip(
            2,
            tr(
                "Sandbox: for every start that goes through it.\n"
                "Kernel: AppArmor deny rules Blocker manages (held in Enforce and Complain mode); "
                "a profile's own rules may restrict more.\nNothing: no layer limits it."
            ),
        )
        lay.addWidget(self.perm_tree, stretch=1)
        foot = QHBoxLayout()
        self.perm_hint_lbl = QLabel("")
        self.perm_hint_lbl.setWordWrap(True)
        self.perm_hint_lbl.setStyleSheet("color: palette(placeholder-text);")
        foot.addWidget(self.perm_hint_lbl, stretch=1)
        self.perm_revert_btn = QPushButton(tr("Reset"))
        self.perm_revert_btn.clicked.connect(lambda: self._refresh_permissions(self._current_app))
        self.perm_apply_btn = QPushButton(tr("Apply Changes"))
        self.perm_apply_btn.setStyleSheet("QPushButton { font-weight: bold; padding: 5px 12px; }")
        self.perm_apply_btn.clicked.connect(self._apply_permission_edits)
        self.perm_selinux_cb = QCheckBox(tr("SELinux only logs"))
        self.perm_selinux_cb.setToolTip(
            tr(
                "Write what this app's kernel limits would block to the log instead of blocking it, to try them "
                "out. (SELinux doesn't log access to SSH keys.)"
            )
        )
        self.perm_selinux_cb.clicked.connect(self._stage_selinux_mode)
        self.perm_selinux_cb.setVisible(False)
        foot.addWidget(self.perm_selinux_cb)
        for btn in (self.perm_revert_btn, self.perm_apply_btn):
            btn.setEnabled(False)
            foot.addWidget(btn)
        lay.addLayout(foot)
        self._perm_pending: dict = {}
        self._perm_choices: dict = {}
        self._perm_original: dict = {}
        self._perm_aa = None
        self._perm_kernel_ov = None
        self.detail_tabs.addTab(tab, tr("Permissions"))

    def _refresh_permissions(self, app: DesktopApp) -> None:
        from blocker.permission_edit import choices_for, current_index, held_by_home, kernel_capable, kernel_holds
        from blocker.permissions import (
            GROUPS,
            KERNEL,
            LAUNCH_WRAPPED,
            enforced_label,
            launch_mode,
            launch_summary,
            permission_rows,
        )
        from blocker.suggestion_apply import target_profile

        launch = launch_mode(wrapped=app.is_bwrap_overridden, saved=app.has_saved_bwrap)
        names = app.matched_apparmor if self._aa_available else []
        aa = target_profile([self._profiles_by_file[f] for f in names if f in self._profiles_by_file], app)
        bw = recommend.proposed(app)[0]
        rows = permission_rows(bw, launch, aa, app)
        kernel = kernel_capable(aa)
        ov = aa.managed_overrides if kernel and aa is not None else None
        self._perm_aa = aa if kernel else None
        limited = aa is not None and aa is app.selinux and bool(aa.limits)
        self.perm_selinux_cb.setVisible(limited)
        self.perm_selinux_cb.setChecked(limited and aa.log_only)
        locks = self._refresh_policy_info(app, ov, aa)
        self._perm_pending.clear()
        self._perm_choices.clear()
        self._perm_original.clear()
        self.perm_apply_btn.setEnabled(False)
        self.perm_revert_btn.setEnabled(False)
        summary = launch_summary(app.name, launch, aa, len(app.outside_sandbox))
        wrapped, root = launch == LAUNCH_WRAPPED, app.priv_report.tier == PrivilegeTier.ROOT
        self.perm_summary_lbl.setVisible(wrapped)
        self.perm_summary_lbl.setText(summary)
        updated = app_updates.in_words(app.app_id, sandboxed=wrapped or app.has_saved_bwrap)
        self.perm_updated_lbl.setText(updated)
        self.perm_updated_lbl.setVisible(bool(updated))
        self.perm_launch_banner.setVisible(not wrapped)
        self.perm_launch_banner.set_text(summary)
        self.perm_always_btn.setVisible(not root)
        self.perm_hint_lbl.setText(
            tr("Changes are saved in this app's sandbox and count from its next start")
            + (tr("; kernel changes open the review and ask for your password.") if kernel else ".")
        )
        self.perm_tree.clear()
        bold = QFont()
        bold.setWeight(QFont.Weight.DemiBold)
        for group in GROUPS:
            group_rows = [r for r in rows if r.group == group]
            if not group_rows:
                continue
            head = QTreeWidgetItem([tr(group)])
            head.setFont(0, bold)
            self.perm_tree.addTopLevelItem(head)
            head.setFirstColumnSpanned(True)
            for r in group_rows:
                note = tr(r.note) if r.note else ""
                item = QTreeWidgetItem([tr(r.label), tr(r.access), enforced_label(r), note])
                item.setToolTip(0, f"{tr(r.label)}: {note}" if note else tr(r.label))
                if r.restricted:
                    item.setForeground(1, qcolor_for_variant("green"))
                    item.setForeground(2, qcolor_for_variant("green" if KERNEL in r.enforced_by else "purple"))
                else:
                    item.setForeground(2, qcolor_for_variant("gray"))
                if r.note:
                    item.setToolTip(3, note)
                if limited and aa.found is not None and r.key in aa.found.tried:
                    item.setForeground(3, qcolor_for_variant("amber"))
                head.addChild(item)
                kernel_row = kernel_holds(aa, r.key)
                choices = choices_for(r.key, kernel_row)
                if held_by_home(r.key, bw, kernel_row):
                    choices = []
                    item.setText(1, tr("Hidden"))  # in the sandbox, which the other rows show too
                if r.key in locks:
                    item.setToolTip(1, tr("Locked by {file}").format(file=locks[r.key]))
                    item.setText(3, (note + " " if note else "") + tr("Locked by your administrator's policy"))
                elif choices:
                    self._add_permission_combo(item, r, choices, current_index(choices, bw, ov))
        self.perm_tree.expandAll()

    def _refresh_policy_info(self, app: DesktopApp, ov, aa) -> dict[str, str]:
        """Show which policy files shape this app and any kernel rules they still need; return locks."""
        from blocker import policy
        from blocker.permission_edit import kernel_wanted

        self.perm_kernel_banner.setVisible(False)
        self._perm_kernel_ov = None
        if not policy_render.policy_enabled():
            self.perm_policy_lbl.setVisible(False)
            return {}
        self.perm_policy_lbl.setVisible(True)
        try:
            res = policy_render.resolve(app.app_id, app.binary_name)
        except (policy.PolicyError, OSError) as exc:
            self.perm_policy_lbl.setText(tr("Policy files could not be read: {exc}").format(exc=escape(str(exc))))
            return {}
        parts = []
        if res.files:
            names = ", ".join(Path(f).name for f in res.files)
            parts.append(
                f"Policy: {escape(names)}. <code>blockerctl cat-policy {escape(app.app_id)}</code> "
                "shows where each value comes from."
            )
        home = str(Path.home())
        parts += [f"⚠ {escape(w.replace(home, '~'))}" for w in res.warnings]
        self.perm_policy_lbl.setText("<br>".join(parts))
        self.perm_policy_lbl.setVisible(bool(parts))
        if ov is not None:
            wanted = kernel_wanted(aa, res, ov)
            if wanted != ov:
                self._perm_kernel_ov = wanted
                self.perm_kernel_banner.set_text(
                    tr(
                        "This app's policy asks the kernel to hold deny rules it doesn't have yet. "
                        "Review them to apply (asks for your password)."
                    )
                )
                self.perm_kernel_banner.setVisible(True)
        return policy_render.locked_rows(res)

    def _stage_selinux_mode(self, log_only: bool) -> None:
        from blocker.backends.selinux import confine_action

        app = self._current_app
        if app is None or app.selinux is None or not app.selinux.limits:
            return
        self.perm_selinux_cb.setChecked(app.selinux.log_only)  # until it is applied
        self.queue.stage(confine_action(app.selinux, app.selinux.limits, log_only=log_only))
        self.reviewRequested.emit()

    def _stage_policy_kernel_rules(self) -> None:
        from blocker.permission_edit import local_override_actions

        app, aa, wanted = self._current_app, self._perm_aa, self._perm_kernel_ov
        if app is None or aa is None or wanted is None:
            return
        try:
            actions = run_off_gui_thread(local_override_actions, aa, wanted, f"(policy for {app.name})")
        except ValueError as exc:
            QMessageBox.warning(self, tr("Kernel Change Not Added"), str(exc))
            return
        for act in actions:
            self.queue.stage(act)
        if actions:
            self.reviewRequested.emit()

    def _add_permission_combo(self, item: QTreeWidgetItem, row, choices: list, idx: int) -> None:
        combo = QComboBox()
        combo.setAccessibleName(tr("{label} access").format(label=row.label))
        if idx < 0:  # set some other way (e.g. an unfiltered bus): keep it until a choice is picked
            combo.addItem(tr("{access} (set elsewhere)").format(access=row.access), -1)
        for i, c in enumerate(choices):
            combo.addItem(c.label, i)
        combo.setCurrentIndex(0 if idx < 0 else idx)
        self._perm_choices[row.key] = choices
        self._perm_original[row.key] = idx
        combo.currentIndexChanged.connect(lambda _i, key=row.key, cb=combo: self._on_permission_choice(key, cb))
        item.setText(1, "")
        self.perm_tree.setItemWidget(item, 1, combo)

    def _on_permission_choice(self, key: str, combo: QComboBox) -> None:
        picked = combo.currentData()
        if picked is None or picked < 0 or picked == self._perm_original.get(key):
            self._perm_pending.pop(key, None)
        else:
            self._perm_pending[key] = self._perm_choices[key][picked]
        dirty = bool(self._perm_pending)
        self.perm_apply_btn.setEnabled(dirty)
        self.perm_revert_btn.setEnabled(dirty)

    def _apply_permission_edits(self, *, always: bool = False) -> None:
        """Save what was picked. `always`: and make this sandbox the app's normal way to start."""
        from blocker.backends.bwrap import lint_bwrap_profile
        from blocker.permission_edit import apply_choices, local_override_actions

        app = self._current_app
        if app is None or not (self._perm_pending or always):
            return
        bw_old, rec = recommend.proposed(app)
        aa = self._perm_aa
        ov_old = aa.managed_overrides if aa is not None else None
        new_bw, new_ov = apply_choices(bw_old, ov_old, list(self._perm_pending.values()))

        before = {m for sev, m in lint_bwrap_profile(bw_old) if sev == "danger"}
        weaker = [m for sev, m in lint_bwrap_profile(new_bw) if sev == "danger" and m not in before]
        if weaker:
            ans = QMessageBox.question(
                self,
                tr("This Weakens the Sandbox"),
                "\n".join(["These changes weaken the sandbox:", *(f"• {m}" for m in weaker), "", "Apply anyway?"]),
            )
            if ans != QMessageBox.StandardButton.Yes:
                return

        aa_actions = []
        if aa is not None and new_ov is not None and new_ov != ov_old:
            try:
                aa_actions = run_off_gui_thread(local_override_actions, aa, new_ov, f"(permissions for {app.name})")
            except ValueError as exc:
                QMessageBox.warning(self, tr("Kernel Change Not Added"), str(exc))
                return

        if new_bw != bw_old or always or not app.has_saved_bwrap:
            if rec is not None:
                recommend.extend(app, rec.preset, strict=False)
            if always:
                self._offer_settings_copy(new_bw)
            save_bwrap_profile(new_bw, title=f"Changed permissions of {app.name}")
            app.has_saved_bwrap = True
            if app.is_bwrap_overridden or always:
                install_desktop_override(app, new_bw, record_history=always and not app.is_bwrap_overridden)
                app.is_bwrap_overridden = True
        self._record_kernel_picks(app, new_bw)
        self._warn_overridden_choices(app, new_bw)
        for act in aa_actions:
            self.queue.stage(act)
        self._perm_pending.clear()
        self.refreshRequested.emit()
        notice(
            self,
            tr("Saved. {name} always starts in its sandbox").format(name=app.name)
            if app.is_bwrap_overridden
            else tr("Saved for Run Sandboxed. From the menu, {name} still starts without it").format(name=app.name),
        )
        if aa_actions:
            self.reviewRequested.emit()  # kernel rules apply only after review and Polkit

    def _warn_overridden_choices(self, app: DesktopApp, wanted: BwrapProfile) -> None:
        """Say so when a policy file keeps a picked value from taking effect on this machine."""

        if not policy_render.policy_enabled():
            return
        want = policy_render.policy_from_bwrap(wanted)
        got = policy_render.policy_from_bwrap(load_bwrap_profile(app))
        keys = sorted(k for k, v in want.items() if got.get(k) != v)
        if keys:
            QMessageBox.information(
                self,
                tr("Some Changes Don't Apply Here"),
                tr("A policy file sets these on this machine, so your choice is saved but not used:\n")
                + "\n".join(f"• {k}" for k in keys)
                + tr("\n\nblockerctl cat-policy {app_id} shows which file sets each one.").format(app_id=app.app_id),
            )

    def _record_kernel_picks(self, app: DesktopApp, new_bw: BwrapProfile) -> None:
        """Write the kernel side of each picked choice into the app's policy (enforce: [launcher, kernel])."""
        from blocker import policy

        if not policy_render.policy_enabled() or self._perm_aa is None:
            return
        picks = {}
        for row_key, choice in self._perm_pending.items():
            key = policy_render.ROW_TO_POLICY.get(row_key)
            if key and choice.kernel:
                picks[key] = any(v is True or v == "deny" for _f, v in choice.kernel)
        try:
            policy_render.record_kernel_choices(app.app_id, picks, policy_render.policy_from_bwrap(new_bw))
        except (policy.PolicyError, OSError) as exc:
            QMessageBox.warning(
                self,
                tr("Policy Not Updated"),
                tr("The kernel choices were not recorded in the policy: {exc}").format(exc=exc),
            )

    def _build_bwrap_tab(self) -> None:
        tab = QWidget()
        outer = QVBoxLayout(tab)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea(tab)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        outer.addWidget(scroll)

        body = QWidget(scroll)
        vbox = QVBoxLayout(body)
        vbox.setContentsMargins(6, 6, 10, 12)
        vbox.setSpacing(10)
        scroll.setWidget(body)

        ctrl_panel = PanelBox(
            tr("How It Starts"),
        )
        ctrl_row = QHBoxLayout()
        ctrl_row.setSpacing(10)
        self.ck_desktop_override = QCheckBox(tr("Always start it in this sandbox, from the menu and at login"))
        self.ck_desktop_override.setToolTip(
            tr(
                "Gives it a menu entry of your own that goes through Blocker. Right-click it to start the app "
                "without the sandbox once."
            )
        )
        self.ck_desktop_override.toggled.connect(self._on_desktop_override_toggled)
        ctrl_row.addWidget(self.ck_desktop_override)
        ctrl_row.addStretch(1)

        ctrl_panel.body_layout.addLayout(ctrl_row)

        preset_row = QHBoxLayout()
        preset_row.setSpacing(8)
        preset_row.addWidget(QLabel(tr("Start from:")))
        self.bw_preset_cb = QComboBox()
        for pid, plabel, pdesc in bwrap_presets():
            self.bw_preset_cb.addItem(plabel, pid)
            self.bw_preset_cb.setItemData(self.bw_preset_cb.count() - 1, pdesc, Qt.ItemDataRole.ToolTipRole)
        self.bw_preset_cb.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.bw_preset_cb.setMinimumContentsLength(16)
        self.bw_preset_cb.setMaximumWidth(280)
        self.bw_preset_cb.currentIndexChanged.connect(self._update_preset_hint)
        preset_row.addWidget(self.bw_preset_cb)

        apply_preset_btn = QPushButton(tr("Fill In"))
        apply_preset_btn.setToolTip(tr("Fills in the settings below. Nothing changes until you press Save."))
        apply_preset_btn.clicked.connect(self._apply_selected_bwrap_preset)
        preset_row.addWidget(apply_preset_btn)
        preset_row.addStretch(1)

        save_btn = QPushButton(tr("Save"))
        save_btn.setStyleSheet("QPushButton { font-weight: bold; padding: 5px 12px; }")
        save_btn.clicked.connect(self._save_current_bwrap)
        preset_row.addWidget(save_btn)

        reset_btn = QPushButton(tr("Reset"))
        reset_btn.clicked.connect(self._reset_current_bwrap)
        preset_row.addWidget(reset_btn)

        self.bw_preset_hint = QLabel("")
        self.bw_preset_hint.setStyleSheet("color: palette(placeholder-text);")
        self.bw_preset_hint.setWordWrap(True)
        self._update_preset_hint()
        ctrl_panel.body_layout.addLayout(preset_row)
        ctrl_panel.body_layout.addWidget(self.bw_preset_hint)
        vbox.addWidget(ctrl_panel)

        grid = QGridLayout()
        grid.setSpacing(10)
        panels: list[PanelBox] = []

        ns_panel = PanelBox(tr("Isolation"), tr("What it sees of the rest of the system"))
        self.bw_net = CheckItem(
            tr("Network"),
            tr("Off: no network at all (--unshare-net)"),
            on_change=self._on_bwrap_changed,
        )
        self.bw_user = CheckItem(
            tr("Drop groups and capabilities"),
            tr("wheel, storage, i2c and the like count for nothing in it (--unshare-user)"),
            on_change=self._on_bwrap_changed,
        )
        self.bw_pid = CheckItem(
            tr("Hide other processes"),
            tr("It sees only its own (--unshare-pid)"),
            on_change=self._on_bwrap_changed,
        )
        self.bw_ipc = CheckItem(
            tr("Separate shared memory"),
            tr("Not the one other programs use (--unshare-ipc)"),
            on_change=self._on_bwrap_changed,
        )
        self.bw_clearenv = CheckItem(
            tr("Clean environment"),
            tr("No tokens or other variables from your session, only display and language (--clearenv)"),
            on_change=self._on_bwrap_changed,
        )
        self.bw_opt_ro = CheckItem(
            tr("Show /opt"),
            tr("Read-only. Apps installed there need it, such as Brave and Discord."),
            on_change=self._on_bwrap_changed,
        )
        self.bw_pasta = CheckItem(
            tr("Only the internet"),
            tr("Hides services on this computer. Needs pasta (package passt)."),
            on_change=self._on_bwrap_changed,
        )
        for w in (
            self.bw_net,
            self.bw_pasta,
            self.bw_user,
            self.bw_pid,
            self.bw_ipc,
            self.bw_clearenv,
            self.bw_opt_ro,
        ):
            ns_panel.body_layout.addWidget(w)
        ns_panel.body_layout.addStretch(1)
        panels.append(ns_panel)

        sock_panel = PanelBox(tr("Session and Devices"), tr("What it may use of your desktop"))
        self.bw_wayland = CheckItem(tr("Wayland"), tr("Its windows"), on_change=self._on_bwrap_changed)
        self.bw_x11 = CheckItem(
            tr("X11 (XWayland)"),
            tr("Lets it read other X11 apps. Leave it off if the app works on Wayland."),
            on_change=self._on_bwrap_changed,
        )
        self.bw_audio = CheckItem(
            tr("Sound and microphone"),
            tr("PipeWire, PulseAudio and /dev/snd. Playing and recording can't be told apart here."),
            on_change=self._on_bwrap_changed,
        )
        self.bw_dbus_session = CheckItem(
            tr("Session bus, filtered"),
            tr("Portals, tray and notifications, through xdg-dbus-proxy"),
            on_change=self._on_bwrap_changed,
        )
        self.bw_dbus_system = CheckItem(
            tr("System bus"), "/run/dbus/system_bus_socket", on_change=self._on_bwrap_changed
        )
        self.bw_gpu = CheckItem(
            tr("Graphics card"),
            tr("3D and video decoding (/dev/dri, /dev/nvidia*)"),
            on_change=self._on_bwrap_changed,
        )
        self.bw_camera = CheckItem(tr("Cameras"), tr("/dev/video*"), on_change=self._on_bwrap_changed)
        self.bw_usb = CheckItem(tr("USB devices"), tr("/dev/bus/usb"), on_change=self._on_bwrap_changed)
        for w in (
            self.bw_wayland,
            self.bw_x11,
            self.bw_audio,
            self.bw_dbus_session,
            self.bw_dbus_system,
            self.bw_gpu,
            self.bw_camera,
            self.bw_usb,
        ):
            sock_panel.body_layout.addWidget(w)
        sock_panel.body_layout.addStretch(1)
        panels.append(sock_panel)

        home_panel = PanelBox(tr("Files"), tr("Themes and fonts are always readable"))
        hm_row = QHBoxLayout()
        hm_row.addWidget(QLabel(tr("Home folder:")))
        self.bw_home_cb = QComboBox()
        self.bw_home_cb.addItem(tr("One of its own (~/.local/share/blocker/homes/)"), "sandbox")
        self.bw_home_cb.addItem(tr("One of its own, gone when it closes"), "tmpfs")
        self.bw_home_cb.addItem(tr("Yours, read-only"), "real_ro")
        self.bw_home_cb.addItem(tr("Yours"), "real_rw")
        self.bw_home_cb.currentIndexChanged.connect(self._on_bwrap_changed)
        self.bw_home_cb.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.bw_home_cb.setMinimumContentsLength(14)
        hm_row.addWidget(self.bw_home_cb, stretch=1)
        home_panel.body_layout.addLayout(hm_row)

        self.bw_implication_lbl = QLabel("")
        self.bw_implication_lbl.setWordWrap(True)
        imp_f = self.bw_implication_lbl.font()
        imp_f.setPointSize(max(8, imp_f.pointSize() - 1))
        self.bw_implication_lbl.setFont(imp_f)
        self.bw_implication_lbl.setStyleSheet("color: palette(placeholder-text); padding: 2px 0;")
        home_panel.body_layout.addWidget(self.bw_implication_lbl)

        self.bw_hide_secrets = CheckItem(
            tr("Hide SSH, GPG and cloud keys"),
            tr("~/.ssh, ~/.gnupg, ~/.aws and ~/.kube look empty to it"),
            on_change=self._on_bwrap_changed,
        )
        home_panel.body_layout.addWidget(self.bw_hide_secrets)

        xdg_grid = QGridLayout()
        xdg_grid.setSpacing(6)
        self.bw_xdg_combos: dict[str, QComboBox] = {}
        for idx, folder in enumerate(("Downloads", "Documents", "Pictures", "Music", "Videos", "Desktop")):
            cb = QComboBox()
            cb.addItem(tr("Hidden"), "none")
            cb.addItem(tr("Read-Only"), "ro")
            cb.addItem(tr("Read/Write"), "rw")
            cb.currentIndexChanged.connect(self._on_bwrap_changed)
            self.bw_xdg_combos[folder] = cb
            r, c = divmod(idx, 2)
            xdg_grid.addWidget(QLabel(f"~/{folder}:"), r, c * 2)
            xdg_grid.addWidget(cb, r, c * 2 + 1)
        home_panel.body_layout.addLayout(xdg_grid)
        home_panel.body_layout.addStretch(1)
        panels.append(home_panel)

        eb_panel = PanelBox(tr("Extra Folders"), tr("Other places it may use"))
        eb_row = QHBoxLayout()
        self.eb_path_edit = QLineEdit()
        self.eb_path_edit.setPlaceholderText("/path/to/folder")
        eb_row.addWidget(self.eb_path_edit, stretch=1)
        browse_btn = QPushButton("…")
        browse_btn.setFixedWidth(30)
        browse_btn.clicked.connect(self._browse_bwrap_folder)
        eb_row.addWidget(browse_btn)
        eb_panel.body_layout.addLayout(eb_row)
        eb_row = QHBoxLayout()
        self.eb_mode_cb = QComboBox()
        self.eb_mode_cb.addItem(tr("Read-only"), "ro")
        self.eb_mode_cb.addItem(tr("Read and write"), "rw")
        self.eb_mode_cb.addItem(tr("Looks empty"), "tmpfs")
        eb_row.addWidget(self.eb_mode_cb)
        add_eb_btn = QPushButton(tr("+ Add"))
        add_eb_btn.clicked.connect(self._add_bwrap_bind)
        eb_row.addWidget(add_eb_btn)
        rm_eb_btn = QPushButton(tr("Remove"))
        rm_eb_btn.clicked.connect(self._remove_bwrap_bind)
        eb_row.addStretch(1)
        eb_row.addWidget(rm_eb_btn)
        eb_panel.body_layout.addLayout(eb_row)

        self.eb_list = QListWidget()
        self.eb_list.setMaximumHeight(90)
        eb_panel.body_layout.addWidget(self.eb_list)

        talk_lbl = QLabel(tr("Other programs it may talk to over the session bus, by name, separated by commas:"))
        talk_lbl.setWordWrap(True)
        eb_panel.body_layout.addWidget(talk_lbl)
        self.bw_dbus_talk_edit = QLineEdit()
        self.bw_dbus_talk_edit.setPlaceholderText("org.freedesktop.portal.*, org.kde.kwalletd6")
        self.bw_dbus_talk_edit.setAccessibleName(tr("Session bus names this app may talk to"))
        self.bw_dbus_talk_edit.editingFinished.connect(self._on_bwrap_changed)
        eb_panel.body_layout.addWidget(self.bw_dbus_talk_edit)
        panels.append(eb_panel)

        vbox.addLayout(grid)
        self._sandbox_columns = _Columns(scroll, grid, panels)

        cmd_panel = PanelBox(tr("The Command Behind It"))
        self.bwrap_cmd_view = QPlainTextEdit()
        self.bwrap_cmd_view.setReadOnly(True)
        mono = QFont("JetBrains Mono")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        mono.setPointSize(9)
        self.bwrap_cmd_view.setFont(mono)
        self.bwrap_cmd_view.setMaximumHeight(125)
        cmd_panel.body_layout.addWidget(self.bwrap_cmd_view)
        verify_row = QHBoxLayout()
        verify_row.addStretch(1)
        self.verify_bwrap_btn = QPushButton(tr("✓ Test This Sandbox"))
        self.verify_bwrap_btn.setToolTip(
            tr(
                "Starts a small program in this sandbox that tries to get at what it shouldn't, and tells you which "
                "limits hold"
            )
        )
        self.verify_bwrap_btn.clicked.connect(self._verify_sandbox)
        verify_row.addWidget(self.verify_bwrap_btn)
        cmd_panel.body_layout.addLayout(verify_row)
        vbox.addWidget(cmd_panel)

        self.detail_tabs.addTab(tab, tr("Sandbox"))

    # ------------------------------------------------------------------
    # Tab 2: AppArmor Policy Tab
    # ------------------------------------------------------------------
    def _build_apparmor_tab(self) -> None:
        tab = QWidget()
        vbox = QVBoxLayout(tab)
        vbox.setContentsMargins(6, 6, 6, 6)
        vbox.setSpacing(6)

        self.aa_selector_bar = QWidget()
        sb_l = QHBoxLayout(self.aa_selector_bar)
        sb_l.setContentsMargins(4, 0, 4, 0)
        sb_l.setSpacing(8)
        sb_l.addWidget(QLabel(tr("<b>Profile:</b>")))
        self.aa_profile_cb = QComboBox()
        self.aa_profile_cb.currentIndexChanged.connect(self._on_aa_profile_combo_changed)
        sb_l.addWidget(self.aa_profile_cb, stretch=1)

        self.aa_open_cloner_btn = QPushButton(tr("New Profile from a Similar App…"))
        self.aa_open_cloner_btn.setToolTip(
            tr("Adapt the profile of an app like this one, or start from Blocker's template")
        )
        self.aa_open_cloner_btn.clicked.connect(self._show_aa_generator_view)
        sb_l.addWidget(self.aa_open_cloner_btn)
        vbox.addWidget(self.aa_selector_bar)

        self.aa_stack = QStackedWidget()
        vbox.addWidget(self.aa_stack, stretch=1)

        empty_page = QWidget()
        ep_l = QVBoxLayout(empty_page)
        ep_l.setContentsMargins(8, 6, 8, 8)
        ep_l.setSpacing(8)

        self.aa_gen_banner = BannerBox("", variant="blue")
        ep_l.addWidget(self.aa_gen_banner)

        gen_panel = PanelBox(
            tr("Make a Profile"),
            tr("Adapt the one of a similar app, or start from Blocker's template"),
        )
        src_row = QHBoxLayout()
        src_row.setSpacing(8)
        src_row.addWidget(QLabel(tr("<b>Start from:</b>")))
        self.aa_gen_source_cb = QComboBox()
        self.aa_gen_source_cb.currentIndexChanged.connect(self._refresh_aa_gen_preview)
        src_row.addWidget(self.aa_gen_source_cb, stretch=1)
        gen_panel.body_layout.addLayout(src_row)

        self.aa_gen_preview = QPlainTextEdit()
        mono = QFont("JetBrains Mono")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        mono.setPointSize(9)
        self.aa_gen_preview.setFont(mono)
        self.aa_gen_preview.setMinimumHeight(250)
        gen_panel.body_layout.addWidget(self.aa_gen_preview, stretch=1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.aa_back_to_editor_btn = QPushButton(tr("← Back to Its Profile"))
        self.aa_back_to_editor_btn.clicked.connect(lambda: self.aa_stack.setCurrentIndex(1))
        self.aa_back_to_editor_btn.setVisible(False)
        btn_row.addWidget(self.aa_back_to_editor_btn)

        self.aa_gen_hint_lbl = QLabel(
            tr(
                "It starts in <b>Complain</b> mode, which only logs. After 7 quiet days Blocker offers to let it "
                "block. You can edit the rules above."
            )
        )
        self.aa_gen_hint_lbl.setStyleSheet("color: palette(placeholder-text);")
        self.aa_gen_hint_lbl.setWordWrap(True)
        btn_row.addWidget(self.aa_gen_hint_lbl, stretch=1)

        gen_btn = QPushButton(tr("Check && Add in Complain Mode…"))
        gen_btn.setStyleSheet("QPushButton { font-weight: bold; padding: 6px 14px; }")
        gen_btn.clicked.connect(self._generate_apparmor_profile_for_current_app)
        btn_row.addWidget(gen_btn)
        gen_panel.body_layout.addLayout(btn_row)

        ep_l.addWidget(gen_panel, stretch=1)
        self.aa_stack.addWidget(empty_page)

        self.aa_editor = AppArmorProfileEditor(queue=self.queue, parent=self.aa_stack)
        self.aa_editor.reviewRequested.connect(self.reviewRequested.emit)
        self.aa_stack.addWidget(self.aa_editor)

        self._aa_tab_index = self.detail_tabs.addTab(tab, tr("AppArmor"))

    # ------------------------------------------------------------------
    # Tab 3: Privilege, Account & Group Access Inspector
    # ------------------------------------------------------------------
    def _build_privilege_tab(self) -> None:
        outer = QWidget()
        outer_l = QVBoxLayout(outer)
        outer_l.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea(outer)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        outer_l.addWidget(scroll)

        tab = QWidget(scroll)
        vbox = QVBoxLayout(tab)
        vbox.setContentsMargins(8, 8, 8, 8)
        vbox.setSpacing(10)
        scroll.setWidget(tab)

        top_panel = PanelBox(
            tr("What It Runs As"),
            tr("Extra privileges count towards its risk"),
        )
        self.runs_as_lbl = QLabel("")
        self.runs_as_lbl.setWordWrap(True)
        self.runs_as_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        top_panel.body_layout.addWidget(self.runs_as_lbl)
        vbox.addWidget(top_panel)

        bg_panel = PanelBox(
            tr("At Login and in the Background"),
            tr("These can start outside its sandbox"),
        )
        self.bg_table = QTableWidget(0, 4)
        self.bg_table.setHorizontalHeaderLabels([tr("Type"), tr("Name"), tr("At Login"), tr("Command")])
        self.bg_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.bg_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.bg_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.bg_table.setAlternatingRowColors(True)
        self.bg_table.verticalHeader().setVisible(False)
        self.bg_table.setMaximumHeight(115)
        bhdr = self.bg_table.horizontalHeader()
        bhdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        bhdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        bhdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        bhdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        bg_panel.body_layout.addWidget(self.bg_table)

        bg_btn_row = QHBoxLayout()
        self.bg_hint_lbl = QLabel(tr("It doesn't start at login and has no background services."))
        self.bg_hint_lbl.setWordWrap(True)
        self.bg_hint_lbl.setStyleSheet("color: palette(placeholder-text);")
        bg_btn_row.addWidget(self.bg_hint_lbl, stretch=1)
        self.toggle_autostart_btn = QPushButton(tr("Turn On or Off"))
        self.toggle_autostart_btn.setEnabled(False)
        self.toggle_autostart_btn.clicked.connect(self._toggle_selected_autostart)
        bg_btn_row.addWidget(self.toggle_autostart_btn)
        bg_panel.body_layout.addLayout(bg_btn_row)
        vbox.addWidget(bg_panel)

        portal_panel = PanelBox(
            tr("What You Allowed When It Asked"),
            tr("Screen, camera, microphone and other answers the desktop remembers"),
        )
        self.portal_table = QTableWidget(0, 3)
        self.portal_table.setHorizontalHeaderLabels([tr("Permission"), tr("App ID"), tr("Answer")])
        self.portal_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.portal_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.portal_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.portal_table.setAlternatingRowColors(True)
        self.portal_table.verticalHeader().setVisible(False)
        self.portal_table.setMaximumHeight(130)
        phdr = self.portal_table.horizontalHeader()
        phdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        phdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        phdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        portal_panel.body_layout.addWidget(self.portal_table)

        p_btn_row = QHBoxLayout()
        self.portal_hint_lbl = QLabel(tr("The desktop remembers nothing for this app."))
        self.portal_hint_lbl.setStyleSheet("color: palette(placeholder-text);")
        p_btn_row.addWidget(self.portal_hint_lbl, stretch=1)
        self.revoke_portal_btn = QPushButton(tr("Ask Again Next Time"))
        self.revoke_portal_btn.clicked.connect(self._revoke_selected_portal)
        self.revoke_portal_btn.setEnabled(False)
        p_btn_row.addWidget(self.revoke_portal_btn)
        portal_panel.body_layout.addLayout(p_btn_row)
        vbox.addWidget(portal_panel)

        self.grp_panel = grp_panel = PanelBox(
            tr("Groups"),
            tr("Outside a sandbox it can use whatever your user's groups may"),
        )
        self.grp_table = QTableWidget(0, 3)
        self.grp_table.setHorizontalHeaderLabels([tr("Group"), tr("What It Gives"), tr("Now")])
        self.grp_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.grp_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.grp_table.setAlternatingRowColors(True)
        self.grp_table.verticalHeader().setVisible(False)
        ghdr = self.grp_table.horizontalHeader()
        ghdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        ghdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        ghdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        grp_panel.body_layout.addWidget(self.grp_table, stretch=1)
        self.grp_table.setMinimumHeight(180)
        vbox.addWidget(grp_panel, stretch=1)
        vbox.addStretch(0)

        self.detail_tabs.addTab(outer, tr("System Access"))

    # ------------------------------------------------------------------
    # Tab 4: Network & UFW Port Presets
    # ------------------------------------------------------------------
    def _build_ufw_tab(self) -> None:
        tab = QWidget()
        vbox = QVBoxLayout(tab)
        vbox.setContentsMargins(8, 8, 8, 8)
        vbox.setSpacing(10)

        self.net_detail_panel = PanelBox(
            tr("What It Does on the Network"),
            tr("From its connections, the network monitor and what the program is built with"),
        )
        self.net_detail_lbl = QLabel("")
        self.net_detail_lbl.setWordWrap(True)
        self.net_detail_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.net_detail_panel.body_layout.addWidget(self.net_detail_lbl)
        vbox.addWidget(self.net_detail_panel)

        self.inbound_panel = PanelBox(
            tr("Incoming Connections"),
            tr("What it listens on, and whether the firewall lets other machines in"),
        )
        self.inbound_layout = QVBoxLayout()
        self.inbound_layout.setSpacing(4)
        self.inbound_panel.body_layout.addLayout(self.inbound_layout)
        vbox.addWidget(self.inbound_panel)

        self.ufw_app_panel = PanelBox(
            tr("Firewall Presets"),
            tr("Rules that UFW has ready for this app"),
        )
        self.ufw_presets_layout = QVBoxLayout()
        self.ufw_presets_layout.setSpacing(6)
        self.ufw_app_panel.body_layout.addLayout(self.ufw_presets_layout)
        vbox.addWidget(self.ufw_app_panel)

        vbox.addStretch(1)
        self.detail_tabs.addTab(tab, tr("Network"))

    # ------------------------------------------------------------------
    # Data Binding & Filtering
    # ------------------------------------------------------------------
    def set_data(
        self,
        apps: list[DesktopApp],
        profiles: list[AppArmorProfile],
        ufw_state: UfwState,
        complain_activity: dict | None = None,
        observed_runs: dict[str, float] | None = None,
        log_suggestions: dict[str, list[AppArmorLogSuggestion]] | None = None,
    ) -> None:
        prev_id = self._current_app.app_id if self._current_app else ""
        self._apps = apps
        self._profiles_by_file = {p.filename: p for p in profiles}
        self._ufw_state = ufw_state
        self._firewall = dataclasses.replace(self._firewall, ufw=ufw_state)
        self._risks.clear()
        if complain_activity is not None:
            self.aa_editor.set_complain_activity(complain_activity)
        if observed_runs is not None:
            self.aa_editor.set_observed_runs(observed_runs)
        if log_suggestions is not None:
            self.aa_editor.set_log_suggestions(log_suggestions)
        self._apply_filter(restore_app_id=prev_id)

    def refresh_network(self) -> None:
        """New network reports for the same apps, every few seconds. Only what shows them changes: the rest is
        as slow as it is unnecessary, and would lose what you are editing."""
        changed, opened = [], []  # apps with something new to show, and those with other ports or exposure
        for app in self._apps:
            nr = app.net_report
            shown = (nr.exposure, nr.is_blocked, nr.uses_network, nr.listeners), (nr.signals, self._network_words(app))
            before = self._net_shown.get(app.app_id)
            if shown != before:
                self._net_shown[app.app_id] = shown
                changed.append(app)
                if before is None or shown[0] != before[0]:
                    self._risks.pop(app.app_id, None)
                    opened.append(app)
        if not changed:
            return
        ai_pending = {x.app_id for x in self._pending_ai_suggestions()}
        filtered = self._in_order(ai_pending)
        current = self._current_app
        if [a.app_id for a in filtered] != [a.app_id for a in self._filtered_apps]:
            self._filtered_apps = filtered
            bar = self.app_table.verticalScrollBar()
            scrolled = bar.value()
            row = self._fill_table(ai_pending, current.app_id if current else "")
            if row is not None:  # (else it stays open, although the filter leaves it out now)
                self.app_table.blockSignals(True)
                self.app_table.selectRow(row)
                self.app_table.blockSignals(False)
            bar.setValue(scrolled)
        else:
            rows = {a.app_id: n for n, a in enumerate(filtered)}
            for app in changed:
                if (row := rows.get(app.app_id)) is not None:
                    self._show_network_cells(row, app)
        if any(a is current for a in changed):
            self._show_verdict(current)
            self._show_network_signals(current)
        if any(a is current for a in opened):
            self._populate_inbound(current)

    def apps(self) -> list[DesktopApp]:
        return list(self._apps)

    def select_app_by_id(self, app_id: str) -> None:
        if not any(a.app_id == app_id for a in self._filtered_apps):
            self.filter_cb.setCurrentIndex(0)
            self.search_edit.clear()
        for row, a in enumerate(self._filtered_apps):
            if a.app_id == app_id:
                self.app_table.selectRow(row)
                self._on_app_selected(row)
                break

    def _is_confined(self, app: DesktopApp) -> bool:
        return self._protection(app).holds

    def _on_header_clicked(self, col: int) -> None:
        if col == self._sort_col:
            self._sort_desc = not self._sort_desc
        else:
            self._sort_col = col
            # Application defaults A->Z (asc); the other columns default highest/flagged first (desc)
            self._sort_desc = col != 0
        order = Qt.SortOrder.DescendingOrder if self._sort_desc else Qt.SortOrder.AscendingOrder
        self.app_table.horizontalHeader().setSortIndicator(self._sort_col, order)
        prev_id = self._current_app.app_id if self._current_app else ""
        self._apply_filter(restore_app_id=prev_id)

    def _app_sort_key(self, app: DesktopApp) -> tuple:
        name_low = app.name.lower()
        if self._sort_col == 0:
            return (name_low,)
        if self._sort_col == 2:
            nr = app.net_report
            net_rank = {
                NetExposure.LIVE: 3,
                NetExposure.KNOWN: 2,
                NetExposure.BLOCKED: 1,
                NetExposure.LOCAL: 0,
            }[nr.exposure]
            activity = (nr.ebpf_tx_rate + nr.ebpf_rx_rate, nr.active_sockets + len(nr.listening_ports))
            return (net_rank, activity[0], activity[1], name_low)
        if self._sort_col == 4:
            return (self._risk(app)[0].score, name_low)
        # Column 3: Protection
        return (self._protection(app).rank, name_low)

    def _passes(self, app: DesktopApp, mode: str, ai_pending: set[str]) -> bool:
        """Whether the app belongs in the list for the chosen filter."""
        nr, pr = app.net_report, app.priv_report
        checks = {
            "priv_elevated": lambda: pr.tier != PrivilegeTier.USER,
            "net": lambda: nr.uses_network or nr.is_blocked,
            "live": lambda: nr.exposure == NetExposure.LIVE,
            "unconf_net": lambda: nr.uses_network and not self._is_confined(app),
            "aa": lambda: bool(app.matched_apparmor),
            "bwrap": lambda: app.has_saved_bwrap or app.is_bwrap_overridden,
            "autostart": lambda: bool(app.background_helpers),
            "ai": lambda: app.app_id in ai_pending,
            "xwayland": lambda: app.display_session == "xwayland",
            "records": lambda: bool(app.records or app.recorded),
            "running": lambda: bool(app.running_pids),
            "outside": lambda: bool(app.outside_sandbox),
            "risk": lambda: self._risk(app)[0].level != "low",
            "inbound": lambda: bool(self._risk(app)[1].services),
        }
        check = checks.get(mode)
        return check is None or bool(check())

    @staticmethod
    def _matches(app: DesktopApp, q: str) -> bool:
        if not q:
            return True
        pr = app.priv_report
        caps_s = " ".join(pr.file_caps + pr.polkit_actions + pr.supplementary_groups)
        hay = f"{app.name} {app.generic_name} {app.binary_name} {app.app_id} {pr.tier.value} {caps_s}".lower()
        return q in hay

    def _in_order(self, ai_pending: set[str]) -> list[DesktopApp]:
        """The apps that the filter and the search let through, sorted."""
        q = self.search_edit.text().strip().lower()
        mode = self.filter_cb.currentData()
        filtered = [a for a in self._apps if self._passes(a, mode, ai_pending) and self._matches(a, q)]

        if self._sort_col == 0:
            filtered.sort(key=lambda a: a.name.lower(), reverse=self._sort_desc)
        else:
            # Keep alphabetical tie-breaking A->Z while flipping the primary metric rank
            filtered.sort(key=lambda a: a.name.lower())
            filtered.sort(key=lambda a: self._app_sort_key(a)[:-1], reverse=self._sort_desc)
        return filtered

    def _apply_filter(self, *_args, restore_app_id: str = "") -> None:
        ai_pending = {x.app_id for x in self._pending_ai_suggestions()}
        self._filtered_apps = self._in_order(ai_pending)
        row = self._fill_table(ai_pending, restore_app_id) or 0
        if self._filtered_apps:
            self.app_table.selectRow(row)
            self._on_app_selected(row)
        else:
            self._current_app = None
            self.app_name_lbl.setText(tr("No matching applications"))

    def _fill_table(self, ai_pending: set[str], find_app_id: str = "") -> int | None:
        """Write the list anew. Returns the row of the app to find."""
        filtered = self._filtered_apps
        self.app_count_lbl.setText(f"{len(filtered)}/{len(self._apps)}")

        self.app_table.blockSignals(True)
        self.app_table.setRowCount(0)
        found = None
        fallback_ic = QIcon.fromTheme("application-x-executable")
        bold = QFont()
        bold.setWeight(QFont.Weight.DemiBold)

        for idx, app in enumerate(filtered):
            self._add_app_row(idx, app, ai_pending, bold, fallback_ic)
            if find_app_id and app.app_id == find_app_id:
                found = idx

        self.app_table.blockSignals(False)
        return found

    def _add_app_row(self, idx: int, app: DesktopApp, ai_pending: set[str], bold: QFont, fallback_ic: QIcon) -> None:
        """One row of the app list: name (with any AI-suggestion marker), network, protection, risk."""
        self.app_table.insertRow(idx)
        has_ai = app.app_id in ai_pending
        # Marker goes on its own line so it never pushes the app name out of a narrow column
        name_item = QTableWidgetItem(f"{app.name}\n{tr('✦ AI suggestion')}" if has_ai else app.name)
        if has_ai:
            name_item.setForeground(qcolor_for_variant("blue"))
            name_item.setToolTip(tr("An assistant suggested changes. Select the app to see them."))
        ic = QIcon.fromTheme(app.icon_name)
        if ic.isNull() and Path(app.icon_name).exists():
            ic = QIcon(app.icon_name)
        name_item.setIcon(ic if not ic.isNull() else fallback_ic)
        name_item.setFont(bold)
        self.app_table.setItem(idx, 0, name_item)
        if has_ai:
            self.app_table.resizeRowToContents(idx)

        for column in (2, 3, 4):
            self.app_table.setItem(idx, column, QTableWidgetItem())
        self._show_network_cells(idx, app)

        # Column 3: Protection, in plain words
        prot = self._protection(app)
        pos_item = self.app_table.item(idx, 3)
        pos_item.setText(tr(prot.label))
        pos_item.setForeground(qcolor_for_variant(prot.variant))
        tip = tr(prot.detail)
        if app.outside_sandbox:
            tip += f" Started from: {_gap_places(app)}."
        pos_item.setToolTip(tip)

    def _show_network_cells(self, row: int, app: DesktopApp) -> None:
        """The columns that go by what the app does online."""
        # Column 2: Network, in one word
        nr = app.net_report
        nlabel, nvar = {
            NetExposure.LIVE: (tr("Online"), "teal"),
            NetExposure.KNOWN: (tr("Yes"), "blue"),
            NetExposure.BLOCKED: (tr("Cut off"), "green"),
            NetExposure.LOCAL: ("—", "gray"),
        }[nr.exposure]
        net_item = self.app_table.item(row, 2)
        net_item.setText(nlabel)
        net_item.setForeground(qcolor_for_variant(nvar))
        net_item.setToolTip("\n".join([self._network_words(app)[0], *nr.signals]))

        # Column 4: Risk, with its reasons on hover
        risk = self._risk(app)[0]
        risk_item = self.app_table.item(row, 4)
        risk_item.setText(tr(risk.label))
        risk_item.setForeground(qcolor_for_variant(risk.tone))
        font = QFont()
        font.setWeight(QFont.Weight.Normal if risk.level == "low" else QFont.Weight.DemiBold)
        risk_item.setFont(font)
        risk_item.setToolTip(_risk_tip(risk))

    def _risk(self, app: DesktopApp) -> tuple[Risk, InboundReport]:
        """The app's risk and incoming ports, worked out once per refresh."""
        hit = self._risks.get(app.app_id)
        if hit is None:
            from blocker.backends.risk import app_risk

            hit = app_risk(app, self._profiles_by_file, self._firewall, apparmor=self._aa_holds)
            self._risks[app.app_id] = hit
        return hit

    def set_firewall(self, backend: str, firewalld_state=None, networks=None) -> None:
        """Which firewall runs and which networks you trust, for each app's incoming-connection verdicts
        (applied on the next set_data)."""
        self._firewall = FirewallView(
            backend=backend, ufw=self._ufw_state, firewalld=firewalld_state, networks=networks
        )

    def _protection(self, app: DesktopApp):
        from blocker.permissions import launch_mode, protection
        from blocker.suggestion_apply import target_profile

        p0 = target_profile([p for f in app.matched_apparmor if (p := self._profiles_by_file.get(f))], app)
        return protection(
            launch=launch_mode(wrapped=app.is_bwrap_overridden, saved=app.has_saved_bwrap),
            aa_mode=p0.mode if p0 is not None and (self._aa_holds or p0 is app.selinux) else None,
            outside=bool(app.outside_sandbox),
            selinux=app.selinux is not None,
        )

    def _on_app_selected(self, row: int) -> None:
        if not (0 <= row < len(self._filtered_apps)):
            return
        app = self._filtered_apps[row]
        self._current_app = app

        ic = QIcon.fromTheme(app.icon_name)
        if ic.isNull() and Path(app.icon_name).exists():
            ic = QIcon(app.icon_name)
        if ic.isNull():
            ic = QIcon.fromTheme("application-x-executable")
        self.app_icon_lbl.setPixmap(ic.pixmap(40, 40))

        self.app_name_lbl.setText(app.name)
        path = f"<code>{escape(app.binary_path or app.exec_line)}</code>"
        self.app_sub_lbl.setText(f"{escape(app.comment)} &nbsp;·&nbsp; {path}" if app.comment else path)
        self._show_verdict(app)
        self._load_bwrap_into_ui(app)
        self.quick_net_btn.setText(tr("Allow Network Again") if network_cut.is_cut(app) else tr("⊘ Cut Network"))

        # AppArmor tab
        self.aa_profile_cb.blockSignals(True)
        self.aa_profile_cb.clear()
        for fname in app.matched_apparmor:
            prof = self._profiles_by_file.get(fname)
            if prof:
                tag = prof.origin.value if prof.is_healthy else f"{prof.origin.value} · Missing Include"
                self.aa_profile_cb.addItem(f"{fname}  ({prof.mode.value} · {tag})", fname)
        self.aa_profile_cb.blockSignals(False)

        if app.matched_apparmor:
            self.aa_selector_bar.setVisible(True)
            self.aa_stack.setCurrentIndex(1)
            self.aa_editor.load_profile(self._profiles_by_file.get(app.matched_apparmor[0]))
        else:
            self.aa_selector_bar.setVisible(False)
            self._populate_aa_generator_for_app(app)
            self.aa_stack.setCurrentIndex(0)
            self.aa_editor.load_profile(None)

        self._populate_privilege_tab(app)
        self._populate_app_ufw_tab(app)
        self._refresh_app_problem_banner(app)
        self._refresh_coverage_banner(app)
        self._refresh_stale_banner(app)
        self._refresh_permissions(app)
        self._refresh_ai_banner(app)

    def _show_verdict(self, app: DesktopApp) -> None:
        """The badges under the app's name, and why in one sentence. The tabs have the details."""
        risk = self._risk(app)[0]
        self.risk_badge.set_badge(
            {"low": tr("Low risk"), "medium": tr("Medium risk"), "high": tr("High risk")}[risk.level], risk.tone
        )
        self.risk_badge.setToolTip(_risk_tip(risk))
        prot = self._protection(app)
        self.prot_badge.set_badge(tr("Not protected") if prot.label == "None" else tr(prot.label), prot.variant)
        self.prot_badge.setToolTip(tr(prot.detail))
        # (that nothing holds it back is what the sentence before already says)
        reasons = "; ".join(r.text(tr) for r in risk.parts if r.points > 0 and r.template != "nothing confines it")
        self.why_lbl.setText(
            tr("{protection} Risk: {reasons}.").format(protection=tr(prot.detail), reasons=reasons)
            if reasons
            else tr(prot.detail)
        )

        pr, root = app.priv_report, app.priv_report.tier == PrivilegeTier.ROOT
        self.priv_badge.setVisible(pr.tier != PrivilegeTier.USER)
        self.priv_badge.set_badge(tr("Runs as root") if root else tr("Extra privileges"), "red" if root else "amber")
        self.priv_badge.setToolTip("\n".join(pr.reasons))

        text, variant = self._network_words(app)
        self.net_badge.setVisible(app.net_report.exposure != NetExposure.LOCAL)
        self.net_badge.set_badge(text, variant)
        self.net_badge.setToolTip("\n".join(app.net_report.signals))

        n = len(app.running_pids)
        self.run_badge.setVisible(n > 0)
        self.run_badge.set_badge(tr("Running"), "green")
        labels = ", ".join(sorted({label for _, label in app.running_pids}))
        processes = trn("{n} process ({labels})", "{n} processes ({labels})", n)
        self.run_badge.setToolTip(processes.format(n=n, labels=labels))
        x11 = app.display_session == "xwayland"
        self.display_badge.setVisible(x11)
        self.xwayland_banner.setVisible(x11)
        if x11:
            self.display_badge.set_badge(tr("⚠ Uses X11"), "amber")
            self.display_badge.setToolTip(tr("It can read what other X11 apps show, and what you type in them"))

        self.launch_bwrap_btn.setEnabled(not root)
        self.launch_bwrap_btn.setToolTip(tr("It becomes root, and root can't be held in a sandbox.") if root else "")
        self.quick_net_btn.setEnabled(not root)
        known = recommend.for_app(app) is not None
        self.recommended_btn.setText(tr("★ Recommended…") if known else tr("★ Make a Sandbox…"))
        self.recommended_btn.setToolTip(
            tr("There is a tried sandbox for this app. See what it keeps and loses.")
            if known
            else tr("Blocker works out what the app needs from what its package contains. You see it before it counts.")
        )
        self.recommended_btn.setVisible(not root and not app.is_bwrap_overridden and (known or not app.has_saved_bwrap))

    def _show_recommendation(self) -> None:
        """Its card in Review. An app nobody knows a sandbox for gets one made from its package first."""
        app = self._current_app
        if app is None:
            return
        if recommend.for_app(app) is None:
            self.recommended_btn.setEnabled(False)
            try:
                made = run_off_gui_thread(lambda: recommend.for_app(app, make=True) or recommend.needs(app).against)
            finally:
                self.recommended_btn.setEnabled(True)
            if isinstance(made, str):
                text = tr("There is no sandbox to suggest for {name}.").format(name=app.name)
                why = f"{tr(made)}\n\n" if made else ""
                rest = tr("You can still set one up yourself on the Sandbox tab, and see what works.")
                QMessageBox.information(self, tr("Make a Sandbox"), f"{text} {why}{rest}")
                return
        self.cardRequested.emit(f"sandbox:{app.app_id}")

    @staticmethod
    def _network_words(app: DesktopApp) -> tuple[str, str]:
        nr = app.net_report
        if nr.exposure == NetExposure.LIVE:
            rate = nr.ebpf_tx_rate + nr.ebpf_rx_rate
            return (tr("Online · {rate}/s").format(rate=format_bytes(rate)) if rate >= 64 else tr("Online")), "teal"
        if nr.exposure == NetExposure.BLOCKED:
            return tr("No network"), "green"
        if nr.exposure == NetExposure.KNOWN:
            return tr("Uses the network"), "blue"
        return tr("No network use seen"), "gray"

    def _populate_privilege_tab(self, app: DesktopApp) -> None:
        pr = app.priv_report
        lines = [*pr.reasons]
        if pr.tier == PrivilegeTier.ROOT:
            lines.append(
                tr("A sandbox can't hold a program that becomes root")
                + (tr("; AppArmor can.") if self._aa_available else ".")
            )
        self.runs_as_lbl.setText("\n".join(f"• {line}" for line in lines))

        self.grp_table.setRowCount(0)
        sens_dict = dict(pr.sensitive_groups)
        bold = QFont()
        bold.setWeight(QFont.Weight.DemiBold)

        self.grp_panel.setVisible(bool(pr.supplementary_groups))
        for gname in pr.supplementary_groups:
            row = self.grp_table.rowCount()
            self.grp_table.insertRow(row)

            g_item = QTableWidgetItem(gname)
            is_sens = gname in sens_dict
            if is_sens:
                g_item.setFont(bold)
                g_item.setForeground(qcolor_for_variant("amber"))
            self.grp_table.setItem(row, 0, g_item)

            note = sens_dict.get(gname, tr("nothing special"))
            self.grp_table.setItem(row, 1, QTableWidgetItem(note))

            if gname == pr.primary_group:
                st_txt, st_var = tr("Kept"), "blue"
            elif pr.groups_isolated_by_bwrap:
                st_txt, st_var = tr("Counts for nothing"), "green"
            elif is_sens:
                st_txt, st_var = tr("Counts"), "amber"
            else:
                st_txt, st_var = tr("Counts"), "gray"

            st_item = QTableWidgetItem(st_txt)
            st_item.setForeground(qcolor_for_variant(st_var))
            self.grp_table.setItem(row, 2, st_item)

        # Populate XDG Desktop Portal Grants
        self.portal_table.setRowCount(0)
        for pg in app.portal_grants:
            prow = self.portal_table.rowCount()
            self.portal_table.insertRow(prow)
            sc_item = QTableWidgetItem(pg.table_label)
            if pg.sensitive:
                sc_item.setFont(bold)
            self.portal_table.setItem(prow, 0, sc_item)
            sc_item.setToolTip(pg.table_label)
            self.portal_table.setItem(prow, 1, QTableWidgetItem(pg.app_id))
            perm_str = ", ".join(pg.permissions) if pg.permissions else "yes"
            p_item = QTableWidgetItem(perm_str)
            p_item.setForeground(qcolor_for_variant("amber" if pg.sensitive else "blue"))
            self.portal_table.setItem(prow, 2, p_item)

        has_portals = len(app.portal_grants) > 0
        self.portal_table.setVisible(has_portals)
        self.revoke_portal_btn.setVisible(has_portals)
        self.revoke_portal_btn.setEnabled(has_portals)
        if has_portals:
            self.portal_table.selectRow(0)
            self.portal_hint_lbl.setText(
                trn(
                    "{n} saved portal permission. Revoking it makes the app ask again next time.",
                    "{n} saved portal permissions. Revoking one makes the app ask again next time.",
                    len(app.portal_grants),
                ).format(n=len(app.portal_grants))
            )
        else:
            self.portal_hint_lbl.setText(tr("The desktop remembers nothing for this app."))

        # Populate Login Autostart & systemd --user Background Helpers
        self.bg_table.setRowCount(0)
        bypass_warn = False
        for bh in app.background_helpers:
            brow = self.bg_table.rowCount()
            self.bg_table.insertRow(brow)
            kind_lbl = tr("Login start") if bh.kind == "autostart" else tr("Service")
            self.bg_table.setItem(brow, 0, QTableWidgetItem(kind_lbl))
            n_it = QTableWidgetItem(bh.name)
            n_it.setFont(bold)
            n_it.setToolTip(bh.source_path)
            self.bg_table.setItem(brow, 1, n_it)

            if not bh.enabled:
                st_lbl, st_var = tr("Off"), "gray"
            elif bh.bwrap_wrapped:
                st_lbl, st_var = tr("On, sandboxed"), "green"
            elif app.is_bwrap_overridden:
                st_lbl, st_var = tr("⚠ On, outside its sandbox"), "amber"
                bypass_warn = True
            else:
                st_lbl, st_var = tr("On"), "blue"

            st_it = QTableWidgetItem(st_lbl)
            st_it.setForeground(qcolor_for_variant(st_var))
            st_it.setFont(bold)
            self.bg_table.setItem(brow, 2, st_it)
            self.bg_table.setItem(brow, 3, QTableWidgetItem(bh.exec_line))

        has_autostart = any(b.kind == "autostart" for b in app.background_helpers)
        self.bg_table.setVisible(bool(app.background_helpers))
        self.toggle_autostart_btn.setVisible(has_autostart)
        self.toggle_autostart_btn.setEnabled(has_autostart)
        if app.background_helpers:
            self.bg_table.selectRow(0)
            if bypass_warn:
                self.bg_hint_lbl.setText(tr("⚠ At login it starts outside its sandbox."))
            else:
                self.bg_hint_lbl.setText(
                    trn(
                        "{n} autostart entry or service starts with your session.",
                        "{n} autostart entries or services start with your session.",
                        len(app.background_helpers),
                    ).format(n=len(app.background_helpers))
                )
        else:
            self.bg_hint_lbl.setText(tr("It doesn't start at login and has no background services."))

    def _toggle_selected_autostart(self) -> None:
        if self._current_app is None:
            return
        row = self.bg_table.currentRow()
        if not (0 <= row < len(self._current_app.background_helpers)):
            return
        bh = self._current_app.background_helpers[row]
        if bh.kind != "autostart":
            QMessageBox.information(
                self,
                tr("A Service of systemd"),
                tr("systemd starts {name}. To change that, use systemctl --user enable or disable {name}.").format(
                    name=bh.name
                ),
            )
            return
        unit = BackgroundUnitInfo(
            kind=bh.kind,
            name=bh.name,
            source_path=bh.source_path,
            exec_line=bh.exec_line,
            enabled=bh.enabled,
            is_user_owned=bh.is_user_owned,
            bwrap_wrapped=bh.bwrap_wrapped,
        )
        ok, msg = set_user_autostart_enabled(unit, enabled=not bh.enabled)
        if ok:
            self.refreshRequested.emit()
            notice(self, msg)
        else:
            QMessageBox.warning(self, tr("Login Start Not Changed"), msg)

    def _revoke_selected_portal(self) -> None:
        if self._current_app is None:
            return
        row = self.portal_table.currentRow()
        if not (0 <= row < len(self._current_app.portal_grants)):
            return
        pg = self._current_app.portal_grants[row]
        ans = QMessageBox.question(
            self,
            tr("Forget This Answer?"),
            tr("{app_id} has to ask you again for: {table_label}").format(table_label=pg.table_label, app_id=pg.app_id),
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        ok, msg = run_off_gui_thread(revoke_portal_grant, pg.table, pg.resource_id, pg.app_id)
        if ok:
            self.refreshRequested.emit()
            notice(self, msg)
        else:
            QMessageBox.warning(self, tr("Not Changed"), msg)

    def set_apparmor_available(self, on: bool, *, holds: bool = True) -> None:
        """Hide every AppArmor control when AppArmor is not usable on this machine."""
        self._aa_available, self._aa_holds = on, on and holds
        self.detail_tabs.setTabVisible(self._aa_tab_index, on)
        i = self.filter_cb.findData("aa")
        if i >= 0:
            self.filter_cb.view().setRowHidden(i, not on)
            if not on and self.filter_cb.currentIndex() == i:
                self.filter_cb.setCurrentIndex(0)

    def _pending_ai_suggestions(self, app_id: str = "") -> list:
        from blocker.suggestions import list_suggestions, mcp_enabled

        if not mcp_enabled():
            return []
        pending = [x for x in list_suggestions(app_id=app_id) if x.status == "pending"]
        if not self._aa_available:  # an AppArmor-only suggestion has nothing to apply here
            pending = [x for x in pending if x.bwrap]
        return pending

    def _refresh_ai_banner(self, app: DesktopApp) -> None:
        pending = self._pending_ai_suggestions(app.app_id)
        self._active_ai_suggestion = pending[0] if pending else None
        if self._active_ai_suggestion is not None:
            more = tr(" (1 of {n})").format(n=len(pending)) if len(pending) > 1 else ""
            self.ai_banner.set_html(
                tr(
                    "<b>✦ AI suggestion{more}:</b> an assistant suggested changes for this app. Look at them "
                    "and accept or dismiss them. Nothing has changed yet."
                ).format(more=more)
            )
            self.ai_banner.setVisible(True)
        else:
            self.ai_banner.setVisible(False)

    def _review_ai_suggestion(self) -> None:
        from PySide6.QtWidgets import QDialog, QDialogButtonBox, QLabel, QPlainTextEdit, QVBoxLayout

        from blocker.suggestion_apply import build_plan, plan_diff, target_profile
        from blocker.suggestions import describe_changes, set_status
        from blocker.ui.diff_dialog import DiffHighlighter

        sug = self._active_ai_suggestion
        app = self._current_app
        if sug is None or app is None:
            return
        if not self._aa_available:
            sug = dataclasses.replace(sug, apparmor={})
        current_bw = load_bwrap_profile(app)
        aa_profile = target_profile(
            [self._profiles_by_file[f] for f in app.matched_apparmor if f in self._profiles_by_file], app
        )
        try:
            plan = run_off_gui_thread(build_plan, sug, current_bw, aa_profile)
        except ValueError as exc:
            QMessageBox.warning(self, tr("Suggestion Cannot Be Applied"), str(exc))
            return

        dlg = QDialog(self)
        dlg.setWindowTitle(tr("AI Suggestion for {name}").format(name=app.name))
        lay = QVBoxLayout(dlg)
        summary = [f"From: {sug.client or sug.source}", "", "Rationale (written by the assistant):", sug.rationale, ""]
        summary += [
            f"• {txt}" + ("   ⚠ loosens access" if loosens else "")
            for txt, loosens in describe_changes(sug, dataclasses.asdict(current_bw))
        ]
        head = QPlainTextEdit("\n".join(summary), dlg)  # plain text: assistant output is never rendered
        head.setReadOnly(True)
        head.setMaximumHeight(170)
        lay.addWidget(head)
        lay.addWidget(QLabel(tr("Exactly what changes if you accept:"), dlg))
        diff_view = QPlainTextEdit(plan_diff(plan), dlg)
        diff_view.setReadOnly(True)
        diff_view.setFont(self.bwrap_cmd_view.font())
        diff_view.setMinimumSize(760, 380)
        DiffHighlighter(diff_view.document())
        lay.addWidget(diff_view)
        note = QLabel(
            tr("Accepting applies only this one. Changes to its sandbox are saved now")
            + (tr("; AppArmor changes ask for your password") if plan.apparmor_actions else "")
            + tr(". History can undo all of it."),
            dlg,
        )
        note.setWordWrap(True)
        lay.addWidget(note)
        btns = QDialogButtonBox(dlg)
        accept_btn = btns.addButton("Accept This Suggestion", QDialogButtonBox.ButtonRole.AcceptRole)
        accept_btn.setEnabled(not plan.empty)
        dismiss_btn = btns.addButton("Dismiss", QDialogButtonBox.ButtonRole.DestructiveRole)
        btns.addButton(QDialogButtonBox.StandardButton.Close)
        btns.rejected.connect(dlg.reject)
        accept_btn.clicked.connect(lambda: dlg.done(1))
        dismiss_btn.clicked.connect(lambda: dlg.done(2))
        lay.addWidget(btns)
        choice = dlg.exec()

        if choice == 2:
            set_status(sug.id, "dismissed")
        elif choice == 1:
            done: list[str] = []
            failed = ""
            details = ""
            if plan.bwrap_after is not None:
                save_bwrap_profile(plan.bwrap_after, title=f"Accepted AI suggestion for {app.name}")
                app.has_saved_bwrap = True
                done.append(tr("Its sandbox is saved."))
            if plan.apparmor_actions:
                ok, msg, results, paired = run_off_gui_thread(self.queue.execute_pkexec_actions, plan.apparmor_actions)
                if ok:
                    self.queue.db.record_privileged_batch(paired)  # keep the user's other staged changes
                    done.append(msg if "AppArmor is off" in msg else "AppArmor rules applied and loaded.")
                else:
                    failed, details = msg, failure_details(results)
            if failed:
                warn_with_details(
                    self,
                    tr("AppArmor Part Not Applied"),
                    "\n\n".join([*done, failed, "The suggestion stays pending, so you can try again."]),
                    details,
                )
            else:
                set_status(sug.id, "applied")
                QMessageBox.information(self, tr("Suggestion Accepted"), "\n".join(done) or "Nothing to change.")
            self.refreshRequested.emit()
        self._refresh_ai_banner(app)
        self._apply_filter(restore_app_id=app.app_id)

    def _refresh_stale_banner(self, app: DesktopApp) -> None:
        if not app.launcher_stale:
            self.stale_banner.setVisible(False)
            return
        self.stale_banner.set_html(
            tr(
                "<b>{name} is started with another command now</b>, probably since a package update, but its "
                "sandbox still starts the old one. Refresh it to start <code>{launcher_stale}</code>."
            ).format(name=escape(app.name), launcher_stale=escape(app.launcher_stale))
        )
        self.stale_banner.setVisible(True)

    def _refresh_stale_launcher(self) -> None:
        app = self._current_app
        if app is None or not app.launcher_stale:
            return
        new_exec = app.launcher_stale
        profile = dataclasses.replace(load_bwrap_profile(app), exec_cmd=new_exec)
        try:
            if app.is_bwrap_overridden:
                install_desktop_override(dataclasses.replace(app, exec_line=new_exec), profile)
            else:
                save_bwrap_profile(profile, title=f"Refreshed launch command for {app.name}")
        except OSError as exc:
            QMessageBox.warning(self, tr("Not Refreshed"), str(exc))
            return
        self.refreshRequested.emit()

    def _refresh_coverage_banner(self, app: DesktopApp) -> None:
        gaps = app.outside_sandbox
        if not gaps:
            self.coverage_banner.setVisible(False)
            return
        n = len(gaps)
        one = n == 1
        pids = ", ".join(str(g.pid) for g in gaps[:6]) + ("…" if n > 6 else "")
        self.coverage_banner.set_html(
            tr(
                "<b>⚠ {n} running instance{value} of {name} {value2} outside its sandbox</b>, started from "
                "{escape} (PID {pids}). Close {value3} and start {name} from the menu, in its sandbox."
            ).format(
                n=n,
                value="" if one else "s",
                name=escape(app.name),
                value2="is" if one else "are",
                escape=escape(_gap_places(app)),
                pids=pids,
                value3="it" if one else "them",
            )
        )
        self.coverage_banner.setVisible(True)

    def _refresh_app_problem_banner(self, app: DesktopApp) -> None:
        subjects = {app.app_id, app.binary_name, *app.matched_apparmor} - {""}
        recent = [r for r in self.db.list_changes(limit=80) if r.subject in subjects]
        self._problem = next(iter(problems.open_problems(recent, [app])), None)
        self.prob_banner.setVisible(self._problem is not None)
        if self._problem is not None:
            self.prob_banner.set_html(f"<b>{escape(self._problem.title)}</b><br>{escape(self._problem.detail)}")

    # ------------------------------------------------------------------
    # Bubblewrap Handlers
    # ------------------------------------------------------------------
    def _refresh_bwrap_preset_choices(self, app: DesktopApp) -> None:
        self.bw_preset_cb.blockSignals(True)
        self.bw_preset_cb.clear()
        self._pending_recommendation = ""
        if (rec := recommend.for_app(app)) is not None:
            self.bw_preset_cb.addItem(tr("★ Recommended"), f"recommended:{rec.preset}")
            self.bw_preset_cb.setItemData(0, rec.description, Qt.ItemDataRole.ToolTipRole)
            if rec.has_strict:
                self.bw_preset_cb.addItem(tr("★ Recommended, strict"), f"recommended-strict:{rec.preset}")
                tip = tr("Only the usual folders. What you open from elsewhere is handed over one file at a time.")
                self.bw_preset_cb.setItemData(1, tip, Qt.ItemDataRole.ToolTipRole)
        for pid, plabel, pdesc in bwrap_presets():
            self.bw_preset_cb.addItem(plabel, pid)
            self.bw_preset_cb.setItemData(self.bw_preset_cb.count() - 1, pdesc, Qt.ItemDataRole.ToolTipRole)

        similar_bw = suggest_similar_bwrap_apps(app, self._apps)
        for peer_app, reason in similar_bw[:6]:
            key = f"clone_app:{peer_app.app_id}"
            lbl = tr("Like {name} ({reason})").format(name=peer_app.name, reason=reason)
            tip = tr("The same settings as {name}'s sandbox").format(name=peer_app.name)
            self.bw_preset_cb.addItem(lbl, key)
            self.bw_preset_cb.setItemData(self.bw_preset_cb.count() - 1, tip, Qt.ItemDataRole.ToolTipRole)
        self.bw_preset_cb.blockSignals(False)
        self._update_preset_hint()

    def _update_preset_hint(self) -> None:
        idx = self.bw_preset_cb.currentIndex()
        pid = str(self.bw_preset_cb.currentData() or "")
        if pid.startswith(("clone_app:", "recommended")):
            tip = str(self.bw_preset_cb.itemData(idx, Qt.ItemDataRole.ToolTipRole) or "")
            self.bw_preset_hint.setText(tip)
            return
        desc = next((d for k, _, d in bwrap_presets() if k == pid), "")
        self.bw_preset_hint.setText(desc)

    def _apply_selected_bwrap_preset(self) -> None:
        if self._current_app is None or self._current_bwrap is None:
            return
        pid = str(self.bw_preset_cb.currentData() or "")
        if not pid:
            return
        if pid.startswith("clone_app:"):
            donor_id = pid.removeprefix("clone_app:")
            donor_bw = load_bwrap_profile_by_id(donor_id)
            if donor_bw is None:
                return
            self._current_bwrap = clone_bwrap_profile_for_app(donor_bw, self._current_app)
        elif pid.startswith("recommended"):
            self._pending_recommendation = pid
            kind, _, preset = pid.partition(":")
            strict = kind == "recommended-strict"
            self._current_bwrap = recommend.with_recommendation(self._current_bwrap, preset, strict=strict)
        else:
            self._current_bwrap = apply_bwrap_preset(self._current_bwrap, pid)
        self._apply_bwrap_model_to_widgets(self._current_bwrap)
        self._update_bwrap_preview()

    def _force_wayland_bwrap(self) -> None:
        if self._current_app is None:
            return
        app = self._current_app
        prof = self._collect_bwrap_from_ui() or load_bwrap_profile(app)
        prof.wayland = True
        prof.x11 = False
        save_bwrap_profile(
            prof,
            title=f"Keep {app.name} off X11",
            db=self.db,
        )
        self._current_bwrap = prof
        self._apply_bwrap_model_to_widgets(prof)
        self._update_bwrap_preview()
        self.refreshRequested.emit()
        how = (
            tr("Close {name} and open it again to use Wayland")
            if app.is_bwrap_overridden
            else tr("Saved. Close {name} and start it with Run Sandboxed to use Wayland")
        )
        notice(self, how.format(name=app.name))

    def _load_bwrap_into_ui(self, app: DesktopApp) -> None:
        self._updating_bwrap = True
        self._refresh_bwrap_preset_choices(app)
        bw, rec = recommend.proposed(app)
        self._current_bwrap = bw
        if rec is not None:
            self._pending_recommendation = f"recommended:{rec.preset}"  # used once this is saved

        self.ck_desktop_override.blockSignals(True)
        self.ck_desktop_override.setChecked(app.is_bwrap_overridden)
        self.ck_desktop_override.blockSignals(False)
        self._apply_bwrap_model_to_widgets(bw)
        self._updating_bwrap = False
        self._update_bwrap_preview()

    def _apply_bwrap_model_to_widgets(self, bw: BwrapProfile) -> None:
        prev_flag = self._updating_bwrap
        self._updating_bwrap = True

        self.bw_net.setCheckedSilent(bw.share_net)
        self.bw_pasta.setCheckedSilent(bw.network_isolation == "pasta")
        self.bw_user.setCheckedSilent(bw.unshare_user)
        self.bw_pid.setCheckedSilent(bw.unshare_pid)
        self.bw_ipc.setCheckedSilent(bw.unshare_ipc)
        self.bw_clearenv.setCheckedSilent(bw.clear_env)
        self.bw_opt_ro.setCheckedSilent(bw.mount_opt_ro)

        self.bw_wayland.setCheckedSilent(bw.wayland)
        self.bw_x11.setCheckedSilent(bw.x11)
        self.bw_audio.setCheckedSilent(bw.audio_pipewire)
        self.bw_dbus_session.setCheckedSilent(bw.dbus_session)
        self.bw_dbus_system.setCheckedSilent(bw.dbus_system)
        self.bw_gpu.setCheckedSilent(bw.gpu_dri)
        self.bw_camera.setCheckedSilent(bw.camera)
        self.bw_usb.setCheckedSilent(bw.usb_devices)

        self.bw_home_cb.blockSignals(True)
        if (h_idx := self.bw_home_cb.findData(bw.home_mode)) >= 0:
            self.bw_home_cb.setCurrentIndex(h_idx)
        self.bw_home_cb.blockSignals(False)
        self.bw_hide_secrets.setCheckedSilent(bw.hide_ssh_gpg)

        for folder, cb in self.bw_xdg_combos.items():
            val = bw.xdg_folders.get(folder, "none")
            cb.blockSignals(True)
            if (f_idx := cb.findData(val)) >= 0:
                cb.setCurrentIndex(f_idx)
            cb.blockSignals(False)

        self._bwrap_extra_binds = list(bw.extra_binds)
        self._rebuild_bwrap_binds_list()
        self.bw_dbus_talk_edit.setText(", ".join(bw.dbus_talk))

        self._updating_bwrap = prev_flag

    def _collect_bwrap_from_ui(self) -> BwrapProfile | None:
        if self._current_app is None or self._current_bwrap is None:
            return None
        app = self._current_app
        xdg = {folder: cb.currentData() for folder, cb in self.bw_xdg_combos.items()}
        # Start from the loaded profile so settings without a widget (D-Bus names, seccomp,
        # Landlock, pasta, custom args) survive a save from the UI.
        return dataclasses.replace(
            self._current_bwrap,
            app_id=app.app_id,
            app_name=app.name,
            exec_cmd=app.exec_line,
            desktop_filename=app.desktop_filename,
            share_net=self.bw_net.isChecked(),
            network_isolation="pasta" if self.bw_pasta.isChecked() else "host",
            dbus_talk=[n.strip() for n in self.bw_dbus_talk_edit.text().split(",") if n.strip()],
            unshare_user=self.bw_user.isChecked(),
            unshare_ipc=self.bw_ipc.isChecked(),
            unshare_pid=self.bw_pid.isChecked(),
            unshare_uts=True,
            die_with_parent=True,
            wayland=self.bw_wayland.isChecked(),
            x11=self.bw_x11.isChecked(),
            audio_pipewire=self.bw_audio.isChecked(),
            dbus_session=self.bw_dbus_session.isChecked(),
            dbus_system=self.bw_dbus_system.isChecked(),
            gpu_dri=self.bw_gpu.isChecked(),
            camera=self.bw_camera.isChecked(),
            usb_devices=self.bw_usb.isChecked(),
            home_mode=self.bw_home_cb.currentData(),
            mount_opt_ro=self.bw_opt_ro.isChecked(),
            mount_etc_ro=True,
            hide_ssh_gpg=self.bw_hide_secrets.isChecked(),
            clear_env=self.bw_clearenv.isChecked(),
            xdg_folders=xdg,
            extra_binds=list(self._bwrap_extra_binds),
        )

    def _on_bwrap_changed(self, *_args) -> None:
        if self._updating_bwrap:
            return
        self._update_bwrap_preview()

    def _update_bwrap_preview(self) -> None:
        prof = self._collect_bwrap_from_ui()
        if prof is not None:
            self.bwrap_cmd_view.setPlainText(format_bwrap_command_preview(prof))
            self._update_bwrap_implication_hint(prof)

    def _update_bwrap_implication_hint(self, prof: BwrapProfile) -> None:
        notes: list[str] = []
        if prof.home_mode == "sandbox":
            notes.append(tr("It doesn't see your home folder, so its settings and sign-ins start fresh."))
        elif prof.home_mode == "tmpfs":
            notes.append(tr("All it saves there is gone when it closes."))
        elif prof.home_mode == "real_ro":
            notes.append(tr("It can read your files but not save anything, its settings included."))

        if prof.unshare_user and self._current_app is not None and (caps := self._current_app.priv_report.file_caps):
            notes.append(tr("It loses its capabilities ({caps}), and what needs them.").format(caps=", ".join(caps)))

        self.bw_implication_lbl.setText(" ".join(notes))
        self.bw_implication_lbl.setVisible(bool(notes))

    def _browse_bwrap_folder(self) -> None:
        d = QFileDialog.getExistingDirectory(self, tr("Choose a Folder"), str(Path.home()))
        if d:
            self.eb_path_edit.setText(d)

    def _add_bwrap_bind(self) -> None:
        pth = self.eb_path_edit.text().strip()
        if not pth:
            return
        mode = self.eb_mode_cb.currentData()
        self._bwrap_extra_binds.append(BwrapExtraBind(host_path=pth, sandbox_path=pth, mode=mode))
        self.eb_path_edit.clear()
        self._rebuild_bwrap_binds_list()
        self._update_bwrap_preview()

    def _remove_bwrap_bind(self) -> None:
        row = self.eb_list.currentRow()
        if 0 <= row < len(self._bwrap_extra_binds):
            self._bwrap_extra_binds.pop(row)
            self._rebuild_bwrap_binds_list()
            self._update_bwrap_preview()

    def _rebuild_bwrap_binds_list(self) -> None:
        self.eb_list.clear()
        for eb in self._bwrap_extra_binds:
            self.eb_list.addItem(QListWidgetItem(f"[{eb.mode}]  {eb.host_path}"))

    def _offer_settings_copy(self, prof: BwrapProfile) -> None:
        """An app about to get a home of its own for the first time: offer to bring its settings."""
        app = self._current_app
        if app is None or not (found := seed_home.offer(app, prof.home_mode)):
            return
        names = "\n".join(f"~/{p.relative_to(Path.home())}" for p in found)
        answer = QMessageBox.question(
            self,
            tr("Copy Current Settings?"),
            tr(
                "{name} will have a home of its own and starts with fresh settings there.\n\n"
                "Copy its current ones into it?\n{names}"
            ).format(name=app.name, names=names),
        )
        if answer == QMessageBox.StandardButton.Yes:
            try:
                seed_home.copy_settings(app)
            except OSError as exc:
                QMessageBox.warning(self, tr("Copy Current Settings?"), str(exc))

    def _keep_recommendation(self, prof: BwrapProfile) -> None:
        """Build the app's policy on the recommendation the settings came from, before they are saved."""
        if self._pending_recommendation:
            kind, _, preset = self._pending_recommendation.partition(":")
            recommend.extend(prof.app_id, preset, strict=kind == "recommended-strict")
            self._pending_recommendation = ""

    def _save_current_bwrap(self) -> None:
        prof = self._collect_bwrap_from_ui()
        if prof is None or self._current_app is None:
            return
        self._keep_recommendation(prof)
        self._offer_settings_copy(prof)
        save_bwrap_profile(prof)
        self._current_app.has_saved_bwrap = True
        self._current_app.bwrap_shares_net = prof.share_net
        self._current_app.bwrap_unshares_user = prof.unshare_user
        if self._current_app.is_bwrap_overridden:
            install_desktop_override(self._current_app, prof)
        self.refreshRequested.emit()
        notice(
            self,
            tr("Saved. {name} starts in it from now on").format(name=self._current_app.name)
            if self._current_app.is_bwrap_overridden
            else tr("Saved. It is used when you press Run Sandboxed"),
        )

    def _reset_current_bwrap(self) -> None:
        if self._current_app is None:
            return
        delete_bwrap_profile(self._current_app.app_id, self._current_app.desktop_filename)
        self._current_app.has_saved_bwrap = False
        self._current_app.is_bwrap_overridden = False
        self._current_app.bwrap_shares_net = True
        self._current_app.bwrap_unshares_user = False
        self.refreshRequested.emit()

    def _toggle_quick_network_cut(self) -> None:
        if self._current_app is not None and network_cut.toggle(self, self._current_app, self.db):
            self.refreshRequested.emit()

    def _on_desktop_override_toggled(self, checked: bool) -> None:
        if self._updating_bwrap or self._current_app is None:
            return
        prof = self._collect_bwrap_from_ui()
        if prof is None:
            return
        if checked:
            self._keep_recommendation(prof)
            self._offer_settings_copy(prof)
            install_desktop_override(self._current_app, prof)
            self._current_app.is_bwrap_overridden = True
            self._current_app.has_saved_bwrap = True
            self.refreshRequested.emit()
            notice(self, tr("{name} always starts in its sandbox now").format(name=self._current_app.name))
        else:
            remove_desktop_override(self._current_app.desktop_filename, app_id=self._current_app.app_id)
            self._current_app.is_bwrap_overridden = False
            self.refreshRequested.emit()

    def _verify_sandbox(self) -> None:
        from PySide6.QtWidgets import QDialog, QDialogButtonBox, QPlainTextEdit, QVBoxLayout

        from blocker.backends.sandbox_probe import format_results, run_probe

        prof = self._collect_bwrap_from_ui()
        if prof is None:
            return
        self.verify_bwrap_btn.setEnabled(False)
        try:
            results = run_off_gui_thread(run_probe, prof)
            text = format_results(results)
            failed = [r for r in results if r.status == "fail"]
            title = (
                trn("{n} limit doesn't hold", "{n} limits don't hold", len(failed)).format(n=len(failed))
                if failed
                else tr("Every limit holds")
            )
        except (OSError, RuntimeError) as exc:
            title, text = tr("The test couldn't run"), str(exc)
        finally:
            self.verify_bwrap_btn.setEnabled(True)
        dlg = QDialog(self)
        dlg.setWindowTitle(tr("Sandbox Test: {title}").format(title=title))
        lay = QVBoxLayout(dlg)
        view = QPlainTextEdit(text, dlg)
        view.setReadOnly(True)
        view.setFont(self.bwrap_cmd_view.font())
        view.setMinimumSize(620, 260)
        lay.addWidget(view)
        btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Close, dlg)
        btns.rejected.connect(dlg.reject)
        lay.addWidget(btns)
        dlg.exec()

    def _launch_sandboxed_now(self) -> None:
        prof = self._collect_bwrap_from_ui()
        if prof is None or self._current_app is None:
            return
        self._keep_recommendation(prof)
        save_bwrap_profile(prof)
        self._current_app.has_saved_bwrap = True
        try:
            sp = launch_in_bwrap(prof)
        except OSError as exc:
            QMessageBox.critical(self, tr("It Didn't Start"), tr("The sandbox couldn't start:\n{exc}").format(exc=exc))
            return

        def _check_early_exit() -> None:
            rc = sp.proc.poll()
            if rc is None or rc == 0:
                return
            self.refreshRequested.emit()
            noted = problems.open_problems(self.db.list_changes(limit=10, subject=prof.app_id), self._apps)
            if noted:  # the launcher has put it in History
                self.problemRequested.emit(noted[0].change.id)
                return
            QMessageBox.warning(
                self,
                tr("It Closed Right Away"),
                tr("{how}.").format(how=problems.how_it_ended(rc).capitalize()) + f"\n\n{sp.log_tail()}",
            )

        QTimer.singleShot(2500, _check_early_exit)

    # ------------------------------------------------------------------
    # AppArmor & UFW Tab Handlers
    # ------------------------------------------------------------------
    def _on_aa_profile_combo_changed(self) -> None:
        fname = self.aa_profile_cb.currentData()
        if fname and fname in self._profiles_by_file:
            self.aa_stack.setCurrentIndex(1)
            self.aa_editor.load_profile(self._profiles_by_file[fname])

    def _target_aa_profile_name_for_app(self, app: DesktopApp) -> tuple[str, Path]:
        if app.matched_apparmor:
            cur_fn = str(self.aa_profile_cb.currentData() or app.matched_apparmor[0])
            p = self._profiles_by_file.get(cur_fn)
            pname = p.profile_name if p else cur_fn.removesuffix(".apparmor.d")
            return pname, APPARMOR_DIR / cur_fn
        prof_name = (app.binary_name or app.app_id).replace("/", "_")
        target_file = APPARMOR_DIR / prof_name
        if target_file.exists():
            prof_name = f"blocker.{prof_name}"
            target_file = APPARMOR_DIR / prof_name
        return prof_name, target_file

    def _show_aa_generator_view(self) -> None:
        if self._current_app is None:
            return
        self._populate_aa_generator_for_app(self._current_app)
        self.aa_stack.setCurrentIndex(0)

    def _populate_aa_generator_for_app(self, app: DesktopApp) -> None:
        _prof_name, target_file = self._target_aa_profile_name_for_app(app)
        all_profs = list(self._profiles_by_file.values())
        suggestions = suggest_similar_profiles(app, all_profs, self._apps, limit=6)

        if app.matched_apparmor:
            self.aa_gen_banner.set_html(
                tr(
                    "<b>A new profile for {name}</b> in <code>{target_file}</code>. History can bring the current one "
                    "back."
                ).format(name=escape(app.name), target_file=escape(str(target_file)))
            )
            self.aa_back_to_editor_btn.setVisible(True)
        else:
            rec_note = (
                trn(
                    "Found <b>{n}</b> similar confined profile on this machine.",
                    "Found <b>{n}</b> similar confined profiles on this machine.",
                    len(suggestions),
                ).format(n=len(suggestions))
                if suggestions
                else tr("No similar app has one either, so this is Blocker's own template.")
            )
            self.aa_gen_banner.set_html(
                tr("<b>No AppArmor profile covers <code>{value}</code> yet.</b> {rec_note}").format(
                    value=escape(app.binary_path or app.exec_line), rec_note=rec_note
                )
            )
            self.aa_back_to_editor_btn.setVisible(False)

        self.aa_gen_source_cb.blockSignals(True)
        self.aa_gen_source_cb.clear()
        suggested_files: set[str] = set()
        for sug in suggestions:
            suggested_files.add(sug.profile.filename)
            self.aa_gen_source_cb.addItem(sug.label, f"clone:{sug.profile.filename}")

        self.aa_gen_source_cb.addItem(
            tr("Blocker's template for desktop apps"),
            "blocker_baseline",
        )

        exclude = set(app.matched_apparmor) | suggested_files
        other_donors = [p for p in all_profs if is_usable_donor_profile(p, exclude)]
        other_donors.sort(key=lambda p: p.filename.lower())
        for p in other_donors:
            self.aa_gen_source_cb.addItem(
                tr("{filename} [{value} · {value2}]").format(
                    filename=p.filename, value=p.origin.value, value2=p.mode.value
                ),
                f"clone:{p.filename}",
            )

        self.aa_gen_source_cb.setCurrentIndex(0)
        self.aa_gen_source_cb.blockSignals(False)
        self._refresh_aa_gen_preview()

    def _refresh_aa_gen_preview(self) -> None:
        if self._current_app is None:
            self.aa_gen_preview.clear()
            return
        app = self._current_app
        bin_path = app.binary_path
        if not bin_path or not bin_path.startswith("/"):
            self.aa_gen_preview.setPlainText(f"# Cannot resolve absolute executable path from: {app.exec_line}")
            return

        prof_name, target_file = self._target_aa_profile_name_for_app(app)
        preserve_hdr = ""
        if target_file.exists():
            preserve_hdr = target_file.read_text(encoding="utf-8", errors="replace")

        src = str(self.aa_gen_source_cb.currentData() or "blocker_baseline")
        if src.startswith("clone:"):
            donor_fn = src.removeprefix("clone:")
            donor = self._profiles_by_file.get(donor_fn)
            if donor is not None:
                text = adapt_profile_for_app(
                    donor,
                    app,
                    new_profile_name=prof_name,
                    mode=AppArmorMode.COMPLAIN,
                )
                self.aa_gen_preview.setPlainText(text)
                return

        text = build_confined_desktop_profile(
            profile_name=prof_name,
            attachment=bin_path,
            mode=AppArmorMode.COMPLAIN,
            local_include=f"local/{target_file.name}",
            preserve_header_from=preserve_hdr,
        )
        self.aa_gen_preview.setPlainText(text)

    def _generate_apparmor_profile_for_current_app(self) -> None:
        if self._current_app is None:
            return
        app = self._current_app
        bin_path = app.binary_path
        if not bin_path or not bin_path.startswith("/"):
            QMessageBox.warning(
                self,
                tr("No Program Found"),
                tr("Blocker can't tell which program '{exec_line}' starts.").format(exec_line=app.exec_line),
            )
            return

        prof_name, target_file = self._target_aa_profile_name_for_app(app)
        content = self.aa_gen_preview.toPlainText()
        if not content.strip():
            self._refresh_aa_gen_preview()
            content = self.aa_gen_preview.toPlainText()

        valid, err = run_off_gui_thread(validate_profile_text, content)
        if not valid:
            QMessageBox.critical(
                self, tr("The Profile Has an Error"), tr("apparmor_parser says:\n{err}").format(err=err)
            )
            return

        old_disk = target_file.read_text(encoding="utf-8", errors="replace") if target_file.exists() else ""
        src = str(self.aa_gen_source_cb.currentData() or "blocker_baseline")
        if src.startswith("clone:"):
            donor_fn = src.removeprefix("clone:")
            desc = f"Create/adapt AppArmor profile {target_file.name} for {app.name} from {donor_fn} (Complain)"
        else:
            desc = f"Create custom Blocker baseline profile {target_file.name} for {app.name} (Complain)"

        self.queue.stage(
            PrivilegedAction(
                kind="write_file",
                description=desc,
                target_path=str(target_file),
                old_content=old_disk,
                new_content=content,
            )
        )
        if has_aa_install():
            flags_path_str = str(AA_INSTALL_FLAGS_FILE)
            disk_flags_raw = (
                AA_INSTALL_FLAGS_FILE.read_text(encoding="utf-8", errors="replace")
                if AA_INSTALL_FLAGS_FILE.exists()
                else ""
            )
            queued_flags = next(
                (
                    a.new_content
                    for a in self.queue.actions
                    if a.kind == "write_file" and a.target_path == flags_path_str
                ),
                None,
            )
            base_flags_raw = disk_flags_raw if queued_flags is None else queued_flags
            new_flags_raw = update_blocker_flags_conf_text(base_flags_raw, target_file.name, AppArmorMode.COMPLAIN)
            if new_flags_raw != disk_flags_raw:
                self.queue.stage(
                    PrivilegedAction(
                        kind="write_file",
                        description=f"Persist {target_file.name} (complain) in aa-install flags.d/99-blocker.conf",
                        target_path=flags_path_str,
                        old_content=disk_flags_raw,
                        new_content=new_flags_raw,
                    )
                )
        self.queue.stage(
            PrivilegedAction(
                kind="reload_apparmor",
                description=f"Load AppArmor profile {prof_name} into kernel",
                target_path=str(target_file),
            )
        )
        self.reviewRequested.emit()

    def _show_network_signals(self, app: DesktopApp) -> None:
        signals = app.net_report.signals or [tr("Nothing seen so far.")]
        self.net_detail_lbl.setText("\n".join(f"• {signal}" for signal in signals))

    def _populate_app_ufw_tab(self, app: DesktopApp) -> None:
        self._show_network_signals(app)
        self._populate_inbound(app)
        clear_layout(self.ufw_presets_layout)

        preset_map = {p.name: p for p in self._ufw_state.app_presets}
        matched = [preset_map[n] for n in app.matched_ufw_presets if n in preset_map]

        if not matched:
            lbl = QLabel(tr("UFW has none for this app."))
            lbl.setWordWrap(True)
            self.ufw_presets_layout.addWidget(lbl)
            return

        for pr in matched:
            row_w = QWidget()
            rl = QHBoxLayout(row_w)
            rl.setContentsMargins(2, 2, 2, 2)
            info = QLabel(
                tr("<b>{name}</b> (<code>{ports}</code>) — {description}").format(
                    name=pr.name, ports=pr.ports, description=pr.description
                )
            )
            info.setWordWrap(True)
            rl.addWidget(info, stretch=1)

            for lbl_txt, act, peer in (
                ("Allow LAN", "allow", "192.168.0.0/16"),
                ("Allow All", "allow", "any"),
                ("Deny", "deny", "any"),
            ):
                b = QPushButton(lbl_txt)
                b.clicked.connect(lambda _=False, n=pr.name, a=act, p=peer: self._stage_app_ufw_preset(n, a, p))
                rl.addWidget(b)
            self.ufw_presets_layout.addWidget(row_w)

    def _populate_inbound(self, app: DesktopApp) -> None:
        """One row per listening port: where it listens, its usual service, the firewall's verdict."""
        clear_layout(self.inbound_layout)
        report = self._risk(app)[1]
        if not report.ports:
            lbl = QLabel(tr("Not listening for connections right now. Ports show up here while the app runs."))
            lbl.setWordWrap(True)
            self.inbound_layout.addWidget(lbl)
            return
        verdicts = {
            "allowed": (tr("Firewall lets it in"), "amber"),
            "open": (tr("No firewall rule needed: the firewall is off"), "red"),
            "unknown": (tr("Firewall can't be read"), "amber"),
            "blocked": (tr("Firewall blocks it"), "green"),
            "local": (tr("This machine only"), "gray"),
        }
        for port in report.ports:
            row_w = QWidget()
            rl = QHBoxLayout(row_w)
            rl.setContentsMargins(2, 2, 2, 2)
            where = {"local": tr("this machine only"), "network": tr("every network")}.get(port.scope, port.address)
            usual = ""
            if port.service is not None:
                usual = tr(" · usually {service}").format(service=escape(port.service.name))
                if port.expected is False:
                    usual += tr(" <i>(not what this app usually runs)</i>")
            text = tr("<b>{port}/{proto}</b> on {where}{usual}").format(
                port=port.port, proto=port.proto, where=escape(where), usual=usual
            )
            info = QLabel(text)
            info.setTextFormat(Qt.TextFormat.RichText)
            info.setWordWrap(True)
            info.setToolTip(port.rule)
            rl.addWidget(info, stretch=1)
            vtxt, vvar = verdicts.get(port.firewall, (port.firewall, "gray"))
            rl.addWidget(StatusBadge(vtxt, vvar))
            if port.in_policy:
                rl.addWidget(StatusBadge(tr("In policy"), "blue"))
            elif port.scope != "local" and not port.discovery:
                b = QPushButton(tr("Allow in Policy"))
                b.setToolTip(tr("Adds this port to the app's policy; the plan then opens it in the firewall if needed"))
                b.clicked.connect(lambda _=False, a=app, pt=port: self._allow_inbound(a, pt.port, pt.proto))
                rl.addWidget(b)
            self.inbound_layout.addWidget(row_w)

    def _allow_inbound(self, app: DesktopApp, port: int, proto: str) -> None:
        from blocker import policy
        from blocker.policy_render import add_user_inbound

        try:
            add_user_inbound(app.app_id, {"port": port, "proto": proto})
        except (policy.PolicyError, OSError) as exc:
            QMessageBox.warning(self, tr("Couldn't Change the Policy"), str(exc))
            return
        self.refreshRequested.emit()

    def _stage_app_ufw_preset(self, preset_name: str, action: str, peer: str) -> None:
        argv = build_ufw_add_argv(
            action=action,
            direction="in",
            peer_addr=peer,
            app_preset=preset_name,
            comment=f"Blocker: {preset_name}",
        )
        scope = "Anywhere" if peer == "any" else peer
        self.queue.stage(
            PrivilegedAction(
                kind="ufw_cmd",
                description=f"UFW {action.upper()} '{preset_name}' from {scope}",
                argv=argv,
            )
        )
        self.reviewRequested.emit()
