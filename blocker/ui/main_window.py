"""Main workbench window for Blocker with left rail, optional ephemeral eBPF monitor, and SQLite rollback."""

from __future__ import annotations

import importlib.util
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path

from PySide6.QtCore import QEvent, QSize, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QCloseEvent, QFont, QIcon, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from blocker import APP_NAME, __version__, policy_render, review, settings
from blocker.backends import launcher_exec, log_digest, netmon_client, userns
from blocker.backends.apparmor import (
    is_apparmor_d_in_repos,
    is_apparmor_service_active,
    load_all_profiles,
    scan_running_processes,
)
from blocker.backends.audit_log import audit_log_state
from blocker.backends.bwrap import is_bwrap_available
from blocker.backends.coverage import apply_coverage
from blocker.backends.desktop_apps import discover_desktop_apps
from blocker.backends.enforce_advisor import (
    ProfileComplaintStats,
    scan_complain_activity,
    update_observed_profile_runs,
)
from blocker.backends.firewall import detect_firewall_backend
from blocker.backends.firewalld import FirewalldState, load_firewalld_state
from blocker.backends.history_db import ChangeRecord, HistoryDB, read_recent_ufw_blocks
from blocker.backends.inbound import FirewallView
from blocker.backends.log_tuner import AppArmorLogSuggestion, scan_apparmor_log_suggestions
from blocker.backends.mac import MacSupport, detect_mac_support
from blocker.backends.net_intel import (
    analyze_app_network,
    load_observed_history,
    scan_live_sockets_by_exe,
)
from blocker.backends.networks import NetworkView, load_network_view
from blocker.backends.polkit import ChangeQueue
from blocker.backends.risk import Risk, app_risk, protection_label
from blocker.backends.system_posture import SystemPostureReport, collect_system_posture
from blocker.backends.ufw import load_ufw_state
from blocker.backends.unused_apps import UnusedReport, analyze_unused_apps
from blocker.i18n import tr, trn
from blocker.models import AppArmorProfile, DesktopApp, EbpfExeTraffic, UfwState, format_bytes
from blocker.plan import LAYER_LABELS, Plan, build_plan
from blocker.ui import theme
from blocker.ui.app_page import ApplicationsPage
from blocker.ui.apparmor_page import AppArmorPage
from blocker.ui.audit_log_dialog import LogInfo, free_space_mb
from blocker.ui.diff_dialog import ReviewChangesDialog
from blocker.ui.ebpf_client import EbpfMonitorClient
from blocker.ui.history_page import HistoryPage
from blocker.ui.posture_page import SystemPosturePage
from blocker.ui.radar_page import NetworkRadarPage
from blocker.ui.review_page import SEEN_KEY, ReviewPage
from blocker.ui.ufw_page import UfwPage
from blocker.ui.unused_page import UnusedAppsPage

# The pages in the side bar: label, icon (names for Breeze first, then what Adwaita has), page number
NAV_ITEMS: tuple[tuple[str, tuple[str, ...], int], ...] = (
    ("Review", ("view-task", "task-due"), 7),
    ("Applications", ("applications-all", "view-app-grid"), 0),
    ("Unused Apps", ("user-trash",), 6),
    ("Network Radar", ("network-workgroup",), 1),
    ("AppArmor Policies", ("security-medium",), 2),
    ("Firewall", ("preferences-security-firewall", "firewall-config", "network-vpn"), 3),
    ("History & Rollback", ("edit-undo",), 4),
    ("System Posture", ("security-high",), 5),
)


@dataclass
class _SystemStateSnapshot:
    lsm_ok: bool
    svc_ok: bool
    svc_state: str
    profiles: list[AppArmorProfile]
    mac: MacSupport
    ufw_state: UfwState
    apps: list[DesktopApp]
    bwrap_ok: bool
    bwrap_blocked: bool
    complain_activity: dict[str, ProfileComplaintStats]
    observed_runs: dict[str, float]
    log_suggestions: dict[str, list[AppArmorLogSuggestion]]
    ufw_blocks: list[str]
    changes: list[ChangeRecord]
    posture: SystemPostureReport
    aa_d_in_repo: bool
    firewall_backend: str
    firewalld_state: FirewalldState | None = None
    networks: NetworkView | None = None
    log_info: LogInfo | None = None
    plan: Plan | None = None  # None: the plan could not be worked out
    unused_report: UnusedReport = field(default_factory=UnusedReport)
    risks: dict[str, Risk] = field(default_factory=dict)


def _log_info() -> LogInfo:
    """AppArmor log facts for the AppArmor page (systemctl and file reads: worker thread only)."""
    now = time.time()
    digest = log_digest.update()  # cached: the complain scan just read the log
    return LogInfo(
        state=audit_log_state(),
        watched_since=digest.watched_since(now),
        loss=digest.recent_loss(now - 7 * 86400),
        background=log_digest.background_enabled(),
        growth_mb_day=log_digest.growth_per_day(),
        free_mb=free_space_mb(),
        loud=log_digest.loud_profiles(digest, now),
    )


class _StateRefreshWorker(QThread):
    """Collects AppArmor, UFW, journalctl, ELF, xattr, and Polkit state off the GUI thread."""

    snapshotReady = Signal(object)
    cardsReady = Signal(object, object)  # review.Facts, its cards

    def __init__(
        self,
        db_path: Path,
        ebpf_traffic: dict[str, EbpfExeTraffic] | None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._db_path = db_path
        self._ebpf_traffic = ebpf_traffic

    def run(self) -> None:
        with policy_render.steady_store():
            self._collect()

    def _collect(self) -> None:
        launcher_exec.upgrade_entries()  # entries from older versions: let them outlive Blocker too
        worker_db = HistoryDB(self._db_path)
        worker_db.scan_system_for_problematic_changes()

        mac = detect_mac_support()
        # Without a usable AppArmor nothing AppArmor-related is read or shown; Bubblewrap stands alone
        lsm_ok = mac.apparmor
        svc_ok, svc_state = is_apparmor_service_active() if mac.apparmor else (False, "")
        profiles = load_all_profiles() if mac.apparmor else []
        ufw_state = load_ufw_state()
        running_map = scan_running_processes()
        apps = discover_desktop_apps(
            profiles,
            ufw_state.app_presets,
            running_map,
            ebpf_traffic=self._ebpf_traffic,
        )
        apply_coverage(apps)  # instances of wrapped apps running outside their sandbox
        bwrap_ok = is_bwrap_available()
        bwrap_blocked = userns.blocked()
        complain_activity = scan_complain_activity(window_days=7) if mac.apparmor else {}
        observed_runs = update_observed_profile_runs(running_map, profiles) if mac.apparmor else {}
        log_suggestions = scan_apparmor_log_suggestions(window_days=7) if mac.apparmor else {}
        ufw_blocks = read_recent_ufw_blocks(limit=25)
        changes = worker_db.list_changes(limit=300)
        posture = collect_system_posture()
        aa_d_in_repo = is_apparmor_d_in_repos() if mac.apparmor else False
        firewall_backend = detect_firewall_backend()
        firewalld_state = load_firewalld_state() if firewall_backend == "firewalld" else None
        log_info = _log_info() if mac.apparmor else None
        networks = load_network_view()
        view = FirewallView(backend=firewall_backend, ufw=ufw_state, firewalld=firewalld_state, networks=networks)
        profiles_by_file = {p.filename: p for p in profiles}
        try:
            plan = build_plan(apps, profiles_by_file, bwrap_ok=bwrap_ok, bwrap_blocked=bwrap_blocked, firewall=view)
        except Exception:
            logging.getLogger(__name__).exception("Could not work out the plan")
            plan = None
        try:
            risks = {a.app_id: app_risk(a, profiles_by_file, view, apparmor=mac.apparmor)[0] for a in apps}
            unused_report = analyze_unused_apps(apps, risks)
        except Exception:
            logging.getLogger(__name__).exception("Could not analyze unused apps")
            risks, unused_report = {}, UnusedReport()

        self.snapshotReady.emit(
            _SystemStateSnapshot(
                mac=mac,
                lsm_ok=lsm_ok,
                svc_ok=svc_ok,
                svc_state=svc_state,
                profiles=profiles,
                ufw_state=ufw_state,
                apps=apps,
                bwrap_ok=bwrap_ok,
                bwrap_blocked=bwrap_blocked,
                complain_activity=complain_activity,
                observed_runs=observed_runs,
                log_suggestions=log_suggestions,
                ufw_blocks=ufw_blocks,
                changes=changes,
                posture=posture,
                aa_d_in_repo=aa_d_in_repo,
                firewall_backend=firewall_backend,
                firewalld_state=firewalld_state,
                networks=networks,
                log_info=log_info,
                plan=plan,
                unused_report=unused_report,
                risks=risks,
            )
        )
        facts = review.Facts(
            apps=apps,
            profiles=profiles_by_file,
            labels={a.app_id: protection_label(a, profiles_by_file, apparmor=mac.apparmor) for a in apps},
            risks=risks,
            report=unused_report,
            plan=plan,
            activity=complain_activity,
            observed_runs=observed_runs,
            bwrap_ok=bwrap_ok,
            bwrap_blocked=bwrap_blocked,
        )
        try:
            self.cardsReady.emit(facts, review.cards(facts))
        except Exception:
            logging.getLogger(__name__).exception("Could not work out what to review")


class _NetTickWorker(QThread):
    """Recomputes per-app network exposure from /proc and eBPF counters off the GUI thread."""

    reportsReady = Signal(object)

    def __init__(self, apps, profiles_by_file, ebpf_map, elf_cache, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._apps = list(apps)
        self._profiles_by_file = profiles_by_file
        self._ebpf_map = dict(ebpf_map)
        self._elf_cache = elf_cache

    def run(self) -> None:
        live_sockets = scan_live_sockets_by_exe()
        observed = load_observed_history()
        reports = {
            app.app_id: analyze_app_network(
                app=app,
                profiles_by_file=self._profiles_by_file,
                live_sockets=live_sockets,
                observed_history=observed,
                elf_cache=self._elf_cache,
                ebpf_traffic=self._ebpf_map,
            )
            for app in self._apps
        }
        self.reportsReady.emit(reports)


class MainWindow(QMainWindow):
    """Primary KDE/Qt6 workbench window for Blocker."""

    def __init__(self, db: HistoryDB | None = None) -> None:
        super().__init__()
        self._mac = MacSupport(apparmor=True)
        self.setWindowTitle(tr("{app_name} — App Permissions").format(app_name=APP_NAME))
        icon_svg = Path(__file__).resolve().parents[1] / "icons" / "blocker.svg"
        if icon_svg.is_file():
            self.setWindowIcon(QIcon(str(icon_svg)))
        else:
            self.setWindowIcon(QIcon.fromTheme("security-high"))
        self.resize(1340, 850)

        self.db = db or HistoryDB()
        self.queue = ChangeQueue(db=self.db)
        self.queue.subscribe(self._on_queue_updated)

        self.ebpf = EbpfMonitorClient(self)
        self.ebpf.stateChanged.connect(self._on_ebpf_state_changed)
        self.ebpf.trafficUpdated.connect(self._on_ebpf_tick)
        app_inst = QApplication.instance()
        if app_inst is not None:
            app_inst.aboutToQuit.connect(self._shutdown_workers)

        self._cached_profiles: list[AppArmorProfile] = []
        self._cached_ufw = UfwState()
        self._cached_apps: list[DesktopApp] = []
        self._cached_plan: Plan | None = None
        self._restyle_pending = False
        self._elf_cache: dict[str, tuple[list[str], bool]] = {}
        self._net_worker: _NetTickWorker | None = None
        self._refresh_worker: _StateRefreshWorker | None = None
        self._refresh_queued = False
        self._closing = False

        central = QWidget(self)
        self.setCentralWidget(central)
        outer_h = QHBoxLayout(central)
        outer_h.setContentsMargins(0, 0, 0, 0)
        outer_h.setSpacing(0)

        # ================= LEFT VERTICAL NAVIGATION RAIL =================
        rail = QFrame(central)
        rail.setObjectName("BlockerNavRail")
        rail.setFixedWidth(204)
        rl = QVBoxLayout(rail)
        rl.setContentsMargins(10, 14, 10, 12)
        rl.setSpacing(6)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(8)
        logo_lbl = QLabel()
        if icon_svg.is_file():
            logo_lbl.setPixmap(QIcon(str(icon_svg)).pixmap(26, 26))
        brand_row.addWidget(logo_lbl)

        brand_txt = QLabel(APP_NAME)
        bf = brand_txt.font()
        bf.setPointSize(bf.pointSize() + 3)
        bf.setWeight(QFont.Weight.Bold)
        brand_txt.setFont(bf)
        brand_txt.setStyleSheet("background: transparent;")
        brand_row.addWidget(brand_txt)
        brand_row.addStretch(1)
        rl.addLayout(brand_row)

        ver_sub = QLabel(tr("v{version} · App Permissions").format(version=__version__))
        vf = ver_sub.font()
        vf.setPointSize(max(8, vf.pointSize() - 2))
        ver_sub.setFont(vf)
        self._ver_sub = ver_sub
        rl.addWidget(ver_sub)

        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self._first_page = 0 if settings.get(SEEN_KEY, False) else 7  # the first start explains itself

        self._history_nav_btn: QPushButton | None = None
        self._aa_nav_btn: QPushButton | None = None
        for label, _icons, idx in NAV_ITEMS:
            btn = QPushButton(f"  {label.replace('&', '&&')}")
            btn.setIconSize(QSize(18, 18))
            btn.setCheckable(True)
            btn.setAccessibleName(label)
            if idx == self._first_page:
                btn.setChecked(True)
            btn.clicked.connect(lambda _=False, p=idx: self.switch_to_page(p))
            self.nav_group.addButton(btn, idx)
            rl.addWidget(btn)
            if idx == 7:
                self._review_nav_btn = btn
            if idx == 4:
                self._history_nav_btn = btn
            if idx == 2:
                self._aa_nav_btn = btn

        rl.addStretch(1)

        telem_frame = QFrame(rail)
        telem_frame.setObjectName("RailTelem")
        self._telem_frame = telem_frame
        tl = QVBoxLayout(telem_frame)
        tl.setContentsMargins(9, 8, 9, 8)
        tl.setSpacing(3)

        self.rail_lsm_lbl = QLabel(tr("AppArmor: …"))
        self.rail_ufw_lbl = QLabel(tr("UFW: …"))
        self.rail_bwrap_lbl = QLabel(tr("bwrap: …"))
        self.rail_platform_lbl = QLabel(tr("Platform: …"))
        self.rail_ebpf_lbl = QLabel(tr("○ Live Monitor: Idle"))
        self.rail_plan_lbl = QLabel(tr("Policy: …"))
        self.rail_plan_lbl.setTextFormat(Qt.TextFormat.RichText)
        self.rail_plan_lbl.linkActivated.connect(lambda _href: self._open_plan_dialog())
        for lbl in (
            self.rail_plan_lbl,
            self.rail_lsm_lbl,
            self.rail_ufw_lbl,
            self.rail_bwrap_lbl,
            self.rail_platform_lbl,
            self.rail_ebpf_lbl,
        ):
            sf = lbl.font()
            sf.setPointSize(max(8, sf.pointSize() - 1))
            lbl.setFont(sf)
            lbl.setWordWrap(True)
            lbl.setStyleSheet("background: transparent;")
            tl.addWidget(lbl)
        rl.addWidget(telem_frame)

        # Not there while the monitor is always on: that is set once, and turned off on Network Radar
        self.rail_ebpf_btn = QPushButton(tr("▶ Start Network Monitor"))
        self.rail_ebpf_btn.setToolTip(tr("Counts traffic per program, always or only while Blocker is open"))
        self.rail_ebpf_btn.setVisible(not netmon_client.running())
        self.rail_ebpf_btn.clicked.connect(self.toggle_ebpf_monitor)
        rl.addWidget(self.rail_ebpf_btn)

        from blocker.suggestions import mcp_enabled

        self.rail_ai_cb = QCheckBox(tr("Enable MCP"))
        self.rail_ai_cb.setAccessibleName(tr("Enable the blocker-mcp server for AI suggestions"))
        self.rail_ai_cb.setToolTip(
            tr(
                "Turns on the optional blocker-mcp server for your AI assistant (off by default).\n"
                'Its suggestions show up as "✦ AI suggestion" in the Applications list. You review each\n'
                "one's diff and accept or dismiss it individually; nothing is ever accepted in bulk."
            )
        )
        self.rail_ai_cb.setChecked(mcp_enabled())
        self.rail_ai_cb.toggled.connect(self._on_ai_toggled)
        rl.addWidget(self.rail_ai_cb)

        self.refresh_btn = QPushButton(tr("↻ Refresh State (F5)"))
        self.refresh_btn.setAccessibleName(tr("Refresh system state"))
        self.refresh_btn.clicked.connect(self.reload_system_state)
        rl.addWidget(self.refresh_btn)

        self._rail = rail
        self._rail_layout = rl
        self._fit_rail()
        outer_h.addWidget(rail)

        # ================= RIGHT CONTENT COLUMN =================
        right_col = QWidget(central)
        rc_l = QVBoxLayout(right_col)
        rc_l.setContentsMargins(0, 0, 0, 0)
        rc_l.setSpacing(0)

        self.pending_bar = QFrame(right_col)
        self.pending_bar.setObjectName("PendingBar")
        pb_l = QHBoxLayout(self.pending_bar)
        pb_l.setContentsMargins(14, 7, 14, 7)
        pb_l.setSpacing(10)

        self.pending_lbl = QLabel(tr("0 privileged changes staged"))
        pb_l.addWidget(self.pending_lbl, stretch=1)

        discard_btn = QPushButton(tr("Discard"))
        discard_btn.clicked.connect(self.queue.clear)
        pb_l.addWidget(discard_btn)

        review_btn = QPushButton(tr("Review && Apply…"))
        review_btn.setStyleSheet("QPushButton { font-weight: bold; padding: 5px 14px; }")
        review_btn.clicked.connect(self._open_review_dialog)
        pb_l.addWidget(review_btn)

        self.pending_bar.setVisible(False)
        rc_l.addWidget(self.pending_bar)

        self.stack = QStackedWidget(right_col)
        self.app_page = ApplicationsPage(queue=self.queue, db=self.db, parent=self.stack)
        self.radar_page = NetworkRadarPage(parent=self.stack)
        self.apparmor_page = AppArmorPage(queue=self.queue, parent=self.stack)
        self.ufw_page = UfwPage(queue=self.queue, parent=self.stack)
        self.ufw_page.networksChanged.connect(self.reload_system_state)
        self.history_page = HistoryPage(db=self.db, queue=self.queue, parent=self.stack)
        self.posture_page = SystemPosturePage(parent=self.stack)
        self.unused_page = UnusedAppsPage(parent=self.stack)
        self.review_page = ReviewPage(queue=self.queue, parent=self.stack)

        self.app_page.refreshRequested.connect(self.reload_system_state)
        self.app_page.reviewRequested.connect(self._open_review_dialog)
        self.apparmor_page.editor.reviewRequested.connect(self._open_review_dialog)
        self.radar_page.refreshRequested.connect(self.reload_system_state)
        self.radar_page.inspectAppRequested.connect(self._jump_to_app_in_workbench)
        self.radar_page.toggleEbpfRequested.connect(self.toggle_ebpf_monitor)
        self.history_page.stateRestored.connect(self.reload_system_state)
        self.posture_page.refreshRequested.connect(self.reload_system_state)
        self.unused_page.refreshRequested.connect(self.reload_system_state)
        self.review_page.refreshRequested.connect(self.reload_system_state)
        self.review_page.countChanged.connect(self._on_review_count)
        self.unused_page.inspectAppRequested.connect(self._jump_to_app_in_workbench)

        self.stack.addWidget(self.app_page)
        self.stack.addWidget(self.radar_page)
        self.stack.addWidget(self.apparmor_page)
        self.stack.addWidget(self.ufw_page)
        self.stack.addWidget(self.history_page)
        self.stack.addWidget(self.posture_page)
        self.stack.addWidget(self.unused_page)
        self.stack.addWidget(self.review_page)
        self.stack.setCurrentIndex(self._first_page)
        rc_l.addWidget(self.stack, stretch=1)
        self._apply_mac_support(detect_mac_support())  # before the first snapshot, so nothing flashes

        outer_h.addWidget(right_col, stretch=1)
        self._apply_chrome_style()

        refresh_act = QAction(tr("Refresh"), self)
        refresh_act.setShortcut(QKeySequence.StandardKey.Refresh)
        refresh_act.triggered.connect(self.reload_system_state)
        self.addAction(refresh_act)

        self._init_timer = QTimer(self)
        self._init_timer.setSingleShot(True)
        self._init_timer.timeout.connect(self.reload_system_state)
        self._init_timer.start(0)
        QTimer.singleShot(0, self.ebpf.connect_service)

    def _shutdown_workers(self) -> None:
        self._closing = True
        self._init_timer.stop()
        self.ebpf.stop()
        self.ebpf.wait()
        if self._refresh_worker is not None and self._refresh_worker.isRunning():
            self._refresh_worker.wait(5000)
        if self._net_worker is not None and self._net_worker.isRunning():
            self._net_worker.wait(5000)

    def closeEvent(self, event: QCloseEvent) -> None:
        self._shutdown_workers()
        super().closeEvent(event)

    def _on_ai_toggled(self, enabled: bool) -> None:
        from blocker.suggestions import set_mcp_enabled

        set_mcp_enabled(enabled)
        if not enabled:
            msg = tr("MCP suggestions off: blocker-mcp refuses all requests")
        elif importlib.util.find_spec("mcp") is None:
            msg = tr(
                "MCP suggestions enabled, but optional 'mcp' package isn't installed "
                "(install python-mcp or blocker[mcp])"
            )
        else:
            msg = tr(
                "MCP suggestions on: add blocker-mcp to your AI client; suggestions appear in the app list for review"
            )
        self.statusBar().showMessage(msg, 6000)
        self.app_page._apply_filter()

    def toggle_ebpf_monitor(self) -> None:
        if self.ebpf.always_on:
            if self._ask_monitor(
                tr("Turn Off the Network Monitor?"),
                tr("It stops counting traffic per app, now and after a restart. The daily totals so far are kept."),
                [tr("Turn Off")],
            ):
                self.ebpf.set_always_on(False)
        elif self.ebpf.is_running:
            self.ebpf.stop()
        elif not netmon_client.installed():
            self.ebpf.start()
        else:
            choice = self._ask_monitor(
                tr("Start the Network Monitor?"),
                tr(
                    "It counts how much each program sends and receives, never what or to whom.\n\n"
                    "Kept on, it runs as a small system service, remembers daily totals for 90 days, and "
                    "Blocker knows which apps use the network even when it is closed."
                ),
                [tr("Keep It On"), tr("Only While Blocker Is Open")],
            )
            if choice == 1:
                self.ebpf.set_always_on(True)
            elif choice == 2:
                self.ebpf.start()

    def _ask_monitor(self, title: str, text: str, choices: list[str]) -> int:
        """1 for the first choice, 2 for the second, 0 for Cancel."""
        box = QMessageBox(QMessageBox.Icon.Question, title, text, parent=self)
        buttons = [box.addButton(c, QMessageBox.ButtonRole.AcceptRole) for c in choices]
        box.addButton(QMessageBox.StandardButton.Cancel)
        box.exec()
        return next((i for i, b in enumerate(buttons, 1) if box.clickedButton() is b), 0)

    def _on_ebpf_state_changed(self, running: bool, msg: str) -> None:
        tx_r, rx_r = self.ebpf.total_rates
        self.radar_page.set_ebpf_state(running, msg, tx_r, rx_r, always_on=self.ebpf.always_on)
        self.rail_ebpf_btn.setVisible(not self.ebpf.always_on)
        if running:
            self.rail_ebpf_lbl.setText(tr("● Live Monitor: Active"))
            self.rail_ebpf_btn.setText(tr("■ Stop Network Monitor"))
        else:
            self.rail_ebpf_lbl.setText(tr("○ Live Monitor: Idle"))
            self.rail_ebpf_btn.setText(tr("▶ Start Network Monitor"))
        self.rail_ebpf_lbl.setToolTip(msg)

    def _on_ebpf_tick(self) -> None:
        """Lightweight 1s refresh updating network exposure without re-reading /etc/apparmor.d."""
        tx_r, rx_r = self.ebpf.total_rates
        self.rail_ebpf_lbl.setText(
            tr("● Live Monitor: ↑{tx_r}/s ↓{rx_r}/s").format(tx_r=format_bytes(tx_r), rx_r=format_bytes(rx_r))
        )
        self.radar_page.set_ebpf_state(True, "", tx_r, rx_r, always_on=self.ebpf.always_on)

        if not self._cached_apps or self._closing:
            return
        if self._net_worker is not None and self._net_worker.isRunning():
            return  # previous tick still scanning /proc: skip rather than queue up
        prof_map = {p.filename: p for p in self._cached_profiles}
        worker = _NetTickWorker(self._cached_apps, prof_map, self.ebpf.traffic_by_exe, self._elf_cache, parent=self)
        worker.reportsReady.connect(self._apply_net_reports)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(self._on_net_worker_finished)
        self._net_worker = worker
        worker.start()

    def _on_net_worker_finished(self) -> None:
        self._net_worker = None

    def _apply_net_reports(self, reports: dict) -> None:
        for app in self._cached_apps:
            if app.app_id in reports:
                app.net_report = reports[app.app_id]
        self.radar_page.set_data(self._cached_apps, self._cached_profiles)
        if self.stack.currentIndex() == 0:
            self.app_page.set_data(self._cached_apps, self._cached_profiles, self._cached_ufw)

    def _apply_chrome_style(self) -> None:
        """Rail, selected page and pending bar in the desktop's own colours (and its accent)."""
        self._rail.setStyleSheet(
            f"QFrame#BlockerNavRail {{ background-color: {theme.tint(0.05)}; "
            f"border-right: 1px solid {theme.hairline()}; }}"
        )
        self._telem_frame.setStyleSheet(
            f"QFrame#RailTelem {{ background-color: {theme.tint(0.03)}; border: 1px solid {theme.hairline()}; "
            "border-radius: 6px; }"
        )
        self._ver_sub.setStyleSheet(f"color: {theme.muted()}; padding-bottom: 8px; background: transparent;")
        accent = theme.accent_text()
        nav_css = (
            "QPushButton { text-align: left; padding: 9px 12px; border-radius: 6px; border: 1px solid transparent; }"
            f"QPushButton:checked {{ font-weight: bold; background-color: {theme.accent_soft()}; "
            f"color: {accent}; border: 1px solid {accent}; }}"
        )
        for btn in self.nav_group.buttons():
            btn.setStyleSheet(nav_css)
        for _label, icons, idx in NAV_ITEMS:
            self.nav_group.button(idx).setIcon(theme.icon(*icons))
        p_bg, p_fg = theme.tone("amber")
        self.pending_bar.setStyleSheet(
            f"QFrame#PendingBar {{ background-color: {p_bg}; border-bottom: 1px solid {p_fg}; }}"
        )
        self.pending_lbl.setStyleSheet(f"color: {p_fg}; font-weight: bold; background: transparent;")

    def event(self, event) -> bool:
        if event.type() in (QEvent.Type.ApplicationFontChange, QEvent.Type.Show):
            QTimer.singleShot(0, self._fit_rail)  # fonts and styles settle after construction
        if event.type() == QEvent.Type.ApplicationPaletteChange and not self._restyle_pending:
            # The KDE colour scheme or accent changed while running: restyle once events settle.
            # Only top-level windows hear about it, so this window restyles everything inside it.
            self._restyle_pending = True
            QTimer.singleShot(0, self._restyle_for_palette)
        return super().event(event)

    def _restyle_for_palette(self) -> None:
        self._restyle_pending = False
        self._apply_chrome_style()
        theme.repolish(self)
        if self._cached_apps:  # table cells carry colours set when they were filled
            self.radar_page.set_data(self._cached_apps, self._cached_profiles)
            self.app_page.set_data(self._cached_apps, self._cached_profiles, self._cached_ufw)
        self.reload_system_state()  # history, posture and the AppArmor list repaint on the refresh

    def _fit_rail(self) -> None:
        """Size the rail to its widest control so labels never clip at larger fonts or display scaling."""
        m = self._rail_layout.contentsMargins()
        controls = [self.rail_ai_cb, self.refresh_btn, self.rail_ebpf_btn, *self.nav_group.buttons()]
        widest = max(w.sizeHint().width() for w in controls)
        self._rail.setFixedWidth(max(204, widest + m.left() + m.right()))

    def _apply_mac_support(self, mac: MacSupport) -> None:
        """Show AppArmor features only where AppArmor is usable; Bubblewrap and UFW always stay."""
        self._mac = mac
        if self._aa_nav_btn is not None:
            self._aa_nav_btn.setVisible(mac.apparmor)
        self.rail_lsm_lbl.setVisible(mac.apparmor)
        self.app_page.set_apparmor_available(mac.apparmor)
        self.ufw_page.set_apparmor_available(mac.apparmor)
        self.history_page.set_apparmor_available(mac.apparmor)
        if not mac.apparmor and self.stack.currentWidget() is self.apparmor_page:
            self.switch_to_page(0)

    def _on_review_count(self, n: int) -> None:
        text = tr("Review")
        self._review_nav_btn.setText(f"  {text} ({n})" if n else f"  {text}")

    def switch_to_page(self, index: int) -> None:
        if index == 2 and not self._mac.apparmor:
            index = 0
        if 0 <= index < self.stack.count():
            self.stack.setCurrentIndex(index)
            btn = self.nav_group.button(index)
            if btn is not None:
                btn.setChecked(True)

    def _jump_to_app_in_workbench(self, app_id: str) -> None:
        self.switch_to_page(0)
        self.app_page.select_app_by_id(app_id)

    def reload_system_state(self) -> None:
        if self._closing:
            return
        if self._refresh_worker is not None and self._refresh_worker.isRunning():
            self._refresh_queued = True
            return

        self._refresh_queued = False
        self.refresh_btn.setEnabled(False)
        self.refresh_btn.setText(tr("↻ Refreshing…"))
        self.statusBar().showMessage(tr("Refreshing AppArmor, UFW, privileges, and history…"))

        ebpf_map = dict(self.ebpf.traffic_by_exe) if self.ebpf.is_running else None
        worker = _StateRefreshWorker(self.db.path, ebpf_map, parent=self)
        worker.snapshotReady.connect(self._apply_state_snapshot)
        worker.cardsReady.connect(self.review_page.set_cards)
        worker.finished.connect(self._on_refresh_worker_finished)
        worker.finished.connect(worker.deleteLater)
        self._refresh_worker = worker
        worker.start()

    def _on_refresh_worker_finished(self) -> None:
        self._refresh_worker = None
        self.refresh_btn.setEnabled(True)
        self.refresh_btn.setText(tr("↻ Refresh State (F5)"))
        if self._refresh_queued:
            self._refresh_queued = False
            self.reload_system_state()

    def _apply_state_snapshot(self, snap: _SystemStateSnapshot) -> None:
        profiles = snap.profiles
        ufw_state = snap.ufw_state
        apps = snap.apps
        changes = snap.changes

        self._cached_profiles = profiles
        self._cached_ufw = ufw_state
        self._cached_apps = apps
        self._cached_plan = snap.plan
        self._show_plan_state(snap.plan)
        self._apply_mac_support(snap.mac)
        self.apparmor_page.editor.set_apparmor_d_in_repo(snap.aa_d_in_repo)
        self.app_page.aa_editor.set_apparmor_d_in_repo(snap.aa_d_in_repo)

        repo_n = sum(1 for p in profiles if p.is_repo_owned)
        self.rail_lsm_lbl.setText(
            tr("● AppArmor: {value} ({repo_n} repo)").format(value="On" if snap.lsm_ok else "Off", repo_n=repo_n)
        )
        self.rail_lsm_lbl.setToolTip(
            tr("apparmor.service: {svc_state} ({n_profiles} total files)").format(
                svc_state=snap.svc_state, n_profiles=len(profiles)
            )
        )

        ufw_on = ufw_state.service_active and ufw_state.enabled_in_conf
        fwd = snap.firewalld_state
        if fwd is not None and fwd.running:
            self.rail_ufw_lbl.setText(tr("● firewalld: {default_zone}").format(default_zone=fwd.default_zone))
        else:
            self.rail_ufw_lbl.setText(
                tr("● UFW: {value} ({n_rules} rules)").format(
                    value="Active" if ufw_on else "Off", n_rules=len(ufw_state.rules)
                )
            )
        self.rail_bwrap_lbl.setText(
            tr("● bwrap: {value}").format(
                value=tr("Missing") if not snap.bwrap_ok else tr("Blocked") if snap.bwrap_blocked else tr("Ready")
            )
        )
        sb_dot = "●" if snap.posture.secure_boot_variant == "green" else "○"
        self.rail_platform_lbl.setText(
            tr("{sb_dot} SB: {secure_boot_state} · {tpm_state}").format(
                sb_dot=sb_dot, secure_boot_state=snap.posture.secure_boot_state, tpm_state=snap.posture.tpm_state
            )
        )
        self.rail_platform_lbl.setToolTip(
            tr("Lockdown: {lockdown_state} · Boot: {boot_mode}").format(
                lockdown_state=snap.posture.lockdown_state, boot_mode=snap.posture.boot_mode
            )
        )

        self.history_page.apply_history_snapshot(changes, snap.ufw_blocks)
        prob_n = sum(1 for c in changes if c.status == "problematic" and c.can_revert)
        if self._history_nav_btn is not None:
            if prob_n > 0:
                self._history_nav_btn.setText(tr("  History && Rollback ({prob_n}⚠)").format(prob_n=prob_n))
            else:
                self._history_nav_btn.setText(tr("  History && Rollback"))
            self._fit_rail()

        self.app_page.set_firewall(snap.firewall_backend, snap.firewalld_state, snap.networks)
        self.app_page.set_data(
            apps,
            profiles,
            ufw_state,
            complain_activity=snap.complain_activity,
            observed_runs=snap.observed_runs,
            log_suggestions=snap.log_suggestions,
        )
        self.radar_page.set_data(apps, profiles)
        if snap.log_info is not None:
            self.apparmor_page.set_log_info(snap.log_info)
        self.apparmor_page.set_profiles(
            profiles,
            complain_activity=snap.complain_activity,
            observed_runs=snap.observed_runs,
            log_suggestions=snap.log_suggestions,
        )
        self.ufw_page.set_ufw_state(ufw_state)
        self.ufw_page.set_firewall_backend(snap.firewall_backend)
        if snap.networks is not None:
            self.ufw_page.set_networks(snap.networks)
        if snap.firewalld_state is not None:
            self.ufw_page.set_firewalld_state(snap.firewalld_state)
        self.posture_page.set_report(snap.posture)
        self.unused_page.set_report(snap.unused_report)

        net_n = sum(1 for a in apps if a.net_report.uses_network)
        live_n = sum(1 for a in apps if a.net_report.active_sockets > 0 or a.net_report.listening_ports)
        self.statusBar().showMessage(
            tr("{n_apps} native apps ({net_n} network-capable, {live_n} live sockets) · ").format(
                n_apps=len(apps), net_n=net_n, live_n=live_n
            )
            + (tr("{n_profiles} AppArmor profiles · ").format(n_profiles=len(profiles)) if snap.mac.apparmor else "")
            + (
                tr("firewalld zone {default_zone} · ").format(default_zone=snap.firewalld_state.default_zone)
                if snap.firewalld_state is not None and snap.firewalld_state.running
                else tr("{n_rules} UFW rules · ").format(n_rules=len(ufw_state.rules))
            )
            + tr("{n_changes} DB history entries").format(n_changes=len(changes))
        )

    def _on_queue_updated(self) -> None:
        count = len(self.queue)
        self.pending_bar.setVisible(count > 0)
        if count > 0:
            self.pending_lbl.setText(
                trn(
                    "⚡ {count} change to system files is staged. Review it and apply with your password.",
                    "⚡ {count} changes to system files are staged. Review them and apply with your password.",
                    count,
                ).format(count=count)
            )

    def _show_plan_state(self, plan: Plan | None) -> None:
        if plan is None:
            self.rail_plan_lbl.setText(tr("○ Policy: could not check"))
            self.rail_plan_lbl.setToolTip(tr("Working out the plan failed; see the log."))
        elif not plan.items:
            self.rail_plan_lbl.setText(tr("● Policy: in sync"))
            self.rail_plan_lbl.setToolTip(tr("The system matches its policy files and Blocker's records."))
        else:
            self.rail_plan_lbl.setText(
                trn(
                    '▲ Policy: {n} change · <a href="plan">Review</a>',
                    '▲ Policy: {n} changes · <a href="plan">Review</a>',
                    len(plan.items),
                ).format(n=len(plan.items))
            )
            layers = ", ".join(f"{n} {tr(LAYER_LABELS[k]).lower()}" for k, n in plan.by_layer().items())
            self.rail_plan_lbl.setToolTip(
                tr("Changes that bring the system in line with policy: {layers}").format(layers=layers)
            )
        self._fit_rail()

    def _open_plan_dialog(self) -> None:
        from blocker.ui.plan_dialog import PlanDialog

        if self._cached_plan is None:
            return
        dlg = PlanDialog(self._cached_plan, self._cached_apps, self.db, self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.applied:
            self.reload_system_state()

    def _open_review_dialog(self) -> None:
        dlg = ReviewChangesDialog(self.queue, self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.applied:
            self.reload_system_state()
