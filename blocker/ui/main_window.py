"""Main workbench window for Blocker with left rail, optional ephemeral eBPF monitor, and SQLite rollback."""

from __future__ import annotations

import html
import importlib.util
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path

from PySide6.QtCore import QEvent, QSize, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QCloseEvent, QFont, QIcon, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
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

from blocker import APP_NAME, __version__, app_updates, policy_render, problems, review, settings
from blocker.backends import apparmor_lost, gone, launcher_exec, log_digest, netmon_client, selinux_log, userns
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
from blocker.i18n import N_, tr, trn
from blocker.models import AppArmorProfile, DesktopApp, EbpfExeTraffic, NetExposure, UfwState, format_bytes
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
from blocker.ui.settings_page import SettingsPage
from blocker.ui.ufw_page import UfwPage
from blocker.ui.unused_page import UnusedAppsPage

NETWORK_PAGES = (0, 1)  # Applications and Network show what each app has open
LOOK_EVERY_S = 3.0  # ... and read it from /proc this often while they are open
REST_AFTER_MS = 4000  # unseen for this long, the window stops following the network monitor
COMPACT_BELOW = 960  # pixels of window width under which the side bar shows only icons
COMPACT_RAIL = 64
MIN_WIDTH = 700
# The pages in the side bar: label, icon (names for Breeze first, then what Adwaita has), page number
NAV_ITEMS: tuple[tuple[str, tuple[str, ...], int], ...] = (
    (N_("Review"), ("view-task", "task-due"), 7),
    (N_("Applications"), ("applications-all", "view-app-grid"), 0),
    (N_("Unused Apps"), ("user-trash",), 6),
    (N_("Network"), ("network-workgroup",), 1),
    (N_("AppArmor"), ("security-medium",), 2),
    (N_("Firewall"), ("preferences-security-firewall", "firewall-config", "network-vpn"), 3),
    (N_("History"), ("edit-undo",), 4),
    (N_("System Security"), ("security-high",), 5),
    (N_("Settings"), ("configure", "preferences-system", "emblem-system"), 8),
)


class _NavButton(QPushButton):
    """A page in the side bar: its icon and name, or only the icon when the window is narrow."""

    def __init__(self, label: str, key: str) -> None:
        super().__init__()
        self._key = key
        self._compact = False
        self.say(label)

    def say(self, label: str) -> None:
        self._label = label
        self.setAccessibleName(label)
        self._show()

    def set_compact(self, compact: bool) -> None:
        self._compact = compact
        self._show()

    def _show(self) -> None:
        self.setText("" if self._compact else f"  {self._label.replace('&', '&&')}")
        self.setToolTip(f"{self._label} ({self._key})" if self._compact else self._key)


def _state(label: QLabel, tone: str, text: str) -> None:
    """One line of the box in the side bar: a coloured dot, and what it is about in words."""
    label.setText(f'<span style="color: {theme.tone(tone)[1]};">●</span> {text}')


@dataclass
class _SystemStateSnapshot:
    lost: apparmor_lost.Lost | None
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
    failed = Signal(str)  # why there is nothing to show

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
        try:
            with policy_render.steady_store():
                self._collect()
        except Exception as exc:
            logging.getLogger(__name__).exception("Could not look at the system")
            self.failed.emit(f"{exc}" or type(exc).__name__)

    def _collect(self) -> None:
        launcher_exec.upgrade_entries()  # entries from older versions: let them outlive Blocker too
        worker_db = HistoryDB(self._db_path)
        worker_db.scan_system_for_problematic_changes()

        mac = detect_mac_support()
        # Without a usable AppArmor nothing AppArmor-related is read or shown; Bubblewrap stands alone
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
        selinux_log.look(apps)
        bwrap_ok = is_bwrap_available()
        bwrap_blocked = userns.blocked()
        complain_activity = scan_complain_activity(window_days=7) if mac.apparmor else {}
        observed_runs = update_observed_profile_runs(running_map, profiles) if mac.apparmor else {}
        log_suggestions = scan_apparmor_log_suggestions(window_days=7) if mac.apparmor else {}
        ufw_blocks = read_recent_ufw_blocks(limit=25)
        problems.settle_running(worker_db, apps)
        changes = worker_db.list_changes(limit=300)
        posture = collect_system_posture()
        aa_d_in_repo = is_apparmor_d_in_repos() if mac.apparmor else False
        firewall_backend = detect_firewall_backend()
        firewalld_state = load_firewalld_state() if firewall_backend == "firewalld" else None
        log_info = _log_info() if mac.apparmor else None
        networks = load_network_view()
        view = FirewallView(backend=firewall_backend, ufw=ufw_state, firewalld=firewalld_state, networks=networks)
        profiles_by_file = {p.filename: p for p in profiles}
        lost = apparmor_lost.look(apps, profiles_by_file, running_map)
        holds = mac.apparmor and lost is None
        try:
            plan = build_plan(apps, profiles_by_file, bwrap_ok=bwrap_ok, bwrap_blocked=bwrap_blocked, firewall=view)
        except Exception:
            logging.getLogger(__name__).exception("Could not work out the plan")
            plan = None
        try:
            risks = {a.app_id: app_risk(a, profiles_by_file, view, apparmor=holds)[0] for a in apps}
            unused_report = analyze_unused_apps(apps, risks)
            app_updates.note(apps)
        except Exception:
            logging.getLogger(__name__).exception("Could not analyze unused apps")
            risks, unused_report = {}, UnusedReport()

        self.snapshotReady.emit(
            _SystemStateSnapshot(
                mac=mac,
                lost=lost,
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
            labels={a.app_id: protection_label(a, profiles_by_file, apparmor=holds) for a in apps},
            risks=risks,
            report=unused_report,
            plan=plan,
            activity=complain_activity,
            observed_runs=observed_runs,
            bwrap_ok=bwrap_ok,
            bwrap_blocked=bwrap_blocked,
            denials=log_suggestions,
            problems=problems.open_problems(changes, apps),
            lost=lost,
            gone=_gone_apps(profiles, view),
        )
        try:
            self.cardsReady.emit(facts, review.cards(facts))
        except Exception:
            logging.getLogger(__name__).exception("Could not work out what to review")


def _gone_apps(profiles: list[AppArmorProfile], view: FirewallView) -> list[gone.Gone]:
    try:
        return gone.find(profiles, view)
    except Exception:
        logging.getLogger(__name__).exception("Could not look for what is left of removed apps")
        return []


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

    closed = Signal()

    def __init__(self, db: HistoryDB | None = None) -> None:
        super().__init__()
        self._mac = MacSupport(apparmor=True)
        self.setWindowTitle(tr("{app_name} — App Permissions").format(app_name=APP_NAME))
        icon_svg = Path(__file__).resolve().parents[1] / "icons" / "blocker.svg"
        if icon_svg.is_file():
            self.setWindowIcon(QIcon(str(icon_svg)))
        else:
            self.setWindowIcon(QIcon.fromTheme("security-high"))
        self.setMinimumWidth(MIN_WIDTH)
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
        self._aa_holds = True
        self._restyle_pending = False
        self._elf_cache: dict[str, tuple[list[str], bool]] = {}
        self._net_worker: _NetTickWorker | None = None
        self._looked = 0.0  # when open sockets were last read
        self._behind: set[int] = set()  # pages that don't show the newest network reports
        self._rest_timer = QTimer(self, singleShot=True, interval=REST_AFTER_MS)
        self._rest_timer.timeout.connect(self._rest_if_unseen)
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
        self._brand_txt = brand_txt
        brand_row.addWidget(brand_txt)
        brand_row.addStretch(1)
        rl.addLayout(brand_row)

        ver_sub = QLabel(tr("Version {version}").format(version=__version__))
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
            key = QKeySequence(f"Ctrl+{len(self.nav_group.buttons()) + 1}")
            btn = _NavButton(tr(label), key.toString(QKeySequence.SequenceFormat.NativeText))
            btn.setIconSize(QSize(18, 18))
            btn.setCheckable(True)
            if idx == self._first_page:
                btn.setChecked(True)
            btn.clicked.connect(lambda _=False, p=idx: self.switch_to_page(p))
            QShortcut(key, self).activated.connect(lambda p=idx: self.switch_to_page(p))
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

        self.rail_lsm_lbl = QLabel("")
        self.rail_ufw_lbl = QLabel("")
        self.rail_bwrap_lbl = QLabel("")
        self.rail_platform_lbl = QLabel("")
        self.rail_ebpf_lbl = QLabel("")
        self.rail_plan_lbl = QLabel("")
        self.rail_plan_lbl.linkActivated.connect(lambda _href: self._open_plan_dialog())
        self.rail_lsm_lbl.linkActivated.connect(self.show_card)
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
            lbl.setTextFormat(Qt.TextFormat.RichText)
            lbl.setWordWrap(True)
            lbl.setStyleSheet("background: transparent;")
            tl.addWidget(lbl)
        rl.addWidget(telem_frame)

        self.refresh_btn = QPushButton(tr("↻ Refresh"))
        self.refresh_btn.setAccessibleName(tr("Refresh"))
        self.refresh_btn.setToolTip(tr("Look at everything again (F5)"))
        self.refresh_btn.clicked.connect(self.reload_system_state)
        rl.addWidget(self.refresh_btn)

        self._rail = rail
        self._rail_layout = rl
        self._compact = False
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

        self.pending_lbl = QLabel(tr("0 changes waiting"))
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
        self.settings_page = SettingsPage(parent=self.stack)
        self.settings_page.changed.connect(self._on_setting_changed)
        self.settings_page.reportRequested.connect(lambda: self._report_problem())

        self.app_page.refreshRequested.connect(self.reload_system_state)
        self.app_page.cardRequested.connect(self.show_card)
        for page in (self.app_page, self.history_page, self.review_page):
            page.problemRequested.connect(self._show_problem)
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
        self.stack.addWidget(self.settings_page)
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
        self.closed.emit()

    def _on_setting_changed(self, key: str, on: bool) -> None:
        if key == "monitor" or (key == "missing-files" and on):
            QTimer.singleShot(1500, self.ebpf.connect_service)  # its socket opens once the programs are loaded
        elif key == "mcp":
            self._on_ai_toggled(on)

    def _report_problem(self, app_id: str = "") -> None:
        from blocker.ui.report_dialog import ReportDialog

        ReportDialog(self.app_page.apps(), self, selected=app_id).exec()

    def _show_problem(self, change_id: int) -> None:
        """What went wrong after a change, and what can be done about it."""
        from blocker.ui.problem_dialog import ProblemDialog

        rec = self.db.get_change(change_id)
        problem = problems.explain(rec, self.app_page.apps()) if rec is not None else None
        if problem is None:  # it has been settled in the meantime
            self.refresh_all_state()
            return
        dialog = ProblemDialog(problem, self.db, self)
        dialog.reportRequested.connect(self._report_problem)
        dialog.showProfile.connect(self._show_apparmor_profile)
        dialog.exec()
        if dialog.changed:
            self.refresh_all_state()

    def _show_apparmor_profile(self, name: str) -> None:
        self.switch_to_page(2)
        self.apparmor_page.show_profile(name)

    def show_card(self, key: str) -> None:
        """Bring up one card of the Review page, once the first look at the system is done."""
        self.switch_to_page(7)
        self.review_page.show_card(key)

    def _on_ai_toggled(self, enabled: bool) -> None:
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
        if running:
            _state(self.rail_ebpf_lbl, "green", tr("Network monitor on"))
        else:
            _state(self.rail_ebpf_lbl, "gray", tr("Network monitor off"))
        self.rail_ebpf_lbl.setToolTip(msg)

    # -- while nobody looks ---------------------------------------------------------------------
    def _seen(self) -> bool:
        """Whether any of the window is on a screen. Minimised, covered or on another desktop, it isn't."""
        handle = self.windowHandle()
        return self.isVisible() and not self.isMinimized() and handle is not None and handle.isExposed()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self.windowHandle().installEventFilter(self)

    def eventFilter(self, watched, event) -> bool:
        if event.type() == QEvent.Type.Expose and watched is self.windowHandle():
            self._seen_or_not()
        return super().eventFilter(watched, event)

    def _seen_or_not(self) -> None:
        if not self._seen():
            self._rest_timer.start()  # (it may only be moving)
            return
        self._rest_timer.stop()
        self.ebpf.resume()

    def _rest_if_unseen(self) -> None:
        if not self._seen():
            self.ebpf.rest()

    def _on_ebpf_tick(self) -> None:
        """New traffic, once a second: the totals in the side bar, and every few seconds what each app has
        open, if the page that is open shows it."""
        if not self._seen():
            if not self._rest_timer.isActive():
                self._rest_timer.start()
            return
        tx_r, rx_r = self.ebpf.total_rates
        self.rail_ebpf_lbl.setText(f"↑ {format_bytes(tx_r)}/s &nbsp; ↓ {format_bytes(rx_r)}/s")
        self.rail_ebpf_lbl.setToolTip(tr("What all apps send and receive right now"))
        self.radar_page.set_ebpf_state(True, "", tx_r, rx_r, always_on=self.ebpf.always_on)

        page = self.stack.currentIndex()
        if not self._cached_apps or self._closing or page not in NETWORK_PAGES:
            return
        if time.monotonic() - self._looked < LOOK_EVERY_S:
            return
        if self._net_worker is not None and self._net_worker.isRunning():
            return  # previous tick still scanning /proc: skip rather than queue up
        prof_map = {p.filename: p for p in self._cached_profiles}
        worker = _NetTickWorker(self._cached_apps, prof_map, self.ebpf.traffic_by_exe, self._elf_cache, parent=self)
        worker.reportsReady.connect(self._apply_net_reports)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(self._on_net_worker_finished)
        self._net_worker = worker
        self._looked = time.monotonic()
        worker.start()

    def _on_net_worker_finished(self) -> None:
        self._net_worker = None

    def _apply_net_reports(self, reports: dict) -> None:
        for app in self._cached_apps:
            if app.app_id in reports:
                app.net_report = reports[app.app_id]
        self._behind = set(NETWORK_PAGES)
        self._catch_up(self.stack.currentIndex())

    def _catch_up(self, page: int) -> None:
        """Give a page the newest network reports, once it is open."""
        if page not in self._behind:
            return
        self._behind.discard(page)
        if page == 1:
            self.radar_page.set_data(self._cached_apps, self._cached_profiles if self._aa_holds else [])
        else:
            self.app_page.refresh_network()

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
        self.settings_page.restyle()
        if self._cached_apps:  # table cells carry colours set when they were filled
            self.radar_page.set_data(self._cached_apps, self._cached_profiles)
            self.app_page.set_data(self._cached_apps, self._cached_profiles, self._cached_ufw)
        self.reload_system_state()  # history, posture and the AppArmor list repaint on the refresh

    def _fit_rail(self) -> None:
        """Size the rail to its widest control so labels never clip at larger fonts or display scaling."""
        m = self._rail_layout.contentsMargins()
        controls = [self.refresh_btn, *self.nav_group.buttons()]
        widest = max(w.sizeHint().width() for w in controls) + m.left() + m.right()
        self._rail.setFixedWidth(COMPACT_RAIL if self._compact else max(204, widest))

    def _set_compact(self, compact: bool) -> None:
        """Only icons in the side bar, for a window on half a screen."""
        if compact == self._compact:
            return
        self._compact = compact
        for btn in self.nav_group.buttons():
            btn.set_compact(compact)
        for w in (self._brand_txt, self._ver_sub, self._telem_frame):
            w.setVisible(not compact)
        self.refresh_btn.setMinimumWidth(1 if compact else 0)  # styles give a button with text 80 pixels
        self._show_refresh()
        self._fit_rail()

    def _show_refresh(self) -> None:
        busy = self._refresh_worker is not None
        self.refresh_btn.setEnabled(not busy)
        self.refresh_btn.setText("↻" if self._compact else tr("↻ Refreshing…") if busy else tr("↻ Refresh"))

    def resizeEvent(self, event) -> None:
        self._set_compact(event.size().width() < COMPACT_BELOW)
        super().resizeEvent(event)

    def _apply_mac_support(self, mac: MacSupport, lost: apparmor_lost.Lost | None = None) -> None:
        """Show AppArmor features only where AppArmor is usable; Bubblewrap and UFW always stay."""
        self._mac = mac
        if self._aa_nav_btn is not None:
            self._aa_nav_btn.setVisible(mac.apparmor)
        self.rail_lsm_lbl.setVisible(mac.apparmor or apparmor_lost.news(lost) is not None)
        self.app_page.set_apparmor_available(mac.apparmor, holds=lost is None)
        self.ufw_page.set_apparmor_available(mac.apparmor)
        self.history_page.set_apparmor_available(mac.apparmor)
        if not mac.apparmor and self.stack.currentWidget() is self.apparmor_page:
            self.switch_to_page(0)

    def _on_review_count(self, n: int) -> None:
        text = tr("Review")
        self._review_nav_btn.say(f"{text} ({n})" if n else text)

    def switch_to_page(self, index: int) -> None:
        if index == 2 and not self._mac.apparmor:
            index = 0
        if 0 <= index < self.stack.count():
            self.stack.setCurrentIndex(index)
            self._looked = 0.0
            self._catch_up(index)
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
        self.statusBar().showMessage(tr("Looking at your apps…"))

        ebpf_map = dict(self.ebpf.traffic_by_exe) if self.ebpf.is_running else None
        worker = _StateRefreshWorker(self.db.path, ebpf_map, parent=self)
        worker.snapshotReady.connect(self._apply_state_snapshot)
        worker.cardsReady.connect(self.review_page.set_cards)
        worker.failed.connect(self._refresh_failed)
        worker.finished.connect(self._on_refresh_worker_finished)
        worker.finished.connect(worker.deleteLater)
        self._refresh_worker = worker
        self._show_refresh()
        worker.start()

    def _refresh_failed(self, why: str) -> None:
        self.statusBar().showMessage(tr("Could not look at your apps: {why}").format(why=why))
        self.review_page.set_failed(why)

    def _on_refresh_worker_finished(self) -> None:
        self._refresh_worker = None
        self._show_refresh()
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
        self._aa_holds = snap.lost is None
        self._behind.clear()
        self._show_plan_state(snap.plan)
        self._apply_mac_support(snap.mac, snap.lost)
        self.apparmor_page.editor.set_apparmor_d_in_repo(snap.aa_d_in_repo)
        self.app_page.aa_editor.set_apparmor_d_in_repo(snap.aa_d_in_repo)

        if (lost := snap.lost) is not None:
            text = tr("AppArmor off") if lost.how == apparmor_lost.OFF else html.escape(lost.title)
            _state(self.rail_lsm_lbl, "red", f'{text}: <a href="{lost.key}">{tr("why")}</a>')
            self.rail_lsm_lbl.setToolTip(lost.reason)
        else:
            _state(self.rail_lsm_lbl, "green", tr("AppArmor on"))
            self.rail_lsm_lbl.setToolTip(
                tr("Its service is {state}; {n} profiles").format(state=snap.svc_state, n=len(profiles))
            )

        fwd = snap.firewalld_state
        if fwd is not None and fwd.running:
            _state(self.rail_ufw_lbl, "green", tr("Firewall on"))
            self.rail_ufw_lbl.setToolTip(tr("firewalld, zone {zone}").format(zone=fwd.default_zone))
        elif ufw_state.service_active and ufw_state.enabled_in_conf:
            _state(self.rail_ufw_lbl, "green", tr("Firewall on"))
            n = len(ufw_state.rules)
            self.rail_ufw_lbl.setToolTip(trn("UFW, {n} rule", "UFW, {n} rules", n).format(n=n))
        else:
            _state(self.rail_ufw_lbl, "amber", tr("Firewall off"))
            self.rail_ufw_lbl.setToolTip(tr("Other machines on your network can reach whatever listens here"))
        if not snap.bwrap_ok:
            _state(self.rail_bwrap_lbl, "red", tr("Bubblewrap is missing"))
            self.rail_bwrap_lbl.setToolTip(tr("Install the package bubblewrap: apps can't be sandboxed without it"))
        elif snap.bwrap_blocked:
            _state(self.rail_bwrap_lbl, "amber", tr("Sandboxes blocked"))
            self.rail_bwrap_lbl.setToolTip(tr("This system stops them until you accept a sandbox on the Review page"))
        else:
            _state(self.rail_bwrap_lbl, "green", tr("Sandboxes ready"))
            self.rail_bwrap_lbl.setToolTip("")
        secure = snap.posture.secure_boot_variant == "green"
        _state(
            self.rail_platform_lbl,
            "green" if secure else "gray",
            tr("Secure Boot on") if secure else tr("Secure Boot off"),
        )
        self.rail_platform_lbl.setToolTip(tr("System Security has this and the other checks"))

        self.history_page.apply_history_snapshot(changes, snap.ufw_blocks, apps)
        prob_n = sum(1 for c in changes if c.status == "problematic" and c.can_revert)
        if self._history_nav_btn is not None:
            self._history_nav_btn.say(f"{tr('History')} ({prob_n}⚠)" if prob_n else tr("History"))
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
        self.radar_page.set_data(apps, profiles if snap.lost is None else [])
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

        held = sum(self.app_page._protection(a).holds for a in apps)
        online = sum(a.net_report.exposure == NetExposure.LIVE for a in apps)
        self.statusBar().showMessage(
            tr("{n} apps · {held} protected · {online} online now").format(n=len(apps), held=held, online=online)
        )

    def _on_queue_updated(self) -> None:
        count = len(self.queue)
        self.pending_bar.setVisible(count > 0)
        if count > 0:
            self.pending_lbl.setText(
                trn(
                    "⚡ {count} change to system files is waiting. Review it and apply it with your password.",
                    "⚡ {count} changes to system files are waiting. Review them and apply them with your password.",
                    count,
                ).format(count=count)
            )

    def _show_plan_state(self, plan: Plan | None) -> None:
        if plan is None:
            _state(self.rail_plan_lbl, "gray", tr("Policy not checked"))
            self.rail_plan_lbl.setToolTip(tr("Working out the plan failed; see the log."))
        elif not plan.items:
            _state(self.rail_plan_lbl, "green", tr("Policy in sync"))
            self.rail_plan_lbl.setToolTip(tr("The system matches its policy files and Blocker's records."))
        else:
            _state(
                self.rail_plan_lbl,
                "amber",
                trn(
                    '{n} policy change: <a href="plan">see it</a>',
                    '{n} policy changes: <a href="plan">see them</a>',
                    len(plan.items),
                ).format(n=len(plan.items)),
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
