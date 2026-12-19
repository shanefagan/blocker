"""Network Radar view: flags live & known network-using apps with optional ephemeral eBPF monitor."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont, QIcon
from PySide6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QTabBar,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from blocker.backends.bwrap import load_bwrap_profile, save_bwrap_profile
from blocker.i18n import tr, trn
from blocker.models import (
    AppArmorMode,
    AppArmorProfile,
    DesktopApp,
    NetExposure,
    PrivilegeTier,
    format_bytes,
)
from blocker.ui.flow_canvas import FlowMapWidget
from blocker.ui.widgets import MetricTile, PanelBox, qcolor_for_variant


class NetworkRadarPage(QWidget):
    """System-wide radar of applications known or observed to access the network."""

    inspectAppRequested = Signal(str)  # emits app_id
    refreshRequested = Signal()
    toggleEbpfRequested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._apps: list[DesktopApp] = []
        self._profiles_by_file: dict[str, AppArmorProfile] = {}
        self._displayed_apps: list[DesktopApp] = []
        self._filter_mode = "networked"
        self._sort_col = 2
        self._sort_desc = True
        self._ebpf_running = False
        self._ebpf_status = "Off (runs only while open)"

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)

        # Top KPI Metric Strip
        metrics_row = QHBoxLayout()
        metrics_row.setSpacing(10)
        self.tile_live = MetricTile(tr("Live Network Activity"), "0", tr("Open sockets or live eBPF packets"), "teal")
        self.tile_known = MetricTile(tr("Known Network Apps"), "0", tr("ELF libs, URI handlers, UFW, history"), "blue")
        self.tile_unconfined = MetricTile(
            tr("Unprotected Net Apps"), "0", tr("Network-capable with no sandbox or enforced AppArmor profile"), "amber"
        )
        self.tile_ebpf = MetricTile(
            tr("Optional eBPF Monitor"), tr("Off"), tr("Runs only while Blocker is open"), "gray"
        )

        for tile in (self.tile_live, self.tile_known, self.tile_unconfined, self.tile_ebpf):
            metrics_row.addWidget(tile, stretch=1)
        root.addLayout(metrics_row)

        # Row 1: Search + eBPF Toggle + Quick Actions
        top_bar = QHBoxLayout()
        top_bar.setSpacing(8)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText(tr("Search app, library (libcurl, libQt6Network), or port…"))
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._populate)
        top_bar.addWidget(self.search_edit, stretch=1)

        self.flow_spacer = QWidget()
        self.flow_spacer.setVisible(False)
        top_bar.addWidget(self.flow_spacer, stretch=1)

        self.ebpf_btn = QPushButton(tr("▶ Start eBPF Monitor"))
        self.ebpf_btn.setToolTip(
            tr(
                "Attach ephemeral kernel socket tracepoints (sock_send_length / sock_recv_length) "
                "while Blocker is open; detaches automatically on stop or close."
            )
        )
        self.ebpf_btn.clicked.connect(self.toggleEbpfRequested.emit)
        top_bar.addWidget(self.ebpf_btn)

        self.flow_toggle_btn = QPushButton(tr("✦ Visual Flow Map"))
        self.flow_toggle_btn.setCheckable(True)
        self.flow_toggle_btn.setToolTip(
            tr("Toggle optional live topology & packet-flow visualizer for active external and LAN connections")
        )
        self.flow_toggle_btn.toggled.connect(self._on_flow_view_toggled)
        top_bar.addWidget(self.flow_toggle_btn)

        cut_btn = QPushButton(tr("⊘ Cut Network (bwrap)"))
        cut_btn.setToolTip(tr("Save a Bubblewrap profile with --unshare-net for the selected application"))
        cut_btn.clicked.connect(self._cut_selected_network)
        top_bar.addWidget(cut_btn)

        open_btn = QPushButton(tr("Open in Applications →"))
        open_btn.setStyleSheet("QPushButton { font-weight: bold; padding: 5px 12px; }")
        open_btn.clicked.connect(self._inspect_selected)
        top_bar.addWidget(open_btn)
        root.addLayout(top_bar)

        self.view_stack = QStackedWidget(self)
        root.addWidget(self.view_stack, stretch=1)

        # Page 0: Standard Table + Endpoints Drawer
        table_page = QWidget(self.view_stack)
        tp_vbox = QVBoxLayout(table_page)
        tp_vbox.setContentsMargins(0, 0, 0, 0)
        tp_vbox.setSpacing(8)

        # Row 2: Filter Tabs
        self.filter_tabs = QTabBar(table_page)
        self.filter_tabs.setExpanding(False)
        self.filter_tabs.setDrawBase(True)
        tabs = [
            ("Uses Network", "networked"),
            ("Live Activity", "live"),
            ("Listening Ports", "listening"),
            ("Unprotected Net Apps", "unconfined_net"),
            ("Blocked", "blocked"),
            ("All Installed", "all"),
        ]
        for label, key in tabs:
            t_idx = self.filter_tabs.addTab(label)
            self.filter_tabs.setTabData(t_idx, key)
        self.filter_tabs.currentChanged.connect(self._on_tab_changed)
        tp_vbox.addWidget(self.filter_tabs)

        # Vertical splitter: Network Exposure Matrix + Live Endpoints Detail Drawer
        splitter = QSplitter(Qt.Orientation.Vertical, table_page)
        tp_vbox.addWidget(splitter, stretch=1)

        # Network Exposure Matrix Table
        self.table = QTableWidget(0, 6, splitter)
        self.table.setHorizontalHeaderLabels(
            [
                tr("Application"),
                tr("Privilege"),
                tr("Network Indicator"),
                tr("Ports / Live eBPF"),
                tr("Why Flagged (eBPF / Sockets / ELF / Metadata / Policy)"),
                tr("Confinement"),
            ]
        )
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.itemDoubleClicked.connect(lambda *_: self._inspect_selected())
        self.table.currentCellChanged.connect(lambda row, *_: self._show_endpoints_for_row(row))

        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionsClickable(True)
        hdr.setSortIndicatorShown(True)
        hdr.setSortIndicator(2, Qt.SortOrder.DescendingOrder)
        hdr.sectionClicked.connect(self._on_header_clicked)

        # Bottom Detail Panel: Live Remote Endpoints & Process Details
        self.ep_panel = PanelBox(
            tr("Live Connections & Endpoints"),
            tr("Select an application above to inspect active /proc/net sockets, remote endpoints, and PIDs"),
        )
        self.ep_summary_lbl = QLabel(tr("No application selected."))
        self.ep_summary_lbl.setWordWrap(True)
        self.ep_summary_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.ep_panel.body_layout.addWidget(self.ep_summary_lbl)

        self.ep_table = QTableWidget(0, 6)
        self.ep_table.setHorizontalHeaderLabels(
            [tr("Proto"), tr("State"), tr("Local"), tr("Remote Endpoint"), tr("Service"), tr("PID")]
        )
        self.ep_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.ep_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.ep_table.setAlternatingRowColors(True)
        self.ep_table.verticalHeader().setVisible(False)
        ehdr = self.ep_table.horizontalHeader()
        ehdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        ehdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        ehdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        ehdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        ehdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        ehdr.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.ep_panel.body_layout.addWidget(self.ep_table, stretch=1)

        splitter.addWidget(self.table)
        splitter.addWidget(self.ep_panel)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([470, 185])

        self.view_stack.addWidget(table_page)

        # Page 1: Optional Visual Flow Map
        self.flow_map = FlowMapWidget(self.view_stack)
        self.flow_map.inspectAppRequested.connect(self.inspectAppRequested.emit)
        self.view_stack.addWidget(self.flow_map)

    def _on_flow_view_toggled(self, active: bool) -> None:
        self.flow_toggle_btn.setText(tr("☰ Table View") if active else tr("✦ Visual Flow Map"))
        self.search_edit.setVisible(not active)
        self.flow_spacer.setVisible(active)
        if active:
            self.flow_map.set_data(self._apps, self._profiles_by_file)
            self.view_stack.setCurrentIndex(1)
        else:
            self.view_stack.setCurrentIndex(0)

    def set_ebpf_state(self, running: bool, status_msg: str, tx_rate: float = 0.0, rx_rate: float = 0.0) -> None:
        self._ebpf_running = running
        self._ebpf_status = status_msg
        if running:
            self.ebpf_btn.setText(tr("■ Stop eBPF Monitor"))
            self.tile_ebpf.set_metric(
                f"↑ {format_bytes(tx_rate)}/s · ↓ {format_bytes(rx_rate)}/s",
                tr("On; stops when Blocker closes"),
                "green",
            )
        else:
            self.ebpf_btn.setText(tr("▶ Start eBPF Monitor"))
            self.tile_ebpf.set_metric(tr("Off"), status_msg or tr("Runs only while Blocker is open"), "gray")

    def set_data(
        self,
        apps: list[DesktopApp],
        profiles: list[AppArmorProfile],
    ) -> None:
        prev_id = ""
        cur_row = self.table.currentRow()
        if 0 <= cur_row < len(self._displayed_apps):
            prev_id = self._displayed_apps[cur_row].app_id

        self._apps = apps
        self._profiles_by_file = {p.filename: p for p in profiles}

        live_cnt = sum(1 for a in apps if a.net_report.exposure == NetExposure.LIVE)
        known_cnt = sum(1 for a in apps if a.net_report.uses_network)
        unconf_net = sum(1 for a in apps if a.net_report.uses_network and not self._is_app_confined(a))
        n_sock = sum(a.net_report.active_sockets for a in apps)

        self.tile_live.set_metric(
            str(live_cnt),
            trn(
                "{n} open socket across apps",
                "{n} open sockets across apps",
                n_sock,
            ).format(n=n_sock),
            "teal" if live_cnt else "gray",
        )
        self.tile_known.set_metric(
            f"{known_cnt} / {len(apps)}",
            tr("From sockets, linked libraries, desktop files, UFW and eBPF"),
            "blue",
        )
        self.tile_unconfined.set_metric(
            str(unconf_net),
            tr("Network-capable with no sandbox or enforced AppArmor profile"),
            "amber" if unconf_net else "green",
        )

        self._populate(restore_app_id=prev_id)
        if self.view_stack.currentIndex() == 1:
            self.flow_map.set_data(apps, self._profiles_by_file)

    def _is_app_confined(self, app: DesktopApp) -> bool:
        if app.is_bwrap_overridden or app.has_saved_bwrap:
            return True
        for fn in app.matched_apparmor:
            p = self._profiles_by_file.get(fn)
            if p and p.mode == AppArmorMode.ENFORCE:
                return True
        return False

    def _protection(self, app: DesktopApp):
        from blocker.permissions import launch_mode, protection

        p0 = self._profiles_by_file.get(app.matched_apparmor[0]) if app.matched_apparmor else None
        return protection(
            launch=launch_mode(wrapped=app.is_bwrap_overridden, saved=app.has_saved_bwrap),
            aa_mode=p0.mode if p0 is not None else None,
            outside=bool(app.outside_sandbox),
        )

    def _confinement_label(self, app: DesktopApp) -> tuple[str, str]:
        prot = self._protection(app)
        return tr(prot.label), prot.variant

    def _on_tab_changed(self, index: int) -> None:
        key = self.filter_tabs.tabData(index)
        if key:
            self._filter_mode = str(key)
            self._populate()

    def _on_header_clicked(self, col: int) -> None:
        if col == self._sort_col:
            self._sort_desc = not self._sort_desc
        else:
            self._sort_col = col
            self._sort_desc = col not in (0, 4)
        order = Qt.SortOrder.DescendingOrder if self._sort_desc else Qt.SortOrder.AscendingOrder
        self.table.horizontalHeader().setSortIndicator(self._sort_col, order)
        self._populate()

    def _radar_sort_key(self, app: DesktopApp) -> tuple:
        nr = app.net_report
        if self._sort_col == 0:
            return (app.name.lower(),)
        if self._sort_col == 1:
            pr = app.priv_report
            priv_rank = {PrivilegeTier.ROOT: 3, PrivilegeTier.ELEVATED: 2, PrivilegeTier.USER: 1}[pr.tier]
            return (priv_rank, len(pr.file_caps), len(pr.polkit_actions))
        if self._sort_col == 2:
            exp_rank = {
                NetExposure.LIVE: 3,
                NetExposure.KNOWN: 2,
                NetExposure.BLOCKED: 1,
                NetExposure.LOCAL: 0,
            }[nr.exposure]
            return (exp_rank, nr.ebpf_tx_rate + nr.ebpf_rx_rate, nr.active_sockets)
        if self._sort_col == 3:
            return (
                nr.ebpf_tx_rate + nr.ebpf_rx_rate,
                nr.ebpf_tx_bytes + nr.ebpf_rx_bytes,
                len(nr.listening_ports),
                len(nr.remote_ports),
            )
        if self._sort_col == 4:
            return (" · ".join(nr.signals).lower(),)
        return (self._protection(app).rank,)

    def _populate(self, *_args, restore_app_id: str = "") -> None:
        q = self.search_edit.text().strip().lower()
        self.table.blockSignals(True)
        self.table.setRowCount(0)
        self._displayed_apps.clear()

        sorted_apps = sorted(self._apps, key=lambda a: a.name.lower())
        sorted_apps.sort(key=self._radar_sort_key, reverse=self._sort_desc)
        fallback_ic = QIcon.fromTheme("application-x-executable")
        bold = QFont()
        bold.setWeight(QFont.Weight.DemiBold)
        restore_row = -1

        for app in sorted_apps:
            nr = app.net_report
            if self._filter_mode == "networked" and not (nr.uses_network or nr.is_blocked):
                continue
            if self._filter_mode == "live" and nr.exposure != NetExposure.LIVE:
                continue
            if self._filter_mode == "listening" and not nr.listening_ports:
                continue
            if self._filter_mode == "unconfined_net" and (not nr.uses_network or self._is_app_confined(app)):
                continue
            if self._filter_mode == "blocked" and nr.exposure != NetExposure.BLOCKED:
                continue

            signals_str = " · ".join(nr.signals) if nr.signals else "No network libraries, sockets, or URI schemes"
            ports_parts: list[str] = []
            if nr.has_ebpf_traffic:
                rate = nr.ebpf_tx_rate + nr.ebpf_rx_rate
                if rate >= 16.0:
                    ports_parts.append(f"↑{format_bytes(nr.ebpf_tx_rate)}/s ↓{format_bytes(nr.ebpf_rx_rate)}/s")
                else:
                    ports_parts.append(f"∑ {format_bytes(nr.ebpf_tx_bytes + nr.ebpf_rx_bytes)}")
            if nr.listening_ports:
                ports_parts.append("Listen " + ",".join(f":{p}" for p in nr.listening_ports[:3]))
            if nr.remote_ports:
                ports_parts.append("Out " + ",".join(f":{p}" for p in nr.remote_ports[:3]))
            ports_str = " | ".join(ports_parts) if ports_parts else "—"

            if q:
                hay = f"{app.name} {app.binary_name} {signals_str} {ports_str}".lower()
                if q not in hay:
                    continue

            row = self.table.rowCount()
            self.table.insertRow(row)
            self._displayed_apps.append(app)
            if restore_app_id and app.app_id == restore_app_id:
                restore_row = row

            app_item = QTableWidgetItem(app.name)
            ic = QIcon.fromTheme(app.icon_name)
            app_item.setIcon(ic if not ic.isNull() else fallback_ic)
            app_item.setFont(bold)
            self.table.setItem(row, 0, app_item)

            pr = app.priv_report
            priv_var = {
                PrivilegeTier.ROOT: "red",
                PrivilegeTier.ELEVATED: "amber",
                PrivilegeTier.USER: "green" if pr.groups_isolated_by_bwrap else "gray",
            }[pr.tier]
            priv_item = QTableWidgetItem(pr.short_label)
            priv_item.setForeground(qcolor_for_variant(priv_var))
            if pr.tier != PrivilegeTier.USER:
                priv_item.setFont(bold)
            priv_item.setToolTip("\n".join(pr.reasons))
            self.table.setItem(row, 1, priv_item)

            ind_map = {
                NetExposure.LIVE: (f"● {nr.badge_text}", "teal"),
                NetExposure.KNOWN: ("◉ Known Net App", "blue"),
                NetExposure.BLOCKED: ("⊘ Network Blocked", "red"),
                NetExposure.LOCAL: ("○ Local Only", "gray"),
            }
            ind_txt, ind_var = ind_map[nr.exposure]
            ind_item = QTableWidgetItem(ind_txt)
            ind_item.setForeground(qcolor_for_variant(ind_var))
            ind_item.setFont(bold)
            self.table.setItem(row, 2, ind_item)

            self.table.setItem(row, 3, QTableWidgetItem(ports_str))
            self.table.setItem(row, 4, QTableWidgetItem(signals_str))

            conf_txt, conf_var = self._confinement_label(app)
            conf_item = QTableWidgetItem(conf_txt)
            conf_item.setForeground(qcolor_for_variant(conf_var))
            self.table.setItem(row, 5, conf_item)

        self.table.blockSignals(False)
        if restore_row >= 0:
            self.table.selectRow(restore_row)
            self._show_endpoints_for_row(restore_row)
        elif self._displayed_apps:
            self.table.selectRow(0)
            self._show_endpoints_for_row(0)
        else:
            self._show_endpoints_for_row(-1)

    def _show_endpoints_for_row(self, row: int) -> None:
        self.ep_table.setRowCount(0)
        if not (0 <= row < len(self._displayed_apps)):
            self.ep_summary_lbl.setText(tr("No application selected."))
            return
        app = self._displayed_apps[row]
        nr = app.net_report
        pids_str = ", ".join(str(pid) for pid, _ in app.running_pids[:6]) or "not running"
        ebpf_str = ""
        if nr.has_ebpf_traffic:
            tx_s = format_bytes(nr.ebpf_tx_bytes)
            rx_s = format_bytes(nr.ebpf_rx_bytes)
            ebpf_str = f" &nbsp;·&nbsp; <b>eBPF:</b> ↑{tx_s} ↓{rx_s}"
        self.ep_summary_lbl.setText(
            tr(
                "<b>{name}</b> &nbsp;·&nbsp; <code>{value}</code> &nbsp;·&nbsp; <b>PIDs:</b> {pids_str}{ebpf_str}"
            ).format(name=app.name, value=app.binary_path or app.exec_line, pids_str=pids_str, ebpf_str=ebpf_str)
        )

        if not nr.live_endpoints:
            self.ep_table.insertRow(0)
            msg = QTableWidgetItem(
                tr("No open sockets right now. Press F5, or start the eBPF monitor to catch short bursts.")
            )
            msg.setForeground(qcolor_for_variant("gray"))
            self.ep_table.setItem(0, 3, msg)
            return

        for ep in nr.live_endpoints:
            r = self.ep_table.rowCount()
            self.ep_table.insertRow(r)
            self.ep_table.setItem(r, 0, QTableWidgetItem(ep.proto))
            st_item = QTableWidgetItem(ep.state)
            st_var = "teal" if ep.state == "ESTABLISHED" else ("amber" if ep.state == "LISTEN" else "gray")
            st_item.setForeground(qcolor_for_variant(st_var))
            self.ep_table.setItem(r, 1, st_item)
            self.ep_table.setItem(r, 2, QTableWidgetItem(f"{ep.local_addr}:{ep.local_port}"))
            rem_txt = f"{ep.remote_addr}:{ep.remote_port}" if ep.remote_port > 0 else "*"
            self.ep_table.setItem(r, 3, QTableWidgetItem(rem_txt))
            self.ep_table.setItem(r, 4, QTableWidgetItem(ep.service_hint or "—"))
            self.ep_table.setItem(r, 5, QTableWidgetItem(str(ep.pid) if ep.pid else "—"))

    def _selected_target_app(self) -> DesktopApp | None:
        if self.view_stack.currentIndex() == 1:
            aid = self.flow_map.selected_app_id
            if aid:
                return next((a for a in self._apps if a.app_id == aid), None)
            return None
        row = self.table.currentRow()
        if 0 <= row < len(self._displayed_apps):
            return self._displayed_apps[row]
        return None

    def _inspect_selected(self) -> None:
        app = self._selected_target_app()
        if app is not None:
            self.inspectAppRequested.emit(app.app_id)

    def _cut_selected_network(self) -> None:
        app = self._selected_target_app()
        if app is None:
            QMessageBox.information(self, tr("Select Application"), tr("Select an application first."))
            return
        prof = load_bwrap_profile(app)
        prof.share_net = False
        save_bwrap_profile(prof, title=f"Cut network in Bubblewrap for {app.name}")
        QMessageBox.information(
            self,
            tr("Network Cut Configured"),
            tr(
                "Saved Bubblewrap offline profile (--unshare-net) for {name}.\nLaunch it via Blocker or "
                "enable its Desktop Launcher override in the Workbench."
            ).format(name=app.name),
        )
        self.refreshRequested.emit()
