"""Firewall page: UFW status, rules and presets, or the firewalld view when firewalld is in charge."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from blocker.backends import networks as nw
from blocker.backends.polkit import ChangeQueue
from blocker.backends.ufw import build_ufw_add_argv, build_ufw_delete_argv
from blocker.i18n import tr
from blocker.models import PrivilegedAction, UfwAppPreset, UfwState
from blocker.ui.firewalld_panel import FirewalldPanel
from blocker.ui.widgets import BannerBox, PanelBox, StatusBadge


class AddUfwRuleDialog(QDialog):
    """Modal dialog to craft an inbound or outbound UFW rule."""

    def __init__(self, presets: list[UfwAppPreset], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Add UFW Firewall Rule"))
        self.resize(480, 360)

        root = QVBoxLayout(self)
        form = QFormLayout()
        form.setSpacing(10)

        self.action_cb = QComboBox()
        for act in ("allow", "deny", "reject", "limit"):
            self.action_cb.addItem(act.upper(), act)
        form.addRow(tr("Action:"), self.action_cb)

        self.dir_cb = QComboBox()
        self.dir_cb.addItem(tr("Incoming (in)"), "in")
        self.dir_cb.addItem(tr("Outgoing (out)"), "out")
        form.addRow(tr("Direction:"), self.dir_cb)

        self.preset_cb = QComboBox()
        self.preset_cb.addItem(tr("(Custom Port / Protocol)"), "")
        for pr in presets:
            self.preset_cb.addItem(f"{pr.name} — {pr.ports}", pr.name)
        self.preset_cb.currentIndexChanged.connect(self._on_preset_changed)
        form.addRow(tr("UFW App Preset:"), self.preset_cb)

        self.port_edit = QLineEdit()
        self.port_edit.setPlaceholderText(tr("e.g. 22, 8080, 1714:1764, or blank for all ports"))
        form.addRow(tr("Port / Range:"), self.port_edit)

        self.proto_cb = QComboBox()
        for p in ("any", "tcp", "udp"):
            self.proto_cb.addItem(p.upper(), p)
        form.addRow(tr("Protocol:"), self.proto_cb)

        self.peer_edit = QLineEdit("any")
        self.peer_edit.setPlaceholderText(tr("any, 192.168.1.0/24, 10.0.0.0/8, etc."))
        form.addRow(tr("Remote IP / Subnet:"), self.peer_edit)

        self.iface_edit = QLineEdit()
        self.iface_edit.setPlaceholderText(tr("Optional interface (e.g. wlan0, eno1, tailscale0)"))
        form.addRow(tr("Network Interface:"), self.iface_edit)

        self.comment_edit = QLineEdit()
        self.comment_edit.setPlaceholderText(tr("Optional label (e.g. Local Dev Server)"))
        form.addRow(tr("Comment:"), self.comment_edit)

        root.addLayout(form)
        root.addStretch(1)

        btns = QHBoxLayout()
        btns.addStretch(1)
        cancel_btn = QPushButton(tr("Cancel"))
        cancel_btn.clicked.connect(self.reject)
        btns.addWidget(cancel_btn)

        ok_btn = QPushButton(tr("Stage UFW Rule"))
        ok_btn.setDefault(True)
        ok_btn.clicked.connect(self.accept)
        btns.addWidget(ok_btn)
        root.addLayout(btns)

    def _on_preset_changed(self) -> None:
        using_preset = bool(self.preset_cb.currentData())
        self.port_edit.setEnabled(not using_preset)
        self.proto_cb.setEnabled(not using_preset)

    def build_argv_and_desc(self) -> tuple[list[str], str]:
        action = self.action_cb.currentData()
        direction = self.dir_cb.currentData()
        preset = self.preset_cb.currentData()
        port = self.port_edit.text().strip()
        proto = self.proto_cb.currentData()
        peer = self.peer_edit.text().strip() or "any"
        iface = self.iface_edit.text().strip()
        comment = self.comment_edit.text().strip()

        argv = build_ufw_add_argv(
            action=action,
            direction=direction,
            protocol=proto,
            port=port,
            peer_addr=peer,
            interface=iface,
            app_preset=preset,
            comment=comment,
        )
        target_label = preset or (f"{port}/{proto}" if port else f"all/{proto}")
        desc = f"UFW: {action.upper()} {direction.upper()} {target_label} ({peer})"
        return argv, desc


class UfwPage(QWidget):
    """Host UFW firewall workbench reading /etc/ufw/*.rules and /etc/ufw/applications.d/."""

    networksChanged = Signal()  # a network was trusted or untrusted: risk ratings change

    def __init__(self, queue: ChangeQueue, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.queue = queue
        self._aa_available = True
        self._networks = nw.NetworkView()
        self._state = UfwState()
        self._filtered_presets: list[UfwAppPreset] = []
        self._displayed_rule_indices: list[int] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)

        self.backend_banner = BannerBox("", "amber", self)
        self.backend_banner.setVisible(False)
        root.addWidget(self.backend_banner)

        self.trust_panel = PanelBox(
            tr("Trusted Networks"),
            tr(
                "Your home or office network, one that doesn't move. A port only a trusted network can reach "
                "counts much less in an app's risk; trust follows the network's router, so another network "
                "with the same addresses isn't trusted."
            ),
        )
        self.trust_rows = QVBoxLayout()
        self.trust_rows.setSpacing(4)
        self.trust_panel.body_layout.addLayout(self.trust_rows)
        root.addWidget(self.trust_panel)

        self._stack = QStackedWidget(self)
        root.addWidget(self._stack, stretch=1)
        ufw_view = QWidget()
        page_root = root
        root = QVBoxLayout(ufw_view)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(10)
        self._stack.addWidget(ufw_view)
        self.firewalld_panel = FirewalldPanel(queue, self)
        self._stack.addWidget(self.firewalld_panel)
        _ = page_root

        top_panel = PanelBox(
            tr("Host Firewall Posture & Default Policies"),
            tr("Reads /etc/ufw/ufw.conf, /etc/default/ufw, user.rules, and user6.rules without root"),
        )
        ctrl_bar = QHBoxLayout()
        ctrl_bar.setSpacing(10)

        self.svc_badge = StatusBadge(tr("Checking…"), "gray")
        ctrl_bar.addWidget(self.svc_badge)

        self.toggle_ufw_btn = QPushButton(tr("Enable / Disable UFW"))
        self.toggle_ufw_btn.clicked.connect(self._stage_toggle_ufw)
        ctrl_bar.addWidget(self.toggle_ufw_btn)

        ctrl_bar.addStretch(1)

        ctrl_bar.addWidget(QLabel(tr("Default Incoming:")))
        self.in_pol_cb = QComboBox()
        for pol in ("deny", "reject", "allow"):
            self.in_pol_cb.addItem(pol.upper(), pol)
        ctrl_bar.addWidget(self.in_pol_cb)

        ctrl_bar.addWidget(QLabel(tr("Default Outgoing:")))
        self.out_pol_cb = QComboBox()
        for pol in ("allow", "deny", "reject"):
            self.out_pol_cb.addItem(pol.upper(), pol)
        ctrl_bar.addWidget(self.out_pol_cb)

        apply_pol_btn = QPushButton(tr("Stage Defaults"))
        apply_pol_btn.clicked.connect(self._stage_default_policies)
        ctrl_bar.addWidget(apply_pol_btn)

        top_panel.body_layout.addLayout(ctrl_bar)
        root.addWidget(top_panel)

        tabs = QTabWidget()
        tabs.setUsesScrollButtons(False)
        root.addWidget(tabs, stretch=1)

        # Tab 1: Active Rules
        rules_tab = QWidget()
        rt_l = QVBoxLayout(rules_tab)
        rt_l.setContentsMargins(6, 6, 6, 6)
        rt_l.setSpacing(8)

        r_bar = QHBoxLayout()
        self.rule_search = QLineEdit()
        self.rule_search.setPlaceholderText(tr("Filter IPv4 & IPv6 firewall rules…"))
        self.rule_search.setClearButtonEnabled(True)
        self.rule_search.textChanged.connect(self._populate_rules_table)
        r_bar.addWidget(self.rule_search, stretch=1)

        add_rule_btn = QPushButton(tr("+ Add Rule…"))
        add_rule_btn.setStyleSheet("QPushButton { font-weight: bold; padding: 5px 12px; }")
        add_rule_btn.clicked.connect(self._open_add_rule_dialog)
        r_bar.addWidget(add_rule_btn)

        del_rule_btn = QPushButton(tr("Stage Delete Selected"))
        del_rule_btn.clicked.connect(self._stage_delete_selected_rule)
        r_bar.addWidget(del_rule_btn)
        rt_l.addLayout(r_bar)

        self.rules_table = QTableWidget(0, 6)
        self.rules_table.setHorizontalHeaderLabels(
            ["#", tr("IP"), tr("Action"), tr("Dir"), tr("To / Port"), tr("From & Comment")]
        )
        self.rules_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.rules_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.rules_table.setAlternatingRowColors(True)
        self.rules_table.verticalHeader().setVisible(False)
        hdr = self.rules_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        rt_l.addWidget(self.rules_table, stretch=1)
        tabs.addTab(rules_tab, tr("Active UFW Rules"))

        # Tab 2: Application Port Presets
        presets_tab = QWidget()
        pt_l = QVBoxLayout(presets_tab)
        pt_l.setContentsMargins(6, 6, 6, 6)
        pt_l.setSpacing(8)

        p_bar = QHBoxLayout()
        self.preset_search = QLineEdit()
        self.preset_search.setPlaceholderText(tr("Search /etc/ufw/applications.d/ presets…"))
        self.preset_search.setClearButtonEnabled(True)
        self.preset_search.textChanged.connect(self._populate_presets_table)
        p_bar.addWidget(self.preset_search, stretch=1)

        allow_any_btn = QPushButton(tr("Allow (Anywhere)"))
        allow_any_btn.clicked.connect(lambda: self._stage_preset_rule("allow", "any"))
        p_bar.addWidget(allow_any_btn)

        allow_lan_btn = QPushButton(tr("Allow (LAN 192.168.0.0/16)"))
        allow_lan_btn.clicked.connect(lambda: self._stage_preset_rule("allow", "192.168.0.0/16"))
        p_bar.addWidget(allow_lan_btn)

        deny_pr_btn = QPushButton(tr("Deny"))
        deny_pr_btn.clicked.connect(lambda: self._stage_preset_rule("deny", "any"))
        p_bar.addWidget(deny_pr_btn)
        pt_l.addLayout(p_bar)

        self.presets_table = QTableWidget(0, 4)
        self.presets_table.setHorizontalHeaderLabels([tr("Preset Name"), tr("Ports"), tr("Title"), tr("Description")])
        self.presets_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.presets_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.presets_table.setAlternatingRowColors(True)
        self.presets_table.verticalHeader().setVisible(False)
        phdr = self.presets_table.horizontalHeader()
        phdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        phdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        phdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        phdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        pt_l.addWidget(self.presets_table, stretch=1)

        tabs.addTab(presets_tab, tr("Application Port Presets (/etc/ufw/applications.d)"))

    def set_networks(self, view: nw.NetworkView) -> None:
        """One row per network this machine is on (and each trusted one it isn't on now)."""
        self._networks = view
        while self.trust_rows.count():
            item = self.trust_rows.takeAt(0)
            if (w := item.widget()) is not None:
                w.deleteLater()
        current = nw.current_networks(view)
        here = {str(c.network) for c in current}
        trusted = {str(t.network): t for t in view.trusted}
        for entry in current:
            home = view.trusted_for_cidr(entry.cidr)
            on = home is not None
            via = [i.name for i in view.interfaces if any(str(n) == entry.cidr for n in i.networks)]
            text = tr("{network} on {interfaces}, router {mac}").format(
                network=(home or entry).label, interfaces=", ".join(via), mac=entry.gateway_mac or tr("unknown")
            )
            self._add_trust_row(text, entry.cidr, on)
        for cidr, t in trusted.items():
            if cidr not in here:
                self._add_trust_row(tr("{network} (not connected now)").format(network=t.label), cidr, True)
        if not current and not trusted:
            self.trust_rows.addWidget(QLabel(tr("This machine isn't on a network with a router right now.")))

    def _add_trust_row(self, text: str, cidr: str, on: bool) -> None:
        box = QCheckBox(text)
        box.setChecked(on)
        box.toggled.connect(lambda checked, c=cidr: self._set_trusted(c, checked))
        self.trust_rows.addWidget(box)

    def _set_trusted(self, cidr: str, on: bool) -> None:
        if on:
            nw.trust(cidr, self._networks)
        else:
            nw.untrust(cidr)
        self.networksChanged.emit()

    def set_apparmor_available(self, on: bool) -> None:
        self._aa_available = on

    def set_firewall_backend(self, kind: str) -> None:
        """Show the view for the firewall in charge; warn when it is one Blocker can't edit (nftables)."""
        self._stack.setCurrentWidget(self.firewalld_panel if kind == "firewalld" else self._stack.widget(0))
        if kind == "nftables":
            self.backend_banner.set_text(
                tr(
                    "<b>{kind} manages this machine's firewall.</b> Rules staged here would be applied by UFW "
                    "and conflict with {kind}. Use your distribution's {kind} tools until Blocker supports it; "
                ).format(kind=kind)
                + (
                    tr("per-app network blocking still works through AppArmor and Bubblewrap.")
                    if self._aa_available
                    else tr("per-app network blocking still works through Bubblewrap.")
                )
            )
            self.backend_banner.setVisible(True)
        else:
            self.backend_banner.setVisible(False)

    def set_firewalld_state(self, state) -> None:
        self.firewalld_panel.set_state(state)

    def set_ufw_state(self, state: UfwState) -> None:
        self._state = state
        is_on = state.service_active and state.enabled_in_conf
        state_lbl = "Active" if is_on else "Inactive"
        v6_lbl = "On" if state.ipv6_enabled else "Off"
        self.svc_badge.set_badge(
            tr("{state_lbl} · IPv6={v6_lbl} · Log={log_level}").format(
                state_lbl=state_lbl, v6_lbl=v6_lbl, log_level=state.log_level
            ),
            "green" if is_on else "amber",
        )
        self.toggle_ufw_btn.setText(tr("Disable UFW") if is_on else tr("Enable UFW"))

        in_map = {"DROP": "deny", "REJECT": "reject", "ACCEPT": "allow"}
        in_val = in_map.get(state.default_input.upper(), "deny")
        out_val = in_map.get(state.default_output.upper(), "allow")
        if (i := self.in_pol_cb.findData(in_val)) >= 0:
            self.in_pol_cb.setCurrentIndex(i)
        if (o := self.out_pol_cb.findData(out_val)) >= 0:
            self.out_pol_cb.setCurrentIndex(o)

        self._populate_rules_table()
        self._populate_presets_table()

    def _populate_rules_table(self) -> None:
        q = self.rule_search.text().strip().lower()
        self.rules_table.setRowCount(0)
        self._displayed_rule_indices.clear()

        bold_font = QFont()
        bold_font.setWeight(QFont.Weight.DemiBold)

        for idx, r in enumerate(self._state.rules):
            summary = f"{r.action} {r.direction} {r.human_to} {r.human_from} {r.comment} {r.app_name}".lower()
            if q and q not in summary:
                continue
            row = self.rules_table.rowCount()
            self.rules_table.insertRow(row)
            self._displayed_rule_indices.append(idx)

            self.rules_table.setItem(row, 0, QTableWidgetItem(str(r.index)))
            self.rules_table.setItem(row, 1, QTableWidgetItem("IPv6" if r.ipv6 else "IPv4"))

            act_item = QTableWidgetItem(r.action.upper())
            act_item.setFont(bold_font)
            self.rules_table.setItem(row, 2, act_item)
            self.rules_table.setItem(row, 3, QTableWidgetItem(r.direction.upper()))
            self.rules_table.setItem(row, 4, QTableWidgetItem(r.human_to))

            from_txt = f"{r.human_from}  —  {r.comment}" if r.comment else r.human_from
            self.rules_table.setItem(row, 5, QTableWidgetItem(from_txt))

    def _populate_presets_table(self) -> None:
        q = self.preset_search.text().strip().lower()
        self.presets_table.setRowCount(0)
        self._filtered_presets.clear()

        for pr in self._state.app_presets:
            hay = f"{pr.name} {pr.title} {pr.ports} {pr.description}".lower()
            if q and q not in hay:
                continue
            row = self.presets_table.rowCount()
            self.presets_table.insertRow(row)
            self._filtered_presets.append(pr)
            self.presets_table.setItem(row, 0, QTableWidgetItem(pr.name))
            self.presets_table.setItem(row, 1, QTableWidgetItem(pr.ports))
            self.presets_table.setItem(row, 2, QTableWidgetItem(pr.title))
            self.presets_table.setItem(row, 3, QTableWidgetItem(pr.description))

    def _stage_toggle_ufw(self) -> None:
        currently_on = self._state.service_active and self._state.enabled_in_conf
        if currently_on:
            self.queue.stage(
                PrivilegedAction(kind="ufw_cmd", description="Disable UFW firewall", argv=["ufw", "disable"])
            )
        else:
            self.queue.stage(
                PrivilegedAction(
                    kind="service_cmd", description="Enable ufw.service", argv=["systemctl", "enable", "ufw"]
                )
            )
            self.queue.stage(
                PrivilegedAction(
                    kind="service_cmd", description="Start ufw.service", argv=["systemctl", "start", "ufw"]
                )
            )
            self.queue.stage(
                PrivilegedAction(
                    kind="ufw_cmd", description="Enable UFW packet filtering", argv=["ufw", "--force", "enable"]
                )
            )

    def _stage_default_policies(self) -> None:
        in_pol = self.in_pol_cb.currentData()
        out_pol = self.out_pol_cb.currentData()
        self.queue.stage(
            PrivilegedAction(
                kind="ufw_cmd",
                description=f"Set UFW default incoming policy to {in_pol.upper()}",
                argv=["ufw", "default", in_pol, "incoming"],
            )
        )
        self.queue.stage(
            PrivilegedAction(
                kind="ufw_cmd",
                description=f"Set UFW default outgoing policy to {out_pol.upper()}",
                argv=["ufw", "default", out_pol, "outgoing"],
            )
        )
        QMessageBox.information(self, tr("Staged"), tr("Staged UFW default policy update."))

    def _open_add_rule_dialog(self) -> None:
        dlg = AddUfwRuleDialog(self._state.app_presets, self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            argv, desc = dlg.build_argv_and_desc()
            self.queue.stage(PrivilegedAction(kind="ufw_cmd", description=desc, argv=argv))

    def _stage_delete_selected_rule(self) -> None:
        row = self.rules_table.currentRow()
        if row < 0 or row >= len(self._displayed_rule_indices):
            QMessageBox.information(self, tr("Select a Rule"), tr("Select a firewall rule in the table first."))
            return
        rule = self._state.rules[self._displayed_rule_indices[row]]
        argv = build_ufw_delete_argv(rule)
        self.queue.stage(
            PrivilegedAction(
                kind="ufw_cmd",
                description=f"Delete UFW rule #{rule.index}: {rule.action.upper()} {rule.human_to}",
                argv=argv,
            )
        )

    def _stage_preset_rule(self, action: str, peer: str) -> None:
        row = self.presets_table.currentRow()
        if row < 0 or row >= len(self._filtered_presets):
            QMessageBox.information(self, tr("Select a Preset"), tr("Select an application preset first."))
            return
        pr = self._filtered_presets[row]
        argv = build_ufw_add_argv(
            action=action,
            direction="in",
            peer_addr=peer,
            app_preset=pr.name,
            comment=f"Blocker: {pr.title}",
        )
        scope = "Anywhere" if peer == "any" else peer
        self.queue.stage(
            PrivilegedAction(
                kind="ufw_cmd",
                description=f"UFW {action.upper()} preset '{pr.name}' from {scope}",
                argv=argv,
            )
        )
