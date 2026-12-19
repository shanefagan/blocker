"""firewalld view of the Firewall page: what each active zone lets in, and staging changes."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from blocker.backends.firewalld import (
    PROTOCOLS,
    FirewalldState,
    build_firewalld_argv,
    describe_argv,
    valid_port,
)
from blocker.backends.polkit import ChangeQueue
from blocker.i18n import tr
from blocker.models import PrivilegedAction
from blocker.ui.widgets import BannerBox, PanelBox, StatusBadge


class OpenPortDialog(QDialog):
    def __init__(self, zone: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Open a Port in Zone {zone}").format(zone=zone))
        form = QFormLayout(self)
        self.port_edit = QLineEdit()
        self.port_edit.setPlaceholderText(tr("e.g. 8080, or a range such as 1714-1764"))
        self.port_edit.setAccessibleName(tr("Port or port range"))
        form.addRow(tr("Port or range:"), self.port_edit)
        self.proto_cb = QComboBox()
        for p in PROTOCOLS:
            self.proto_cb.addItem(p.upper(), p)
        self.proto_cb.setAccessibleName(tr("Protocol"))
        form.addRow(tr("Protocol:"), self.proto_cb)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText(tr("Stage"))
        buttons.accepted.connect(self._check)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)

    def value(self) -> tuple[str, str]:
        return self.port_edit.text().strip().replace(":", "-"), str(self.proto_cb.currentData())

    def _check(self) -> None:
        if valid_port(*self.value()):
            self.accept()
        else:
            QMessageBox.warning(
                self, tr("Not a Port"), tr("Enter a port from 1 to 65535, or a range such as 1714-1764.")
            )


class AllowServiceDialog(QDialog):
    def __init__(self, zone: str, services: list[str], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Allow a Service in Zone {zone}").format(zone=zone))
        form = QFormLayout(self)
        self.svc_cb = QComboBox()
        self.svc_cb.setEditable(True)
        self.svc_cb.addItems(services)
        self.svc_cb.setAccessibleName(tr("firewalld service"))
        form.addRow(tr("Service:"), self.svc_cb)
        form.addRow(QLabel(tr("A service opens the ports firewalld defines for it (for example ssh opens 22/tcp).")))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText(tr("Stage"))
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)

    def value(self) -> str:
        return self.svc_cb.currentText().strip()


class FirewalldPanel(QWidget):
    """Shows the default and active zones; stages port and service changes for the review dialog."""

    def __init__(self, queue: ChangeQueue, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.queue = queue
        self._state = FirewalldState()
        self._rows: list[tuple[str, str]] = []  # (kind, value) per table row: service, port, rich

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(10)

        self.error_banner = BannerBox("", "amber", self)
        self.error_banner.setVisible(False)
        root.addWidget(self.error_banner)

        top = PanelBox(
            tr("firewalld"),
            tr("Read over the system bus without root; changes apply to the running firewall and the saved zone"),
        )
        bar = QHBoxLayout()
        bar.setSpacing(10)
        self.state_badge = StatusBadge(tr("Checking…"), "gray")
        bar.addWidget(self.state_badge)
        bar.addWidget(QLabel(tr("Zone:")))
        self.zone_cb = QComboBox()
        self.zone_cb.setAccessibleName(tr("firewalld zone"))
        self.zone_cb.currentIndexChanged.connect(self._populate)
        bar.addWidget(self.zone_cb)
        self.zone_lbl = QLabel("")
        self.zone_lbl.setWordWrap(True)
        bar.addWidget(self.zone_lbl, stretch=1)
        top.body_layout.addLayout(bar)
        note = QLabel(
            tr(
                "firewalld decides which incoming connections each zone accepts. Outgoing traffic is allowed; "
                "to keep an app off the network, use its Permissions tab."
            )
        )
        note.setWordWrap(True)
        note.setStyleSheet("color: palette(placeholder-text);")
        top.body_layout.addWidget(note)
        root.addWidget(top)

        actions = QHBoxLayout()
        actions.addStretch(1)
        for label, slot in (
            ("+ Open Port…", self._open_port),
            ("+ Allow Service…", self._allow_service),
            ("Stage Remove Selected", self._remove_selected),
        ):
            btn = QPushButton(label)
            btn.clicked.connect(slot)
            actions.addWidget(btn)
        root.addLayout(actions)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels([tr("Allows"), tr("Ports"), tr("Details")])
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setAccessibleName(tr("What the selected zone accepts"))
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        root.addWidget(self.table, stretch=1)

    # ------------------------------------------------------------------
    def set_state(self, state: FirewalldState) -> None:
        self._state = state
        if state.error:
            self.error_banner.set_text(tr("<b>Can't read firewalld:</b> {error}.").format(error=state.error))
        self.error_banner.setVisible(bool(state.error))
        self.state_badge.set_badge(
            tr("Running · default zone {default_zone}").format(default_zone=state.default_zone)
            if state.running
            else tr("Not reachable"),
            "green" if state.running else "amber",
        )
        current = self.zone_cb.currentText()
        self.zone_cb.blockSignals(True)
        self.zone_cb.clear()
        for name in state.shown_zones:
            self.zone_cb.addItem(name)
        if (i := self.zone_cb.findText(current)) >= 0:
            self.zone_cb.setCurrentIndex(i)
        self.zone_cb.blockSignals(False)
        self._populate()

    def _zone(self) -> str:
        return self.zone_cb.currentText()

    def _populate(self) -> None:
        zone = self._state.zones.get(self._zone())
        self.table.setRowCount(0)
        self._rows.clear()
        if zone is None:
            self.zone_lbl.setText("")
            return
        bound = self._state.active_zones.get(zone.name, {})
        where = [*bound.get("interfaces", []), *bound.get("sources", [])]
        bits = [f"used by {', '.join(where)}" if where else "not bound to an interface"]
        if zone.name == self._state.default_zone:
            bits.append("default zone")
        if zone.target not in ("default", "%%REJECT%%"):
            bits.append(f"target {zone.target}" + (" (accepts everything)" if zone.target == "ACCEPT" else ""))
        if zone.masquerade:
            bits.append("masquerading")
        self.zone_lbl.setText(" · ".join(bits))
        for svc in zone.services:
            info = self._state.services.get(svc)
            self._add_row(
                "service", svc, f"Service {svc}", info.ports_label if info else "", info.short if info else ""
            )
        for port, proto in zone.ports:
            self._add_row("port", f"{port}/{proto}", "Port", f"{port}/{proto}", "")
        for rule in zone.rich_rules:
            self._add_row("rich", rule, "Rich rule", "", rule)

    def _add_row(self, kind: str, value: str, label: str, ports: str, detail: str) -> None:
        row = self.table.rowCount()
        self.table.insertRow(row)
        for col, text in enumerate((label, ports, detail)):
            self.table.setItem(row, col, QTableWidgetItem(text))
        self._rows.append((kind, value))

    # ------------------------------------------------------------------
    def _stage(self, argv: list[str]) -> None:
        self.queue.stage(PrivilegedAction(kind="firewalld_cmd", description=describe_argv(argv), argv=argv))

    def _open_port(self) -> None:
        if not self._zone():
            return
        dlg = OpenPortDialog(self._zone(), self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            port, proto = dlg.value()
            self._stage(build_firewalld_argv("add", self._zone(), port=port, proto=proto))

    def _allow_service(self) -> None:
        if not self._zone():
            return
        dlg = AllowServiceDialog(self._zone(), self._state.available_services, self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            self._stage(build_firewalld_argv("add", self._zone(), service=dlg.value()))
        except ValueError as exc:
            QMessageBox.warning(self, tr("Not a Service Name"), str(exc))

    def _remove_selected(self) -> None:
        row = self.table.currentRow()
        if not (0 <= row < len(self._rows)):
            QMessageBox.information(self, tr("Select a Row"), tr("Select a service or port in the table first."))
            return
        kind, value = self._rows[row]
        if kind == "rich":
            QMessageBox.information(
                self,
                tr("Rich Rules"),
                tr("Rich rules are shown for reference; change them with firewall-cmd or firewall-config."),
            )
            return
        if kind == "service":
            argv = build_firewalld_argv("remove", self._zone(), service=value)
        else:
            port, proto = value.split("/", 1)
            argv = build_firewalld_argv("remove", self._zone(), port=port, proto=proto)
        self._stage(argv)
