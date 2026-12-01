"""Optional Moncai-inspired live connection & eBPF packet flow visualizer (native QPainter)."""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import (
    QBrush,
    QColor,
    QFont,
    QFontMetrics,
    QHideEvent,
    QIcon,
    QMouseEvent,
    QPainter,
    QPainterPath,
    QPaintEvent,
    QPen,
    QRadialGradient,
    QResizeEvent,
    QShowEvent,
    QWheelEvent,
)
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from blocker.backends.flow_graph import (
    FlowAppNode,
    FlowGraphSnapshot,
    FlowRemoteNode,
    build_flow_graph,
)
from blocker.models import AppArmorProfile, DesktopApp
from blocker.ui.widgets import is_dark_mode

_PALETTE_DARK: dict[str, str] = {
    "cyan": "#06b6d4",
    "teal": "#14b8a6",
    "emerald": "#10b981",
    "blue": "#3b82f6",
    "purple": "#a855f7",
    "amber": "#f59e0b",
    "green": "#22c55e",
    "gray": "#94a3b8",
}

_PALETTE_LIGHT: dict[str, str] = {
    "cyan": "#0891b2",
    "teal": "#0d9488",
    "emerald": "#059669",
    "blue": "#2563eb",
    "purple": "#7e22ce",
    "amber": "#d97706",
    "green": "#16a34a",
    "gray": "#64748b",
}


@dataclass
class _PacketDot:
    edge_id: str
    t: float  # 0.0 -> 1.0
    speed: float
    reverse: bool
    variant: str
    radius: float


@dataclass
class _PulseRingFX:
    x: float
    y: float
    progress: float  # 0.0 -> 1.0
    variant: str


def _bezier_point(p0: QPointF, p1: QPointF, p2: QPointF, p3: QPointF, t: float) -> QPointF:
    inv = 1.0 - t
    inv2 = inv * inv
    inv3 = inv2 * inv
    t2 = t * t
    t3 = t2 * t
    return QPointF(
        inv3 * p0.x() + 3.0 * inv2 * t * p1.x() + 3.0 * inv * t2 * p2.x() + t3 * p3.x(),
        inv3 * p0.y() + 3.0 * inv2 * t * p1.y() + 3.0 * inv * t2 * p2.y() + t3 * p3.y(),
    )


class _FlowCanvasSurface(QWidget):
    """Interactive pan/zoom 30 FPS QPainter canvas rendering host apps, LAN/WAN peers, and packet FX."""

    appSelected = Signal(str)  # app_id or ""
    appActivated = Signal(str)  # double-clicked app_id

    APP_CARD_W = 248.0
    APP_CARD_H = 56.0
    REM_CARD_W = 240.0
    REM_CARD_H = 52.0

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMouseTracking(True)
        self.setMinimumHeight(340)

        self._snapshot = FlowGraphSnapshot()
        self._app_rects: dict[str, QRectF] = {}
        self._rem_rects: dict[str, QRectF] = {}
        self._host_box = QRectF()
        self._scene_bounds = QRectF(0, 0, 900, 500)

        self._pan = QPointF(24.0, 24.0)
        self._zoom = 1.0
        self._auto_fit_pending = True
        self._dragging = False
        self._drag_moved = False
        self._drag_start = QPointF()
        self._pan_start = QPointF()

        self._selected_app_id = ""
        self._hovered_id = ""
        self._known_edge_ids: set[str] = set()
        self._packets: list[_PacketDot] = []
        self._pulses: list[_PulseRingFX] = []
        self._tick_counter = 0
        self._paused = False
        self._icon_cache: dict[str, QIcon] = {}

        self._timer = QTimer(self)
        self._timer.setInterval(33)  # ~30 FPS, runs ONLY while visible & unpaused
        self._timer.timeout.connect(self._on_tick)

    @property
    def selected_app_id(self) -> str:
        return self._selected_app_id

    def set_paused(self, paused: bool) -> None:
        self._paused = paused
        self._sync_timer()
        self.update()

    def set_snapshot(self, snap: FlowGraphSnapshot) -> None:
        prev_empty = not self._snapshot.app_nodes
        new_edge_ids = {e.edge_id for e in snap.edges}
        fresh_edges = new_edge_ids - self._known_edge_ids
        self._known_edge_ids = new_edge_ids
        self._snapshot = snap

        if self._selected_app_id and not any(n.app_id == self._selected_app_id for n in snap.app_nodes):
            self._selected_app_id = ""

        self._layout_nodes()

        # Spawn arrival pulse rings for newly discovered connections
        if not prev_empty:
            for e in snap.edges:
                if e.edge_id in fresh_edges and e.remote_id in self._rem_rects:
                    rc = self._rem_rects[e.remote_id].center()
                    self._pulses.append(_PulseRingFX(rc.x(), rc.y(), 0.0, e.variant))

        if prev_empty and snap.app_nodes:
            self._auto_fit_pending = True
        if self._auto_fit_pending and self.width() > 80 and self.height() > 80:
            self.fit_view()
            self._auto_fit_pending = False
        self.update()

    def fit_view(self) -> None:
        self._layout_nodes()
        if self._scene_bounds.width() <= 1 or self._scene_bounds.height() <= 1:
            self._zoom = 1.0
            self._pan = QPointF(24.0, 24.0)
            self.update()
            return
        avail_w = max(120.0, float(self.width()) - 48.0)
        avail_h = max(120.0, float(self.height()) - 48.0)
        zx = avail_w / self._scene_bounds.width()
        zy = avail_h / self._scene_bounds.height()
        self._zoom = max(0.55, min(1.15, min(zx, zy)))
        scaled_w = self._scene_bounds.width() * self._zoom
        scaled_h = self._scene_bounds.height() * self._zoom
        self._pan = QPointF(
            max(18.0, (float(self.width()) - scaled_w) * 0.5 - self._scene_bounds.left() * self._zoom),
            max(18.0, (float(self.height()) - scaled_h) * 0.5 - self._scene_bounds.top() * self._zoom),
        )
        self.update()

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        if self._auto_fit_pending and self._snapshot.app_nodes:
            self.fit_view()
            self._auto_fit_pending = False
        self._sync_timer()

    def hideEvent(self, event: QHideEvent) -> None:
        self._timer.stop()
        super().hideEvent(event)

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        if self._auto_fit_pending and self._snapshot.app_nodes:
            self.fit_view()
            self._auto_fit_pending = False

    def _sync_timer(self) -> None:
        if self.isVisible() and not self._paused:
            if not self._timer.isActive():
                self._timer.start()
        else:
            self._timer.stop()

    def _layout_nodes(self) -> None:
        self._app_rects.clear()
        self._rem_rects.clear()

        apps = self._snapshot.app_nodes
        raw_lans = list(self._snapshot.lan_nodes)
        raw_wans = list(self._snapshot.wan_nodes)
        if not apps:
            self._host_box = QRectF(0, 0, 320, 140)
            self._scene_bounds = self._host_box
            return

        has_lan = bool(raw_lans)
        has_wan = bool(raw_wans)

        # Sort LAN and WAN nodes by average Y rank of connected apps (barycenter) to minimize wire crossings
        app_rank = {a.app_id: float(idx) for idx, a in enumerate(apps)}

        def _barycenter(rem_id: str, fallback: int) -> tuple[float, int]:
            ranks = [app_rank[e.app_id] for e in self._snapshot.edges if e.remote_id == rem_id and e.app_id in app_rank]
            avg = (sum(ranks) / len(ranks)) if ranks else float(fallback)
            return (avg, fallback)

        lans = [n for _, n in sorted(enumerate(raw_lans), key=lambda iv: _barycenter(iv[1].node_id, iv[0]))]
        wans = [n for _, n in sorted(enumerate(raw_wans), key=lambda iv: _barycenter(iv[1].node_id, iv[0]))]
        self._snapshot.lan_nodes = lans
        self._snapshot.wan_nodes = wans

        # Split Wing Topology:
        #   [ LAN Peers & Listen ]  <---  [ HOST · Apps ]  --->  [ External WAN & DNS ]
        # Zero wires ever cross over another column of cards!
        wing_gap = 148.0
        if has_lan:
            lan_x = 24.0
            app_x = lan_x + self.REM_CARD_W + wing_gap
        else:
            lan_x = 0.0
            app_x = 36.0
        wan_x = app_x + self.APP_CARD_W + wing_gap

        app_gap = 16.0
        rem_gap = 11.0

        app_total_h = len(apps) * self.APP_CARD_H + max(0, len(apps) - 1) * app_gap
        lan_total_h = len(lans) * self.REM_CARD_H + max(0, len(lans) - 1) * rem_gap if has_lan else 0.0
        wan_total_h = len(wans) * self.REM_CARD_H + max(0, len(wans) - 1) * rem_gap if has_wan else 0.0
        max_h = max(app_total_h + 66.0, lan_total_h + 48.0, wan_total_h + 48.0, 220.0)

        app_start_y = 50.0 + max(0.0, (max_h - 66.0 - app_total_h) * 0.5)
        for i, anode in enumerate(apps):
            y = app_start_y + i * (self.APP_CARD_H + app_gap)
            self._app_rects[anode.app_id] = QRectF(app_x, y, self.APP_CARD_W, self.APP_CARD_H)

        self._host_box = QRectF(
            app_x - 18.0,
            app_start_y - 40.0,
            self.APP_CARD_W + 36.0,
            app_total_h + 56.0,
        )

        if has_lan:
            lan_start_y = 46.0 + max(0.0, (max_h - 48.0 - lan_total_h) * 0.5)
            for i, rnode in enumerate(lans):
                y = lan_start_y + i * (self.REM_CARD_H + rem_gap)
                self._rem_rects[rnode.node_id] = QRectF(lan_x, y, self.REM_CARD_W, self.REM_CARD_H)

        if has_wan:
            wan_start_y = 46.0 + max(0.0, (max_h - 48.0 - wan_total_h) * 0.5)
            for i, rnode in enumerate(wans):
                y = wan_start_y + i * (self.REM_CARD_H + rem_gap)
                self._rem_rects[rnode.node_id] = QRectF(wan_x, y, self.REM_CARD_W, self.REM_CARD_H)

        right_edge = self._host_box.right() + 18.0
        if has_wan:
            right_edge = max(right_edge, wan_x + self.REM_CARD_W + 24.0)
        self._scene_bounds = QRectF(0.0, 0.0, right_edge, max_h + 18.0)

    def _on_tick(self) -> None:
        self._tick_counter += 1
        dt = 0.033

        # Advance pulses
        alive_pulses: list[_PulseRingFX] = []
        for pl in self._pulses:
            pl.progress += dt / 0.85
            if pl.progress < 1.0:
                alive_pulses.append(pl)
        self._pulses = alive_pulses

        # Spawn new packets periodically along active edges
        edge_map = {e.edge_id: e for e in self._snapshot.edges}
        if len(self._packets) < 90:
            for idx, edge in enumerate(self._snapshot.edges):
                if self._selected_app_id and edge.app_id != self._selected_app_id:
                    continue
                period = max(8, int(34 / max(0.45, edge.intensity)))
                if (self._tick_counter + idx * 5) % period == 0:
                    self._packets.append(
                        _PacketDot(
                            edge_id=edge.edge_id,
                            t=0.0,
                            speed=0.52 * max(0.65, min(2.4, edge.intensity)),
                            reverse=(edge.direction == "inbound"),
                            variant=edge.variant,
                            radius=3.2 if edge.intensity < 1.8 else 4.2,
                        )
                    )

        alive_pkts: list[_PacketDot] = []
        for pkt in self._packets:
            if pkt.edge_id not in edge_map:
                continue
            pkt.t += dt * pkt.speed
            if pkt.t < 1.0:
                alive_pkts.append(pkt)
        self._packets = alive_pkts

        self.update()

    def _to_world(self, pos: QPointF) -> QPointF:
        return QPointF((pos.x() - self._pan.x()) / self._zoom, (pos.y() - self._pan.y()) / self._zoom)

    def _hit_test(self, world_pt: QPointF) -> tuple[str, str]:
        """Return `('app', app_id)` or `('rem', node_id)` or `('', '')`."""
        for aid, rect in self._app_rects.items():
            if rect.contains(world_pt):
                return "app", aid
        for rid, rect in self._rem_rects.items():
            if rect.contains(world_pt):
                return "rem", rid
        return "", ""

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self._dragging = True
            self._drag_moved = False
            self._drag_start = event.position()
            self._pan_start = QPointF(self._pan)

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        if self._dragging:
            delta = event.position() - self._drag_start
            if delta.manhattanLength() > 4:
                self._drag_moved = True
            self._pan = self._pan_start + delta
            self.update()
            return

        wpt = self._to_world(event.position())
        kind, hid = self._hit_test(wpt)
        new_hover = f"{kind}:{hid}" if kind else ""
        if new_hover != self._hovered_id:
            self._hovered_id = new_hover
            self.setCursor(Qt.CursorShape.PointingHandCursor if kind == "app" else Qt.CursorShape.OpenHandCursor)
            tip = ""
            if kind == "rem":
                rn = next((r for r in self._snapshot.lan_nodes + self._snapshot.wan_nodes if r.node_id == hid), None)
                if rn:
                    tip = rn.tooltip
            elif kind == "app":
                an = next((a for a in self._snapshot.app_nodes if a.app_id == hid), None)
                if an:
                    tip = f"{an.name} ({an.confinement})\nClick to focus flows · Double-click to open in Workbench"
            self.setToolTip(tip)
            self.update()

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self._dragging:
            was_drag = self._drag_moved
            self._dragging = False
            if not was_drag:
                wpt = self._to_world(event.position())
                kind, hid = self._hit_test(wpt)
                if kind == "app":
                    self._selected_app_id = "" if self._selected_app_id == hid else hid
                else:
                    self._selected_app_id = ""
                self.appSelected.emit(self._selected_app_id)
                self.update()

    def mouseDoubleClickEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            wpt = self._to_world(event.position())
            kind, hid = self._hit_test(wpt)
            if kind == "app":
                self.appActivated.emit(hid)

    def wheelEvent(self, event: QWheelEvent) -> None:
        delta_y = event.angleDelta().y()
        if delta_y == 0:
            return
        factor = 1.12 if delta_y > 0 else (1.0 / 1.12)
        old_zoom = self._zoom
        new_zoom = max(0.5, min(1.85, old_zoom * factor))
        cursor_pos = event.position()
        world_before = QPointF(
            (cursor_pos.x() - self._pan.x()) / old_zoom,
            (cursor_pos.y() - self._pan.y()) / old_zoom,
        )
        self._zoom = new_zoom
        self._pan = QPointF(
            cursor_pos.x() - world_before.x() * new_zoom,
            cursor_pos.y() - world_before.y() * new_zoom,
        )
        self.update()

    def _color(self, variant: str, dark: bool) -> QColor:
        pal = _PALETTE_DARK if dark else _PALETTE_LIGHT
        return QColor(pal.get(variant, pal["cyan"]))

    def _get_icon(self, icon_name: str) -> QIcon:
        if icon_name not in self._icon_cache:
            ic = QIcon.fromTheme(icon_name)
            if ic.isNull() and Path(icon_name).exists():
                ic = QIcon(icon_name)
            if ic.isNull():
                ic = QIcon.fromTheme("application-x-executable")
            self._icon_cache[icon_name] = ic
        return self._icon_cache[icon_name]

    def _edge_ctrl_points(self, app_id: str, rem_id: str) -> tuple[QPointF, QPointF, QPointF, QPointF] | None:
        ar = self._app_rects.get(app_id)
        rr = self._rem_rects.get(rem_id)
        if ar is None or rr is None:
            return None
        # Left wing (LAN): App left edge -> LAN card right edge
        if rr.center().x() < ar.center().x():
            p0 = QPointF(ar.left(), ar.center().y())
            p3 = QPointF(rr.right(), rr.center().y())
            dx = max(50.0, (p0.x() - p3.x()) * 0.46)
            return p0, QPointF(p0.x() - dx, p0.y()), QPointF(p3.x() + dx, p3.y()), p3

        # Right wing (WAN): App right edge -> WAN card left edge
        p0 = QPointF(ar.right(), ar.center().y())
        p3 = QPointF(rr.left(), rr.center().y())
        dx = max(50.0, (p3.x() - p0.x()) * 0.46)
        return p0, QPointF(p0.x() + dx, p0.y()), QPointF(p3.x() - dx, p3.y()), p3

    def paintEvent(self, _event: QPaintEvent) -> None:
        dark = is_dark_mode()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)

        bg = QColor("#0b1120") if dark else QColor("#f8fafc")
        p.fillRect(self.rect(), bg)

        # Subtle dot grid
        grid_col = QColor(255, 255, 255, 18) if dark else QColor(15, 23, 42, 22)
        p.setPen(QPen(grid_col, 1.5))
        step = max(18, int(28 * self._zoom))
        ox = int(self._pan.x()) % step
        oy = int(self._pan.y()) % step
        for gx in range(ox, self.width(), step):
            for gy in range(oy, self.height(), step):
                p.drawPoint(gx, gy)

        if not self._snapshot.app_nodes:
            f = p.font()
            f.setPointSize(f.pointSize() + 1)
            p.setFont(f)
            p.setPen(QColor("#94a3b8") if dark else QColor("#64748b"))
            p.drawText(
                self.rect(),
                Qt.AlignmentFlag.AlignCenter,
                "No live external/LAN sockets right now.\n"
                "Open a browser/app or click '▶ Start eBPF Monitor' above to watch live flows.",
            )
            p.end()
            return

        p.save()
        p.translate(self._pan)
        p.scale(self._zoom, self._zoom)

        # 1. Host Boundary Group Box
        hb_bg = QColor(30, 41, 59, 110) if dark else QColor(226, 232, 240, 150)
        hb_bd = QColor(148, 163, 184, 70) if dark else QColor(100, 116, 139, 90)
        p.setBrush(QBrush(hb_bg))
        p.setPen(QPen(hb_bd, 1.2, Qt.PenStyle.DashLine))
        p.drawRoundedRect(self._host_box, 12.0, 12.0)

        hdr_font = QFont(p.font())
        hdr_font.setWeight(QFont.Weight.Bold)
        hdr_font.setPointSize(9)
        p.setFont(hdr_font)
        p.setPen(QColor("#cbd5e1") if dark else QColor("#334155"))
        p.drawText(
            QRectF(self._host_box.left() + 14.0, self._host_box.top() + 8.0, self._host_box.width() - 20.0, 22.0),
            Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
            f"HOST · {self._snapshot.hostname}",
        )

        # Column headers for LAN / WAN
        if self._snapshot.lan_nodes:
            first_lan = self._rem_rects[self._snapshot.lan_nodes[0].node_id]
            p.setPen(self._color("teal", dark))
            p.drawText(
                QRectF(first_lan.left(), first_lan.top() - 28.0, self.REM_CARD_W, 20.0),
                Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                "LAN PEERS & LISTENING PORTS",
            )
        if self._snapshot.wan_nodes:
            first_wan = self._rem_rects[self._snapshot.wan_nodes[0].node_id]
            p.setPen(self._color("cyan", dark))
            p.drawText(
                QRectF(first_wan.left(), first_wan.top() - 28.0, self.REM_CARD_W, 20.0),
                Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                "EXTERNAL WAN & DNS",
            )

        # 2. S-Curve Bezier Edges
        edge_lookup = {e.edge_id: e for e in self._snapshot.edges}
        for edge in self._snapshot.edges:
            pts = self._edge_ctrl_points(edge.app_id, edge.remote_id)
            if pts is None:
                continue
            p0, p1, p2, p3 = pts
            dimmed = bool(self._selected_app_id and edge.app_id != self._selected_app_id)
            col = self._color(edge.variant, dark)

            path = QPainterPath(p0)
            path.cubicTo(p1, p2, p3)

            # Soft outer glow on active/focused curves
            if not dimmed:
                glow = QColor(col)
                glow.setAlpha(45 if dark else 32)
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.setPen(QPen(glow, 4.8))
                p.drawPath(path)

            line_col = QColor(col)
            line_col.setAlpha(42 if dimmed else (195 if dark else 175))
            pen = QPen(line_col, 1.8 if edge.conn_count == 1 else min(3.2, 1.6 + math.log2(edge.conn_count + 1) * 0.5))
            if edge.direction == "inbound":
                pen.setStyle(Qt.PenStyle.DashLine)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(pen)
            p.drawPath(path)

        # 3. Animated Packet Dots + Trails
        p.setPen(Qt.PenStyle.NoPen)
        for pkt in self._packets:
            edge = edge_lookup.get(pkt.edge_id)
            if edge is None:
                continue
            if self._selected_app_id and edge.app_id != self._selected_app_id:
                continue
            pts = self._edge_ctrl_points(edge.app_id, edge.remote_id)
            if pts is None:
                continue
            p0, p1, p2, p3 = pts
            col = self._color(pkt.variant, dark)

            # 3 trailing echo dots
            for step_idx in range(3, 0, -1):
                trail_t = pkt.t - step_idx * 0.032
                if trail_t < 0.0:
                    continue
                eff_t = 1.0 - trail_t if pkt.reverse else trail_t
                tp = _bezier_point(p0, p1, p2, p3, eff_t)
                tc = QColor(col)
                tc.setAlpha(max(20, 130 - step_idx * 35))
                p.setBrush(QBrush(tc))
                r = pkt.radius * (1.0 - step_idx * 0.2)
                p.drawEllipse(tp, r, r)

            eff_head = 1.0 - pkt.t if pkt.reverse else pkt.t
            hp = _bezier_point(p0, p1, p2, p3, eff_head)
            grad = QRadialGradient(hp, pkt.radius * 2.6)
            core = QColor("#ffffff") if dark else col.lighter(135)
            halo = QColor(col)
            halo.setAlpha(180)
            zero = QColor(col)
            zero.setAlpha(0)
            grad.setColorAt(0.0, core)
            grad.setColorAt(0.45, halo)
            grad.setColorAt(1.0, zero)
            p.setBrush(QBrush(grad))
            p.drawEllipse(hp, pkt.radius * 2.4, pkt.radius * 2.4)

        # 4. Arrival Pulse Rings
        p.setBrush(Qt.BrushStyle.NoBrush)
        for pl in self._pulses:
            pcol = self._color(pl.variant, dark)
            pcol.setAlpha(int((1.0 - pl.progress) * 190))
            p.setPen(QPen(pcol, 2.2 * (1.0 - pl.progress * 0.5)))
            rad = 18.0 + pl.progress * 44.0
            p.drawEllipse(QPointF(pl.x, pl.y), rad, rad)

        # 5. App Nodes
        for anode in self._snapshot.app_nodes:
            rect = self._app_rects[anode.app_id]
            selected = self._selected_app_id == anode.app_id
            hovered = self._hovered_id == f"app:{anode.app_id}"
            dimmed = bool(self._selected_app_id and not selected)
            self._draw_app_card(p, anode, rect, dark=dark, selected=selected, hovered=hovered, dimmed=dimmed)

        # 6. Remote Nodes (LAN + WAN)
        connected_rems: set[str] = set()
        if self._selected_app_id:
            connected_rems = {e.remote_id for e in self._snapshot.edges if e.app_id == self._selected_app_id}

        for rnode in self._snapshot.lan_nodes + self._snapshot.wan_nodes:
            rect = self._rem_rects[rnode.node_id]
            hovered = self._hovered_id == f"rem:{rnode.node_id}"
            dimmed = bool(self._selected_app_id and rnode.node_id not in connected_rems)
            self._draw_remote_card(p, rnode, rect, dark=dark, hovered=hovered, dimmed=dimmed)

        p.restore()
        p.end()

    def _draw_app_card(
        self,
        p: QPainter,
        node: FlowAppNode,
        rect: QRectF,
        *,
        dark: bool,
        selected: bool,
        hovered: bool,
        dimmed: bool,
    ) -> None:
        accent = self._color(node.confinement_variant, dark)
        card_bg = QColor("#1e293b") if dark else QColor("#ffffff")
        if dimmed:
            card_bg.setAlpha(120)
        bd = QColor(accent if (selected or hovered) else ("#334155" if dark else "#cbd5e1"))
        if dimmed:
            bd.setAlpha(90)

        p.setBrush(QBrush(card_bg))
        p.setPen(QPen(bd, 2.0 if selected else 1.2))
        p.drawRoundedRect(rect, 9.0, 9.0)

        # Left confinement accent bar
        bar = QRectF(rect.left() + 2.0, rect.top() + 7.0, 3.5, rect.height() - 14.0)
        bar_col = QColor(accent)
        if dimmed:
            bar_col.setAlpha(100)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(bar_col))
        p.drawRoundedRect(bar, 1.8, 1.8)

        # Icon
        ic = self._get_icon(node.icon_name)
        pm = ic.pixmap(26, 26)
        p.drawPixmap(int(rect.left() + 12), int(rect.center().y() - 13), pm)

        # App Name
        title_f = QFont(p.font())
        title_f.setWeight(QFont.Weight.DemiBold)
        title_f.setPointSize(9)
        p.setFont(title_f)
        txt_col = QColor("#f8fafc") if dark else QColor("#0f172a")
        if dimmed:
            txt_col.setAlpha(120)
        p.setPen(txt_col)
        fm = QFontMetrics(title_f)
        elided = fm.elidedText(node.name, Qt.TextElideMode.ElideRight, 118)
        p.drawText(
            QRectF(rect.left() + 44.0, rect.top() + 7.0, 122.0, 20.0),
            Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
            elided,
        )

        # Confinement pill top-right
        pill_f = QFont(p.font())
        pill_f.setPointSize(7)
        pill_f.setWeight(QFont.Weight.Bold)
        p.setFont(pill_f)
        pfm = QFontMetrics(pill_f)
        pw = min(74.0, float(pfm.horizontalAdvance(node.confinement) + 12))
        pill_rect = QRectF(rect.right() - pw - 8.0, rect.top() + 8.0, pw, 17.0)
        pill_bg = QColor(accent)
        pill_bg.setAlpha(42 if dark else 30)
        p.setBrush(QBrush(pill_bg))
        p.setPen(QPen(accent, 0.9))
        p.drawRoundedRect(pill_rect, 4.0, 4.0)
        p.drawText(pill_rect, Qt.AlignmentFlag.AlignCenter, node.confinement)

        # Subtitle (throughput / sockets)
        sub_f = QFont(p.font())
        sub_f.setPointSize(8)
        p.setFont(sub_f)
        sub_col = QColor("#94a3b8") if dark else QColor("#64748b")
        if dimmed:
            sub_col.setAlpha(110)
        p.setPen(sub_col)
        p.drawText(
            QRectF(rect.left() + 44.0, rect.top() + 29.0, rect.width() - 52.0, 19.0),
            Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
            node.subtitle,
        )

        # Left and/or Right connection port dots depending on active edges
        has_left = any(
            e.app_id == node.app_id and (rr := self._rem_rects.get(e.remote_id)) and rr.center().x() < rect.center().x()
            for e in self._snapshot.edges
        )
        has_right = any(
            e.app_id == node.app_id and (rr := self._rem_rects.get(e.remote_id)) and rr.center().x() > rect.center().x()
            for e in self._snapshot.edges
        )
        port_col = QColor(accent)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(port_col))
        if has_left:
            p.drawEllipse(QPointF(rect.left(), rect.center().y()), 3.5, 3.5)
        if has_right:
            p.drawEllipse(QPointF(rect.right(), rect.center().y()), 3.5, 3.5)

    def _draw_remote_card(
        self,
        p: QPainter,
        node: FlowRemoteNode,
        rect: QRectF,
        *,
        dark: bool,
        hovered: bool,
        dimmed: bool,
    ) -> None:
        accent = self._color(node.variant, dark)
        card_bg = QColor("#172033") if dark else QColor("#ffffff")
        if dimmed:
            card_bg.setAlpha(105)
        bd = QColor(accent if hovered else ("#334155" if dark else "#cbd5e1"))
        if dimmed:
            bd.setAlpha(80)

        p.setBrush(QBrush(card_bg))
        p.setPen(QPen(bd, 1.6 if hovered else 1.1))
        p.drawRoundedRect(rect, 8.0, 8.0)

        # Scope badge left
        pill_f = QFont(p.font())
        pill_f.setPointSize(7)
        pill_f.setWeight(QFont.Weight.Bold)
        p.setFont(pill_f)
        pfm = QFontMetrics(pill_f)
        pw = max(36.0, float(pfm.horizontalAdvance(node.scope_badge) + 10))
        pill_rect = QRectF(rect.left() + 9.0, rect.top() + 8.0, pw, 16.0)
        pill_bg = QColor(accent)
        pill_bg.setAlpha(45 if dark else 28)
        p.setBrush(QBrush(pill_bg))
        p.setPen(QPen(accent, 0.9))
        p.drawRoundedRect(pill_rect, 4.0, 4.0)
        p.drawText(pill_rect, Qt.AlignmentFlag.AlignCenter, node.scope_badge)

        # Title
        title_f = QFont(p.font())
        title_f.setWeight(QFont.Weight.DemiBold)
        title_f.setPointSize(9)
        p.setFont(title_f)
        txt_col = QColor("#f1f5f9") if dark else QColor("#0f172a")
        if dimmed:
            txt_col.setAlpha(110)
        p.setPen(txt_col)
        fm = QFontMetrics(title_f)
        avail_w = rect.width() - (pw + 22.0)
        elided = fm.elidedText(node.title, Qt.TextElideMode.ElideRight, int(avail_w))
        p.drawText(
            QRectF(pill_rect.right() + 7.0, rect.top() + 6.0, avail_w, 20.0),
            Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
            elided,
        )

        # Subtitle
        sub_f = QFont(p.font())
        sub_f.setPointSize(8)
        p.setFont(sub_f)
        sub_col = QColor("#94a3b8") if dark else QColor("#64748b")
        if dimmed:
            sub_col.setAlpha(100)
        p.setPen(sub_col)
        sfm = QFontMetrics(sub_f)
        sub_elided = sfm.elidedText(node.subtitle, Qt.TextElideMode.ElideRight, int(rect.width() - 18.0))
        p.drawText(
            QRectF(rect.left() + 10.0, rect.top() + 27.0, rect.width() - 18.0, 19.0),
            Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
            sub_elided,
        )

        # Facing port dot (right side for LAN wing, left side for WAN wing)
        port_x = rect.right() if node.column == "lan" else rect.left()
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(accent))
        p.drawEllipse(QPointF(port_x, rect.center().y()), 3.2, 3.2)


class FlowMapWidget(QWidget):
    """Self-contained optional Visual Flow Map panel for Network Radar."""

    appSelected = Signal(str)
    inspectAppRequested = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        vbox = QVBoxLayout(self)
        vbox.setContentsMargins(0, 0, 0, 0)
        vbox.setSpacing(6)

        bar = QHBoxLayout()
        bar.setSpacing(12)
        legend = QLabel(
            "<b>Legend:</b> &nbsp;"
            "<span style='color:#06b6d4;'>●</span> Confined WAN &nbsp;·&nbsp; "
            "<span style='color:#f59e0b;'>●</span> Unconfined WAN &nbsp;·&nbsp; "
            "<span style='color:#14b8a6;'>●</span> LAN Peer &nbsp;·&nbsp; "
            "<span style='color:#10b981;'>●</span> Listening Port"
        )
        bar.addWidget(legend)
        bar.addStretch(1)

        hint = QLabel("Drag to pan · Wheel to zoom · Click app to focus · Double-click to open")
        hint.setStyleSheet("color: palette(placeholder-text);")
        bar.addWidget(hint)

        self.pause_ck = QCheckBox("Pause FX")
        self.pause_ck.toggled.connect(lambda checked: self.canvas.set_paused(checked))
        bar.addWidget(self.pause_ck)

        fit_btn = QPushButton("⊡ Fit View")
        fit_btn.clicked.connect(lambda: self.canvas.fit_view())
        bar.addWidget(fit_btn)
        vbox.addLayout(bar)

        self.canvas = _FlowCanvasSurface(self)
        self.canvas.appSelected.connect(self.appSelected.emit)
        self.canvas.appActivated.connect(self.inspectAppRequested.emit)
        vbox.addWidget(self.canvas, stretch=1)

    @property
    def selected_app_id(self) -> str:
        return self.canvas.selected_app_id

    def set_data(self, apps: list[DesktopApp], profiles_by_file: dict[str, AppArmorProfile]) -> None:
        snap = build_flow_graph(apps, profiles_by_file)
        self.canvas.set_snapshot(snap)
