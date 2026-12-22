"""Pure-Python network topology & flow graph builder for the optional Radar Visual Flow Map."""

from __future__ import annotations

import contextlib
import ipaddress
import socket
from dataclasses import dataclass, field
from pathlib import Path

from blocker.i18n import count, tr
from blocker.models import (
    AppArmorProfile,
    DesktopApp,
    LiveSocketEndpoint,
    format_bytes,
)

KNOWN_PUBLIC_IPS: dict[str, tuple[str, str]] = {
    "1.1.1.1": ("Cloudflare DNS", "Anycast 1.1.1.1"),
    "1.0.0.1": ("Cloudflare DNS", "Anycast 1.0.0.1"),
    "8.8.8.8": ("Google Public DNS", "Anycast 8.8.8.8"),
    "8.8.4.4": ("Google Public DNS", "Anycast 8.8.4.4"),
    "9.9.9.9": ("Quad9 DNS", "Secure DNS 9.9.9.9"),
    "149.112.112.112": ("Quad9 DNS", "Secure DNS"),
    "208.67.222.222": ("OpenDNS", "Anycast 208.67.222.222"),
    "208.67.220.220": ("OpenDNS", "Anycast 208.67.220.220"),
    "224.0.0.251": ("mDNS Multicast", "Local Discovery :5353"),
    "239.255.255.250": ("SSDP / UPnP", "LAN Discovery :1900"),
}

LAN_PORT_LABELS: dict[int, str] = {
    22: "SSH",
    53: "LAN DNS",
    80: "LAN HTTP",
    443: "LAN HTTPS",
    445: "SMB Share",
    631: "IPP Printer",
    1716: "KDE Connect",
    1900: "SSDP / DLNA",
    5353: "mDNS",
    8008: "Cast Control",
    8009: "Google Cast / Speaker",
    8096: "Jellyfin",
    8443: "LAN HTTPS-Alt",
    27036: "Steam Remote Play",
    32400: "Plex Media",
    53317: "LocalSend",
}


@dataclass
class FlowAppNode:
    """Left-hand host application node in the visual flow map."""

    app_id: str
    name: str
    icon_name: str
    confinement: str  # "Enforce", "bwrap", "Complain", "Unconfined"
    confinement_variant: str  # "green", "purple", "blue", "amber"
    tx_rate_bps: float = 0.0
    rx_rate_bps: float = 0.0
    total_ebpf_bytes: int = 0
    socket_count: int = 0
    subtitle: str = ""


@dataclass
class FlowRemoteNode:
    """Middle (LAN/Listen) or right-hand (External WAN) endpoint node."""

    node_id: str
    column: str  # "lan" or "wan"
    scope_badge: str  # "LAN", "WAN", "DNS", "LISTEN", "eBPF"
    variant: str  # "teal", "cyan", "blue", "emerald", "purple"
    title: str
    subtitle: str
    tooltip: str = ""


@dataclass
class FlowEdge:
    """Directed visual flow edge between an app node and a remote/listen node."""

    edge_id: str
    app_id: str
    remote_id: str
    direction: str  # "outbound" or "inbound"
    proto: str
    label: str
    variant: str  # "cyan", "teal", "emerald", "amber", "purple"
    intensity: float = 1.0  # 0.4 (idle/listen) .. 3.0 (high throughput)
    conn_count: int = 1


@dataclass
class FlowGraphSnapshot:
    """Complete topology snapshot ready to lay out and render."""

    hostname: str = "localhost"
    app_nodes: list[FlowAppNode] = field(default_factory=list)
    lan_nodes: list[FlowRemoteNode] = field(default_factory=list)
    wan_nodes: list[FlowRemoteNode] = field(default_factory=list)
    edges: list[FlowEdge] = field(default_factory=list)


def read_arp_cache(arp_path: Path = Path("/proc/net/arp")) -> dict[str, tuple[str, str]]:
    """Read `/proc/net/arp` unprivileged into `{ip: (mac, interface)}`."""
    out: dict[str, tuple[str, str]] = {}
    if not arp_path.is_file():
        return out
    with contextlib.suppress(OSError):
        lines = arp_path.read_text(encoding="utf-8", errors="replace").splitlines()[1:]
        for line in lines:
            cols = line.split()
            if len(cols) >= 6 and cols[3] != "00:00:00:00:00:00":
                out[cols[0]] = (cols[3].lower(), cols[5])
    return out


_LAN_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def classify_ip_scope(addr: str) -> str:
    """Return 'loopback', 'multicast', 'lan', or 'wan' for an IP string."""
    if not addr or addr == "*":
        return "listen"
    with contextlib.suppress(ValueError):
        ip = ipaddress.ip_address(addr)
        if ip.is_loopback or ip.is_unspecified:
            return "loopback"
        if ip.is_multicast:
            return "multicast"
        if any(ip in net for net in _LAN_NETS):
            return "lan"
        return "wan"
    return "wan"


def _app_confinement(app: DesktopApp, profiles_by_file: dict[str, AppArmorProfile]) -> tuple[str, str]:
    """The app list's protection label; unprotected apps are amber so their WAN traffic stands out."""
    from blocker.permissions import launch_mode, protection

    p0 = profiles_by_file.get(app.matched_apparmor[0]) if app.matched_apparmor else app.selinux
    prot = protection(
        launch=launch_mode(wrapped=app.is_bwrap_overridden, saved=app.has_saved_bwrap),
        aa_mode=p0.mode if p0 is not None else None,
        outside=bool(app.outside_sandbox),
        selinux=app.selinux is not None,
    )
    if prot.label in ("None", "⚠ Outside"):
        return (tr("Not protected") if prot.label == "None" else tr(prot.label)), "amber"
    return tr(prot.label), prot.variant


def _rate_intensity(rate_bps: float) -> float:
    if rate_bps >= 512 * 1024:
        return 2.8
    if rate_bps >= 64 * 1024:
        return 2.1
    if rate_bps >= 4 * 1024:
        return 1.5
    if rate_bps > 0:
        return 1.15
    return 0.85


def _remote_node_for_endpoint(
    ep: LiveSocketEndpoint,
    arp_map: dict[str, tuple[str, str]],
) -> tuple[FlowRemoteNode | None, str, str]:
    """Return `(remote_node, direction, edge_variant)` or `(None, '', '')` for pure loopback."""
    if ep.state == "LISTEN" or ep.remote_port == 0 or ep.remote_addr == "*":
        if classify_ip_scope(ep.local_addr) == "loopback":
            return None, "", ""
        svc = LAN_PORT_LABELS.get(ep.local_port) or ep.service_hint or ep.proto
        nid = f"listen:{ep.proto}:{ep.local_port}"
        node = FlowRemoteNode(
            node_id=nid,
            column="lan",
            scope_badge="LISTEN",
            variant="emerald",
            title=f"Port :{ep.local_port} ({ep.proto})",
            subtitle=f"{svc} · Bind {ep.local_addr}",
            tooltip=f"Listening socket {ep.proto} {ep.local_addr}:{ep.local_port} ({svc})",
        )
        return node, "inbound", "emerald"

    r_ip = ep.remote_addr
    scope = classify_ip_scope(r_ip)
    if scope == "loopback":
        return None, "", ""

    if r_ip in KNOWN_PUBLIC_IPS:
        k_title, k_sub = KNOWN_PUBLIC_IPS[r_ip]
        col = "lan" if scope in ("lan", "multicast") else "wan"
        badge = "LAN" if col == "lan" else "DNS"
        var = "teal" if col == "lan" else "blue"
        node = FlowRemoteNode(
            node_id=f"known:{r_ip}",
            column=col,
            scope_badge=badge,
            variant=var,
            title=k_title,
            subtitle=f"{k_sub} · :{ep.remote_port}",
            tooltip=f"{k_title} ({r_ip}:{ep.remote_port}/{ep.proto})",
        )
        return node, "outbound", var

    if scope in ("lan", "multicast"):
        svc = LAN_PORT_LABELS.get(ep.remote_port) or ep.service_hint or f"{ep.proto} :{ep.remote_port}"
        arp_info = arp_map.get(r_ip)
        arp_str = f" · {arp_info[1]} ({arp_info[0][:8]}…)" if arp_info else ""
        node = FlowRemoteNode(
            node_id=f"lan:{r_ip}",
            column="lan",
            scope_badge="LAN",
            variant="teal",
            title=r_ip,
            subtitle=f"{svc} (:{ep.remote_port}){arp_str}",
            tooltip=f"LAN peer {r_ip}:{ep.remote_port} ({svc})"
            + (f"\nMAC: {arp_info[0]} via {arp_info[1]}" if arp_info else ""),
        )
        return node, "outbound", "teal"

    svc = ep.service_hint or f"{ep.proto} :{ep.remote_port}"
    node = FlowRemoteNode(
        node_id=f"wan:{r_ip}:{ep.remote_port}",
        column="wan",
        scope_badge="WAN",
        variant="cyan",
        title=r_ip,
        subtitle=f"{svc} (:{ep.remote_port})",
        tooltip=f"External endpoint {r_ip}:{ep.remote_port} ({ep.proto} {ep.state})",
    )
    return node, "outbound", "cyan"


def build_flow_graph(
    apps: list[DesktopApp],
    profiles_by_file: dict[str, AppArmorProfile],
    *,
    arp_cache: dict[str, tuple[str, str]] | None = None,
    max_wan_per_app: int = 3,
    max_lan_per_app: int = 4,
) -> FlowGraphSnapshot:
    """Build a compact, readable visual topology of active external & LAN app connections."""
    arp_map = arp_cache if arp_cache is not None else read_arp_cache()
    hostname = "localhost"
    with contextlib.suppress(OSError):
        hostname = socket.gethostname() or "localhost"

    app_nodes: list[FlowAppNode] = []
    lan_by_id: dict[str, FlowRemoteNode] = {}
    wan_by_id: dict[str, FlowRemoteNode] = {}
    edges_by_key: dict[tuple[str, str], FlowEdge] = {}

    # Deduplicate PWA / secondary .desktop shortcuts sharing the exact same underlying binary
    candidates = [
        a for a in apps if a.net_report.live_endpoints or a.net_report.listening_ports or a.net_report.has_ebpf_traffic
    ]
    candidates.sort(
        key=lambda a: ("--app-id=" in a.exec_line, "--app=" in a.exec_line, len(a.exec_line), a.name.lower())
    )
    deduped_apps: list[DesktopApp] = []
    seen_bins: set[str] = set()
    for a in candidates:
        bkey = a.binary_name.lower() or a.app_id
        if bkey in seen_bins:
            continue
        seen_bins.add(bkey)
        deduped_apps.append(a)

    # Sort active apps so highest live throughput / socket count sits at the top
    active_apps = sorted(
        deduped_apps,
        key=lambda a: (
            a.net_report.ebpf_tx_rate + a.net_report.ebpf_rx_rate,
            len(a.net_report.live_endpoints),
            a.net_report.ebpf_tx_bytes + a.net_report.ebpf_rx_bytes,
            a.name.lower(),
        ),
        reverse=True,
    )

    for app in active_apps[:12]:
        nr = app.net_report
        conf_lbl, conf_var = _app_confinement(app, profiles_by_file)
        rate = nr.ebpf_tx_rate + nr.ebpf_rx_rate
        intensity = _rate_intensity(rate)

        app_edges_added = 0
        wan_count_for_app = 0
        lan_count_for_app = 0
        overflow_wan = 0
        overflow_lan = 0
        overflow_ports: set[int] = set()

        for ep in nr.live_endpoints:
            rnode, direction, edge_var = _remote_node_for_endpoint(ep, arp_map)
            if rnode is None:
                continue

            if rnode.column == "wan" and rnode.node_id not in wan_by_id and wan_count_for_app >= max_wan_per_app:
                overflow_wan += 1
                if ep.remote_port:
                    overflow_ports.add(ep.remote_port)
                continue

            if rnode.column == "lan" and rnode.node_id not in lan_by_id and lan_count_for_app >= max_lan_per_app:
                overflow_lan += 1
                continue

            if rnode.column == "lan":
                if rnode.node_id not in lan_by_id:
                    lan_count_for_app += 1
                lan_by_id.setdefault(rnode.node_id, rnode)
            else:
                if rnode.node_id not in wan_by_id:
                    wan_count_for_app += 1
                wan_by_id.setdefault(rnode.node_id, rnode)

            # Highlight unconfined outbound WAN traffic in amber so security gaps stand out
            final_var = "amber" if (rnode.column == "wan" and conf_var == "amber") else edge_var
            ekey = (app.app_id, rnode.node_id)
            if ekey in edges_by_key:
                edges_by_key[ekey].conn_count += 1
            else:
                port_lbl = f":{ep.remote_port}" if ep.remote_port else f":{ep.local_port}"
                edges_by_key[ekey] = FlowEdge(
                    edge_id=f"{app.app_id}->{rnode.node_id}",
                    app_id=app.app_id,
                    remote_id=rnode.node_id,
                    direction=direction,
                    proto=ep.proto,
                    label=f"{ep.proto} {port_lbl}",
                    variant=final_var,
                    intensity=intensity if direction == "outbound" else 0.55,
                    conn_count=1,
                )
            app_edges_added += 1

        if overflow_lan > 0:
            ov_lan_id = f"lan:overflow:{app.app_id}"
            lan_by_id[ov_lan_id] = FlowRemoteNode(
                node_id=ov_lan_id,
                column="lan",
                scope_badge="LAN",
                variant="teal",
                title=f"+{overflow_lan} More LAN / Listen",
                subtitle=f"{app.name} local sockets",
                tooltip=f"{overflow_lan} additional LAN/listen sockets for {app.name}",
            )
            edges_by_key[(app.app_id, ov_lan_id)] = FlowEdge(
                edge_id=f"{app.app_id}->{ov_lan_id}",
                app_id=app.app_id,
                remote_id=ov_lan_id,
                direction="outbound",
                proto="LAN",
                label=f"{overflow_lan} local",
                variant="teal",
                intensity=intensity,
                conn_count=overflow_lan,
            )
            app_edges_added += 1

        if overflow_wan > 0:
            ov_id = f"wan:overflow:{app.app_id}"
            ports_s = ", ".join(f":{p}" for p in sorted(overflow_ports)[:3]) or "TCP/UDP"
            wan_by_id[ov_id] = FlowRemoteNode(
                node_id=ov_id,
                column="wan",
                scope_badge="WAN",
                variant="purple",
                title=f"+{overflow_wan} More Endpoints",
                subtitle=f"{app.name} pool ({ports_s})",
                tooltip=f"{overflow_wan} additional external sockets for {app.name} (inspect table for full list)",
            )
            edges_by_key[(app.app_id, ov_id)] = FlowEdge(
                edge_id=f"{app.app_id}->{ov_id}",
                app_id=app.app_id,
                remote_id=ov_id,
                direction="outbound",
                proto="TCP/UDP",
                label=f"{overflow_wan} conns",
                variant="amber" if conf_var == "amber" else "purple",
                intensity=intensity,
                conn_count=overflow_wan,
            )
            app_edges_added += 1

        # Short-lived eBPF packet burst where sockets closed before /proc/net snapshot
        if app_edges_added == 0 and nr.has_ebpf_traffic:
            burst_id = "wan:ebpf_burst"
            wan_by_id.setdefault(
                burst_id,
                FlowRemoteNode(
                    node_id=burst_id,
                    column="wan",
                    scope_badge="eBPF",
                    variant="purple",
                    title="Short-Lived Packet Bursts",
                    subtitle="Captured by kernel eBPF tracepoints",
                    tooltip="Transient UDP/TCP packets observed by sock_send_length / sock_recv_length",
                ),
            )
            edges_by_key[(app.app_id, burst_id)] = FlowEdge(
                edge_id=f"{app.app_id}->{burst_id}",
                app_id=app.app_id,
                remote_id=burst_id,
                direction="outbound",
                proto="eBPF",
                label=f"∑ {format_bytes(nr.ebpf_tx_bytes + nr.ebpf_rx_bytes)}",
                variant="purple",
                intensity=intensity,
                conn_count=1,
            )
            app_edges_added += 1

        if app_edges_added == 0:
            continue

        if rate >= 16.0:
            sub = f"↑{format_bytes(nr.ebpf_tx_rate)}/s · ↓{format_bytes(nr.ebpf_rx_rate)}/s"
        elif nr.has_ebpf_traffic:
            sub = f"∑ {format_bytes(nr.ebpf_tx_bytes + nr.ebpf_rx_bytes)} · {nr.active_sockets} sock"
        else:
            sub = count(len(nr.live_endpoints), "active socket")

        app_nodes.append(
            FlowAppNode(
                app_id=app.app_id,
                name=app.name,
                icon_name=app.icon_name,
                confinement=conf_lbl,
                confinement_variant=conf_var,
                tx_rate_bps=nr.ebpf_tx_rate,
                rx_rate_bps=nr.ebpf_rx_rate,
                total_ebpf_bytes=nr.ebpf_tx_bytes + nr.ebpf_rx_bytes,
                socket_count=len(nr.live_endpoints),
                subtitle=sub,
            )
        )

    return FlowGraphSnapshot(
        hostname=hostname,
        app_nodes=app_nodes,
        lan_nodes=list(lan_by_id.values()),
        wan_nodes=list(wan_by_id.values()),
        edges=list(edges_by_key.values()),
    )
