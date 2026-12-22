"""Incoming connections per app: what it listens on, what that port is usually for, and whether
the firewall lets other machines reach it.

Read without root from /proc/net (through the app's network report), UFW's rule files and
firewalld over D-Bus. Policies can name the incoming ports an app needs (`inbound:`); the plan
then opens exactly those in the firewall.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from blocker.backends.firewalld import FirewalldState
    from blocker.backends.networks import NetworkView
    from blocker.models import DesktopApp, UfwRule, UfwState

EPHEMERAL_START = 32768  # Linux's default ip_local_port_range starts here


@dataclass(frozen=True)
class PortInfo:
    """A port or range that is commonly assigned to one service (IANA or de facto)."""

    lo: int
    hi: int
    proto: str  # tcp | udp | both
    name: str
    apps: tuple[str, ...] = ()  # binaries or desktop IDs that usually listen here
    note: str = ""
    discovery: bool = False  # local-network discovery many apps listen for (mDNS, SSDP)

    def covers(self, port: int, proto: str) -> bool:
        return self.lo <= port <= self.hi and self.proto in ("both", proto)

    @property
    def label(self) -> str:
        span = str(self.lo) if self.lo == self.hi else f"{self.lo}-{self.hi}"
        return f"{self.name} ({span}/{self.proto if self.proto != 'both' else 'tcp+udp'})"


# Narrow ranges first: port_info() returns the first match
KNOWN_PORTS: tuple[PortInfo, ...] = (
    PortInfo(20, 21, "tcp", "FTP", ("vsftpd", "proftpd", "pure-ftpd"), "sends passwords in clear text"),
    PortInfo(22, 22, "tcp", "SSH", ("sshd",), "remote logins"),
    PortInfo(23, 23, "tcp", "Telnet", ("telnetd",), "unencrypted remote logins"),
    PortInfo(25, 25, "tcp", "SMTP", ("postfix", "exim", "sendmail", "master")),
    PortInfo(53, 53, "both", "DNS", ("systemd-resolved", "dnsmasq", "named", "unbound", "avahi-daemon")),
    PortInfo(67, 68, "udp", "DHCP", ("dhcpd", "dnsmasq", "NetworkManager", "dhclient")),
    PortInfo(80, 80, "tcp", "HTTP", ("nginx", "httpd", "apache2", "caddy", "lighttpd")),
    PortInfo(111, 111, "both", "RPC portmapper", ("rpcbind",), "exposes NFS and other RPC services"),
    PortInfo(123, 123, "udp", "NTP", ("chronyd", "ntpd", "systemd-timesyncd")),
    PortInfo(137, 139, "both", "NetBIOS / SMB", ("smbd", "nmbd"), "Windows file sharing"),
    PortInfo(143, 143, "tcp", "IMAP", ("dovecot",)),
    PortInfo(443, 443, "both", "HTTPS / QUIC", ("nginx", "httpd", "caddy")),
    PortInfo(445, 445, "tcp", "SMB", ("smbd",), "Windows file sharing"),
    PortInfo(515, 515, "tcp", "LPD printing", ("cupsd", "lpd")),
    PortInfo(548, 548, "tcp", "AFP", ("netatalk",)),
    PortInfo(631, 631, "both", "IPP / CUPS printing", ("cupsd", "cups-browsed")),
    PortInfo(993, 993, "tcp", "IMAPS", ("dovecot",)),
    PortInfo(1194, 1194, "udp", "OpenVPN", ("openvpn",)),
    PortInfo(1714, 1764, "both", "KDE Connect / GSConnect", ("kdeconnectd", "org.kde.kdeconnect", "gsconnect")),
    PortInfo(1900, 1900, "udp", "SSDP / UPnP discovery", discovery=True),
    PortInfo(2049, 2049, "both", "NFS", ("nfsd", "rpc.nfsd")),
    PortInfo(3000, 3000, "tcp", "Development web server", ("node", "grafana")),
    PortInfo(3306, 3306, "tcp", "MySQL / MariaDB", ("mysqld", "mariadbd")),
    PortInfo(3389, 3389, "both", "RDP remote desktop", ("krdpserver", "xrdp", "gnome-remote-desktop-daemon")),
    PortInfo(3478, 3478, "both", "STUN / TURN (WebRTC)", ("coturn",)),
    PortInfo(4713, 4713, "tcp", "PulseAudio network", ("pulseaudio", "pipewire-pulse")),
    PortInfo(5000, 5000, "tcp", "UPnP / development server", ()),
    PortInfo(5201, 5201, "both", "iperf3", ("iperf3",)),
    PortInfo(5353, 5353, "udp", "mDNS / Zeroconf", discovery=True),
    PortInfo(5355, 5355, "both", "LLMNR", discovery=True),
    PortInfo(5432, 5432, "tcp", "PostgreSQL", ("postgres",)),
    PortInfo(
        5900,
        5910,
        "tcp",
        "VNC remote desktop",
        ("x11vnc", "vncserver", "Xvnc", "krfb", "wayvnc"),
        "often weakly authenticated",
    ),
    PortInfo(6379, 6379, "tcp", "Redis", ("redis-server",), "no authentication by default"),
    PortInfo(6600, 6600, "tcp", "MPD", ("mpd",)),
    PortInfo(6881, 6999, "both", "BitTorrent", ("ktorrent", "qbittorrent", "transmission", "deluge", "rtorrent")),
    PortInfo(7070, 7070, "tcp", "AnyDesk / RTSP", ("anydesk",)),
    PortInfo(8000, 8000, "tcp", "Development web server", ("python3", "python")),
    PortInfo(8080, 8080, "tcp", "HTTP alternate / proxy", ()),
    PortInfo(8096, 8096, "tcp", "Jellyfin", ("jellyfin",)),
    PortInfo(8384, 8384, "tcp", "Syncthing web UI", ("syncthing",), "should stay on this machine"),
    PortInfo(9090, 9090, "tcp", "Cockpit / Prometheus", ("cockpit-ws", "prometheus")),
    PortInfo(11434, 11434, "tcp", "Ollama API", ("ollama",), "no authentication; keep it on this machine"),
    PortInfo(21027, 21027, "udp", "Syncthing discovery", ("syncthing",)),
    PortInfo(22000, 22000, "both", "Syncthing", ("syncthing",)),
    PortInfo(24800, 24800, "tcp", "Synergy / Barrier / Input Leap", ("barriers", "input-leaps", "synergy")),
    PortInfo(27017, 27017, "tcp", "MongoDB", ("mongod",), "no authentication by default"),
    PortInfo(27031, 27036, "both", "Steam Remote Play / LAN transfer", ("steam", "steamwebhelper")),
    PortInfo(32400, 32400, "tcp", "Plex", ("plexmediaserver",)),
    PortInfo(
        51413, 51413, "both", "BitTorrent (Transmission)", ("transmission", "transmission-gtk", "transmission-qt")
    ),
    PortInfo(53317, 53317, "both", "LocalSend", ("localsend",)),
)


def port_info(port: int, proto: str) -> PortInfo | None:
    return next((p for p in KNOWN_PORTS if p.covers(port, proto)), None)


def expected_for(info: PortInfo | None, app: DesktopApp) -> bool | None:
    """Whether the port's usual service fits this app; None for ports without a usual service."""
    if info is None or not info.apps:
        return None
    names = {app.app_id.lower(), app.binary_name.lower()}
    return any(a.lower() in names or a.lower() in app.app_id.lower() for a in info.apps)


# ---------------------------------------------------------------------------
# Firewall view
# ---------------------------------------------------------------------------
@dataclass
class FirewallView:
    backend: str = "none"  # firewalld | ufw | nftables | none
    ufw: UfwState | None = None
    firewalld: FirewalldState | None = None
    networks: NetworkView | None = None  # the networks this machine is on, and which are trusted


def load_firewall_view() -> FirewallView:
    from blocker.backends.firewall import detect_firewall_backend
    from blocker.backends.firewalld import load_firewalld_state
    from blocker.backends.networks import load_network_view
    from blocker.backends.ufw import load_ufw_state

    backend = detect_firewall_backend()
    return FirewallView(
        backend=backend,
        ufw=load_ufw_state(),
        firewalld=load_firewalld_state() if backend == "firewalld" else None,
        networks=load_network_view(),
    )


def _ports_in(spec: str, proto: str) -> list[tuple[int, int]]:
    """'80,443' / '6881:6889' / '1714:1764/tcp|1714:1764/udp' -> port ranges matching proto."""
    out: list[tuple[int, int]] = []
    for part in spec.replace("|", ",").split(","):
        part = part.strip()
        if not part or part == "any":
            continue
        if "/" in part:
            part, p = part.rsplit("/", 1)
            if p not in (proto, "any"):
                continue
        lo, _, hi = part.replace("-", ":").partition(":")
        if lo.isdigit():
            out.append((int(lo), int(hi) if hi.isdigit() else int(lo)))
    return out


ANYWHERE = ("0.0.0.0/0", "::/0", "any")


@dataclass(frozen=True)
class Opening:
    """One way in: a firewall rule (or default) that lets other machines reach a port."""

    rule: str
    source: str = ""  # limited to this source range ("": anywhere)
    interface: str = ""  # only through this interface ("": any)


def _rule_covers(rule: UfwRule, port: int, proto: str, presets: dict[str, str]) -> bool:
    if rule.app_name:
        ranges = _ports_in(presets.get(rule.app_name, ""), proto)
    elif rule.protocol not in ("any", proto):
        return False
    elif rule.dst_port in ("any", ""):
        return True
    else:
        ranges = _ports_in(rule.dst_port, proto)
    return any(lo <= port <= hi for lo, hi in ranges)


def _dst_applies(rule: UfwRule, address: str) -> bool:
    """False when the rule is for another local address than the one the socket is bound to."""
    if rule.dst_addr in ANYWHERE:
        return True
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0].strip("[]"))
        return ip.is_unspecified or ip.is_multicast or ip in ipaddress.ip_network(rule.dst_addr, strict=False)
    except (ValueError, TypeError):
        return True


def _ufw_openings(view: FirewallView, port: int, proto: str, address: str, *, ipv6: bool) -> tuple[list[Opening], str]:
    """Every rule of one IP family that lets someone in, and what decides for everyone else. UFW uses
    the first rule that matches a connection, so a rule limited to a source, an address or an
    interface leaves the later ones in force for the rest."""
    ufw = view.ufw
    assert ufw is not None  # noqa: S101  # nosec B101 - callers checked
    presets = {p.name: p.ports for p in ufw.app_presets}
    openings: list[Opening] = []
    for rule in ufw.rules:
        if rule.direction != "in" or rule.ipv6 != ipv6 or not _rule_covers(rule, port, proto, presets):
            continue
        if not _dst_applies(rule, address):
            continue
        nets = view.networks
        if rule.interface and nets is not None and nets.interfaces and not nets.outside(rule.interface):
            continue  # a bridge to this machine's containers or VMs, or an interface that is down
        source = "" if rule.src_addr in ANYWHERE else rule.src_addr
        text = f"ufw {rule.action} {rule.human_to}{f' from {source}' if source else ''}".strip()
        allows = rule.action in ("allow", "limit")
        if allows:
            openings.append(Opening(text, source, rule.interface))
        if not source and not rule.interface and rule.dst_addr in ANYWHERE:
            return openings, "" if allows else text
    default = ufw.default_input.upper()
    if default == "ACCEPT":
        return [*openings, Opening("UFW's default for incoming traffic is allow")], ""
    return openings, f"UFW's default for incoming traffic ({default.lower()})"


def _ufw_verdict(view: FirewallView, port: int, proto: str, address: str) -> tuple[str, str, list[Opening]]:
    ufw = view.ufw
    if ufw is None or not (ufw.service_active and ufw.enabled_in_conf):
        return "open", "UFW is off", [Opening("UFW is off")]
    openings, closed_by = _ufw_openings(view, port, proto, address, ipv6=False)
    if _listens_on_ipv6(view, address) and ufw.ipv6_enabled:
        v6, _ = _ufw_openings(view, port, proto, address, ipv6=True)
        openings += [Opening(f"{o.rule} (IPv6)", o.source, o.interface) for o in v6]
    if not openings:
        return "blocked", closed_by, []
    if openings[0].rule.startswith("UFW's default"):
        return "open", openings[0].rule, openings
    return "allowed", openings[0].rule, openings


def _listens_on_ipv6(view: FirewallView, address: str) -> bool:
    """The socket takes IPv6 connections and this machine has an IPv6 address to take them on."""
    if ":" not in address and address != "*":
        return False
    nets = view.networks
    return nets is None or not nets.interfaces or any(":" in a for i in nets.interfaces for a in i.addresses)


def _firewalld_verdict(view: FirewallView, port: int, proto: str) -> tuple[str, str]:
    fw = view.firewalld
    if fw is None or not fw.running:
        return "open", "firewalld is not running"
    rich = False
    for name in fw.shown_zones:
        zone = fw.zones.get(name)
        if zone is None:
            continue
        if zone.target.upper() == "ACCEPT":
            return "allowed", f"zone {name} accepts everything"
        for p, pr in zone.ports:
            if pr == proto and any(lo <= port <= hi for lo, hi in _ports_in(p, proto)):
                return "allowed", f"port {p}/{pr} in zone {name}"
        for svc in zone.services:
            details = fw.services.get(svc)
            for p, pr in details.ports if details else []:
                if pr == proto and any(lo <= port <= hi for lo, hi in _ports_in(p, proto)):
                    return "allowed", f"service {svc} in zone {name}"
        rich = rich or bool(zone.rich_rules)
    note = " (rich rules not checked)" if rich else ""
    return "blocked", f"not allowed in zone {fw.default_zone}{note}"


def firewall_decision(
    view: FirewallView,
    port: int,
    proto: str,
    address: str = "0.0.0.0",  # noqa: S104  # nosec B104 - a label
) -> tuple[str, str, list[Opening]]:
    """(verdict, the rule or setting that decides, every way in) for incoming traffic."""
    if view.backend == "firewalld":
        verdict, rule = _firewalld_verdict(view, port, proto)
        return verdict, rule, [Opening(rule)] if verdict != "blocked" else []
    if view.backend == "ufw":
        return _ufw_verdict(view, port, proto, address)
    if view.backend == "nftables":
        rule = "nftables rules are not read by Blocker"
        return "unknown", rule, [Opening(rule)]
    return "open", "no firewall is running", [Opening("no firewall is running")]


def firewall_verdict(view: FirewallView, port: int, proto: str) -> tuple[str, str]:
    """('allowed' | 'blocked' | 'open' | 'unknown', the rule or setting that decides) for incoming traffic."""
    verdict, rule, _openings = firewall_decision(view, port, proto)
    return verdict, rule


def _trusted_reach(nets: NetworkView, address: str, openings: list[Opening]) -> tuple[str, str]:
    """(the trusted network every way in is limited to, "") or ("", the rule that lets others in)."""
    label = ""
    for o in openings:
        home = nets.trusted_source(o.source) or nets.only_trusted_reach(address)
        if home is None and o.interface:
            home = nets.trusted_interface(o.interface)
        if home is None:
            return "", o.rule
        label = home.label
    return label, ""


# ---------------------------------------------------------------------------
# Per app
# ---------------------------------------------------------------------------
@dataclass
class InboundPort:
    proto: str
    port: int
    address: str
    scope: str  # local | network | address
    service: PortInfo | None
    expected: bool | None
    firewall: str  # allowed | blocked | open | unknown | local
    rule: str
    in_policy: bool = False
    trusted: str = ""  # the trusted network that alone can reach it (blocker.backends.networks)

    @property
    def reachable(self) -> bool:
        """Other machines can connect (or may, when the firewall can't be read)."""
        return self.scope != "local" and self.firewall in ("allowed", "open", "unknown")

    @property
    def discovery(self) -> bool:
        return self.service is not None and self.service.discovery

    @property
    def exposed(self) -> bool:
        """Reachable from beyond your trusted networks."""
        return self.reachable and not self.trusted

    @property
    def where(self) -> str:
        if self.trusted and self.scope != "local":
            at = f"{self.address}, " if self.scope == "address" else ""
            return f"{at}your trusted network {self.trusted}"
        return {"local": "this machine only", "network": "every network"}.get(self.scope, self.address)

    def as_dict(self) -> dict:
        return {
            "port": self.port,
            "proto": self.proto,
            "address": self.address,
            "scope": self.scope,
            "service": self.service.name if self.service else None,
            "expected": self.expected,
            "discovery": self.discovery,
            "firewall": self.firewall,
            "rule": self.rule,
            "reachable": self.reachable,
            "trusted_network": self.trusted or None,
            "in_policy": self.in_policy,
        }

    def summary(self) -> str:
        usual = f", usually {self.service.name}" if self.service else ""
        odd = " (not this app's usual service)" if self.expected is False else ""
        return f"{self.port}/{self.proto} on {self.where}{usual}{odd}: {self.firewall} ({self.rule})"


@dataclass
class InboundReport:
    ports: list[InboundPort] = field(default_factory=list)

    @property
    def reachable(self) -> list[InboundPort]:
        return [p for p in self.ports if p.reachable]

    @property
    def services(self) -> list[InboundPort]:
        """Reachable ports other than local-network discovery: real incoming services."""
        return [p for p in self.reachable if not p.discovery]


def _scope(address: str) -> str:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "address"
    if ip.is_loopback:
        return "local"
    if ip.is_unspecified:
        return "network"
    return "address"


def policy_inbound(app: DesktopApp) -> list[dict]:
    """The incoming ports the app's policy allows ([] without policy files)."""
    from blocker import policy, policy_render

    if not policy_render.policy_enabled():
        return []
    try:
        res = policy_render.resolve(app.app_id, app.binary_name)
    except (policy.PolicyError, OSError):
        return []
    value = res.value("inbound", [])
    return list(value) if isinstance(value, list) else []


def _in_policy(entries: list[dict], port: int, proto: str) -> bool:
    for e in entries:
        lo, _, hi = str(e.get("port", "")).partition("-")
        if lo.isdigit() and int(lo) <= port <= int(hi or lo) and e.get("proto", "tcp") in (proto, "both"):
            return True
    return False


def inbound_report(app: DesktopApp, view: FirewallView) -> InboundReport:
    """Each port the app listens on, its usual service and the firewall's verdict."""
    entries = policy_inbound(app)
    seen: set[tuple[str, int, str]] = set()
    ports: list[InboundPort] = []
    # an IPv6 "every address" socket takes IPv4 too, so it stands for its IPv4 twin, not the reverse
    for proto, address, port in sorted(app.net_report.listeners, key=lambda x: ":" not in x[1]):
        info = port_info(port, proto)
        if proto == "udp" and port >= EPHEMERAL_START and info is None:
            continue  # an unconnected client socket (DNS, QUIC), not a service
        scope = _scope(address)
        where = address if scope == "address" else scope
        if (proto, port, where) in seen:
            continue
        seen.add((proto, port, where))
        trusted = ""
        if scope == "local":
            verdict, rule = "local", "loopback address"
        else:
            verdict, rule, openings = firewall_decision(view, port, proto, address)
            if view.networks is not None and openings:
                trusted, widest = _trusted_reach(view.networks, address, openings)
                rule = widest or rule  # name the rule that lets in more than your own network
        ports.append(
            InboundPort(
                proto=proto,
                port=port,
                address=address,
                scope=scope,
                service=info,
                expected=expected_for(info, app),
                firewall=verdict,
                rule=rule,
                in_policy=_in_policy(entries, port, proto),
                trusted=trusted,
            )
        )
    ports.sort(key=lambda p: (not p.reachable, p.port, p.proto))
    return InboundReport(ports)
