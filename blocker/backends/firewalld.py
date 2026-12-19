"""firewalld: read zones over the system bus, and build the commands Blocker's helper runs.

Reading needs no root: firewalld's own Polkit policy lets any user call its info methods. Blocker
talks to it with jeepney (no Qt, so the CLI can use it too). Changes are staged as
`firewall-cmd --permanent --zone=Z --add-port=...` actions; the root helper applies each one to
the running firewall and to the permanent configuration, snapshots the zone file first, and
restores it (then reloads firewalld) if anything in the batch fails.

firewalld filters incoming traffic per zone. Outgoing traffic is allowed unless a policy says
otherwise, and per-app network control belongs to Bubblewrap and AppArmor, not the firewall.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

BUS_NAME = "org.fedoraproject.FirewallD1"
OBJECT_PATH = "/org/fedoraproject/FirewallD1"
IFACE = "org.fedoraproject.FirewallD1"
ZONE_IFACE = "org.fedoraproject.FirewallD1.zone"

ZONE_RE = re.compile(r"^[A-Za-z0-9_+-]{1,17}$")
SERVICE_RE = re.compile(r"^[A-Za-z0-9_.+-]{1,64}$")
PORT_RE = re.compile(r"^(\d{1,5})(?:-(\d{1,5}))?$")
PROTOCOLS = ("tcp", "udp", "sctp", "dccp")
SENSITIVE_SERVICES = {"ssh", "cockpit", "vnc-server", "rdp"}


@dataclass
class FirewalldService:
    name: str
    short: str = ""
    description: str = ""
    ports: list[tuple[str, str]] = field(default_factory=list)

    @property
    def ports_label(self) -> str:
        return ", ".join(f"{p}/{proto}" for p, proto in self.ports) or "no ports (helper or protocol)"


@dataclass
class FirewalldZone:
    name: str
    target: str = "default"
    short: str = ""
    description: str = ""
    services: list[str] = field(default_factory=list)
    ports: list[tuple[str, str]] = field(default_factory=list)
    rich_rules: list[str] = field(default_factory=list)
    interfaces: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    masquerade: bool = False
    forward: bool = False


@dataclass
class FirewalldState:
    running: bool = False
    default_zone: str = ""
    active_zones: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    zones: dict[str, FirewalldZone] = field(default_factory=dict)
    services: dict[str, FirewalldService] = field(default_factory=dict)  # details for services in shown zones
    available_services: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def shown_zones(self) -> list[str]:
        """The default zone first, then the other active zones."""
        names = [self.default_zone] if self.default_zone else []
        return names + sorted(z for z in self.active_zones if z not in names)


class FirewalldUnavailable(Exception):
    """No system bus, jeepney missing, or firewalld not running."""


def _unvariant(settings: Any) -> dict[str, Any]:
    """An a{sv} dict from jeepney, whose values arrive as (signature, value) pairs, as plain values."""
    if not isinstance(settings, dict):
        return {}
    return {str(k): v[1] if isinstance(v, tuple) and len(v) == 2 else v for k, v in settings.items()}


class FirewalldClient:
    """firewalld's read-only methods over one system-bus connection (use as a context manager)."""

    def __init__(self, timeout: float = 3.0, bus: str = "SYSTEM") -> None:
        self.timeout = timeout
        self.bus = bus
        self._conn: Any = None

    def __enter__(self) -> FirewalldClient:
        try:
            from jeepney.io.blocking import open_dbus_connection

            self._conn = open_dbus_connection(bus=self.bus)
        except ImportError as exc:
            raise FirewalldUnavailable("python jeepney is not installed") from exc
        except (OSError, KeyError, ValueError, TimeoutError) as exc:
            raise FirewalldUnavailable(f"no system bus ({exc})") from exc
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def call(self, interface: str, method: str, signature: str = "", *args: str) -> Any:
        from jeepney import DBusAddress, new_method_call
        from jeepney.wrappers import unwrap_msg

        addr = DBusAddress(OBJECT_PATH, bus_name=BUS_NAME, interface=interface)
        msg = new_method_call(addr, method, signature, args) if signature else new_method_call(addr, method)
        body = unwrap_msg(self._conn.send_and_get_reply(msg, timeout=self.timeout))
        return body[0] if body else None


def _dbus_error() -> type[Exception]:
    try:
        from jeepney.wrappers import DBusErrorResponse
    except ImportError:  # pragma: no cover
        return FirewalldUnavailable
    return DBusErrorResponse


def _ports(raw: Any) -> list[tuple[str, str]]:
    return [(str(p[0]), str(p[1])) for p in raw or [] if len(p) >= 2]


def zone_from_settings(name: str, s: dict[str, Any]) -> FirewalldZone:
    """A zone from getZoneSettings2's a{sv} (keys left out when they hold the default)."""
    return FirewalldZone(
        name=name,
        target=str(s.get("target", "default")),
        short=str(s.get("short", "")),
        description=str(s.get("description", "")),
        services=[str(x) for x in s.get("services", [])],
        ports=_ports(s.get("ports")),
        rich_rules=[str(x) for x in s.get("rules_str", [])],
        interfaces=[str(x) for x in s.get("interfaces", [])],
        sources=[str(x) for x in s.get("sources", [])],
        masquerade=bool(s.get("masquerade", False)),
        forward=bool(s.get("forward", False)),
    )


def load_firewalld_state(client: Callable[[], FirewalldClient] = FirewalldClient) -> FirewalldState:
    """firewalld's default and active zones, what each allows, and the services it knows."""
    state = FirewalldState()
    dbus_error = _dbus_error()
    try:
        with client() as fw:
            state.default_zone = str(fw.call(IFACE, "getDefaultZone"))
            state.running = True
            state.active_zones = {
                str(z): {str(k): [str(v) for v in vals] for k, vals in (info or {}).items()}
                for z, info in (fw.call(ZONE_IFACE, "getActiveZones") or {}).items()
            }
            for name in state.shown_zones:
                try:
                    settings = _unvariant(fw.call(ZONE_IFACE, "getZoneSettings2", "s", name))
                    state.zones[name] = zone_from_settings(name, settings)
                except dbus_error:  # firewalld before 0.9: the older per-item getters
                    state.zones[name] = FirewalldZone(
                        name=name,
                        services=[str(x) for x in fw.call(ZONE_IFACE, "getServices", "s", name) or []],
                        ports=_ports(fw.call(ZONE_IFACE, "getPorts", "s", name)),
                        rich_rules=[str(x) for x in fw.call(ZONE_IFACE, "getRichRules", "s", name) or []],
                    )
            state.available_services = sorted(str(x) for x in fw.call(IFACE, "listServices") or [])
            for svc in sorted({s for z in state.zones.values() for s in z.services}):
                try:
                    s = _unvariant(fw.call(IFACE, "getServiceSettings2", "s", svc))
                except dbus_error:
                    s = {}
                state.services[svc] = FirewalldService(
                    svc, str(s.get("short", "")), str(s.get("description", "")), _ports(s.get("ports"))
                )
    except FirewalldUnavailable as exc:
        state.error = str(exc)
    except TimeoutError:
        state.error = "firewalld did not answer in time"
    except OSError as exc:
        state.error = f"lost the system bus connection: {exc}"
    except dbus_error as exc:
        name = getattr(exc, "name", "")
        if name.endswith(("ServiceUnknown", "NameHasNoOwner")):
            state.error = "firewalld is not running"
        elif name.endswith("AccessDenied") or "NotAuthorized" in name:
            state.error = "firewalld refused to share its settings (Polkit)"
        else:
            state.error = f"firewalld answered with an error ({name or exc})"
    return state


# ---------------------------------------------------------------------------
# Commands for the root helper (it validates them again)
# ---------------------------------------------------------------------------
def valid_port(port: str, proto: str) -> bool:
    m = PORT_RE.match(port.strip())
    if not m or proto not in PROTOCOLS:
        return False
    lo = int(m.group(1))
    hi = int(m.group(2) or lo)
    return 1 <= lo <= hi <= 65535


def build_firewalld_argv(op: str, zone: str, *, port: str = "", proto: str = "", service: str = "") -> list[str]:
    """`firewall-cmd --permanent --zone=Z --add-port=P/proto` and the like; ValueError when invalid."""
    if op not in ("add", "remove"):
        raise ValueError(f"unknown firewalld operation {op!r}")
    if not ZONE_RE.match(zone):
        raise ValueError(f"not a firewalld zone name: {zone!r}")
    if service:
        if not SERVICE_RE.match(service):
            raise ValueError(f"not a firewalld service name: {service!r}")
        item = f"--{op}-service={service}"
    else:
        port = port.strip().replace(":", "-")
        if not valid_port(port, proto):
            raise ValueError(f"not a port or port range: {port!r}/{proto!r}")
        item = f"--{op}-port={port}/{proto}"
    return ["firewall-cmd", "--permanent", f"--zone={zone}", item]


def inverse_firewalld_argv(argv: list[str]) -> list[str]:
    """The command that undoes one built by build_firewalld_argv ([] if it isn't one)."""
    if len(argv) != 4 or argv[:2] != ["firewall-cmd", "--permanent"]:
        return []
    item = argv[3]
    for a, b in (("--add-", "--remove-"), ("--remove-", "--add-")):
        if item.startswith(a):
            return [*argv[:3], b + item[len(a) :]]
    return []


def describe_argv(argv: list[str]) -> str:
    """A sentence for the review dialog and History."""
    if len(argv) != 4:
        return " ".join(argv)
    zone = argv[2].removeprefix("--zone=")
    op, _, what = argv[3].removeprefix("--").partition("-")
    kind, _, value = what.partition("=")
    verb = "Allow" if op == "add" else "Stop allowing"
    noun = f"service {value}" if kind == "service" else f"port {value}"
    return f"firewalld: {verb} {noun} in zone {zone}"
