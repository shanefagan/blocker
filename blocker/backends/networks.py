"""The networks this machine is on, and which of them you trust.

A trusted network is your own home or office network, one that doesn't move. A port that only it
can reach counts much less in an app's risk than one any network can reach. Trust is tied to the
network's router where Blocker can see it (the gateway's hardware address), so a laptop that joins
someone else's 192.168.1.0/24 isn't trusted there. Bridges to containers and VMs on this machine
(Docker, libvirt, Waydroid) never make a port less private; a VPN or a public address does, unless
you trust that too.

Reads `ip -j` (iproute2): no root, no daemon. Trusted networks live in Blocker's settings.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field, replace
from typing import Any

from blocker import settings

SETTING = "trusted_networks"
# Bridges to containers and VMs on this machine: what they reach is this machine's own guests
LOCAL_BRIDGES = ("docker", "br-", "virbr", "waydroid", "lxcbr", "lxdbr", "incusbr", "podman", "cni", "veth", "vnet")
_GLOBAL_V6 = ipaddress.ip_network("2000::/3")
_CACHE_SECONDS = 30.0
_cache: dict[str, tuple[float, Any]] = {}

Net = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class TrustedNetwork:
    cidr: str
    gateway_mac: str = ""  # the router's hardware address; "" trusts the range behind any router
    name: str = ""

    @property
    def network(self) -> Net:
        return ipaddress.ip_network(self.cidr, strict=False)

    @property
    def label(self) -> str:
        return f"{self.name} ({self.cidr})" if self.name else self.cidr


@dataclass(frozen=True)
class Interface:
    name: str
    addresses: tuple[str, ...] = ()  # "192.168.1.237/24", link-local ones left out
    gateway: str = ""  # default gateway reached through this interface
    gateway_mac: str = ""

    @property
    def local_bridge(self) -> bool:
        return self.name.startswith(LOCAL_BRIDGES)

    @property
    def networks(self) -> list[Net]:
        return [ipaddress.ip_interface(a).network for a in self.addresses]


@dataclass
class NetworkView:
    interfaces: list[Interface] = field(default_factory=list)
    trusted: list[TrustedNetwork] = field(default_factory=list)

    def trusted_for(self, iface: Interface) -> TrustedNetwork | None:
        """The trusted network this interface is on now (address in range, and the same router)."""
        for t in self.trusted:
            if t.gateway_mac and t.gateway_mac.lower() != iface.gateway_mac.lower():
                continue
            if any(ipaddress.ip_interface(a).ip in t.network for a in iface.addresses):
                return t
        return None

    def trusted_for_cidr(self, cidr: str) -> TrustedNetwork | None:
        """The trusted entry for this range that applies here now (its router matches)."""
        net = ipaddress.ip_network(cidr, strict=False)
        for iface in self.interfaces:
            t = self.trusted_for(iface)
            if t is not None and t.network == net:
                return t
        return None

    def _private(self, iface: Interface) -> TrustedNetwork | None:
        """The trusted network this interface reaches only, or None when it reaches anything else
        (an untrusted network, a public address, a global IPv6 prefix you haven't trusted)."""
        home = self.trusted_for(iface)
        if home is None:
            return None
        for a in iface.addresses:
            ip = ipaddress.ip_interface(a).ip
            if any(ip in t.network for t in self.trusted):
                continue
            if ip.version == 6 and ip in _GLOBAL_V6:
                return None
            if ip.version == 4 and not ip.is_private:
                return None
        return home

    def only_trusted_reach(self, bound: str) -> TrustedNetwork | None:
        """The trusted network that alone can reach a socket bound to `bound`, if any."""
        try:
            ip = ipaddress.ip_address(bound.split("%", 1)[0].strip("[]"))
        except ValueError:
            ip = None  # "*": every address
        if ip is not None and not (ip.is_unspecified or ip.is_multicast):
            iface = next(
                (i for i in self.interfaces if any(ipaddress.ip_interface(a).ip == ip for a in i.addresses)), None
            )
            return None if iface is None else (self._private(iface) if not iface.local_bridge else None)
        outside = [i for i in self.interfaces if not i.local_bridge and i.addresses]
        homes = [self._private(i) for i in outside]
        if not homes or any(h is None for h in homes):
            return None
        return homes[0]

    def trusted_interface(self, name: str) -> TrustedNetwork | None:
        """The trusted network behind one interface, when that is all it reaches."""
        return next((self._private(i) for i in self.interfaces if i.name == name), None)

    def outside(self, name: str) -> bool:
        """Other machines are behind this interface: it is up, and not a bridge to local guests."""
        return any(i.name == name and not i.local_bridge for i in self.interfaces)

    def trusted_source(self, source: str) -> TrustedNetwork | None:
        """The trusted network a firewall rule's source range lies in, while this machine is on it."""
        if not source:
            return None
        try:
            src = ipaddress.ip_network(source, strict=False)
        except ValueError:
            return None
        here = {t for i in self.interfaces if (t := self.trusted_for(i)) is not None}
        return next((t for t in here if src.version == t.network.version and src.subnet_of(t.network)), None)


# ---------------------------------------------------------------------------
# Reading the machine
# ---------------------------------------------------------------------------
def _ip_json(*args: str) -> list[dict]:
    ip = shutil.which("ip")
    if not ip:
        return []
    with contextlib.suppress(OSError, subprocess.SubprocessError, ValueError):
        res = subprocess.run([ip, "-j", *args], capture_output=True, text=True, timeout=3, check=False)
        data = json.loads(res.stdout or "[]")
        return data if isinstance(data, list) else []
    return []


def read_interfaces() -> list[Interface]:
    """Interfaces that are up, with their addresses and default gateway (loopback left out)."""
    gateways = {r.get("dev"): r.get("gateway", "") for r in _ip_json("route", "show", "default") if r.get("dev")}
    macs = {
        (n.get("dev"), n.get("dst")): n.get("lladdr", "")
        for n in _ip_json("neigh", "show")
        if n.get("lladdr") and n.get("dst")
    }
    # Two cards on one network share a router, but the idle one may have no neighbour entry for it
    by_gateway: dict[str, set[str]] = {}
    for (_dev, dst), mac in macs.items():
        by_gateway.setdefault(dst, set()).add(mac)
    out: list[Interface] = []
    for link in _ip_json("addr", "show"):
        name = link.get("ifname", "")
        if not name or "LOOPBACK" in link.get("flags", []) or link.get("operstate") == "DOWN":
            continue
        addrs = tuple(
            f"{a['local']}/{a['prefixlen']}"
            for a in link.get("addr_info", [])
            if a.get("local") and a.get("scope") != "link" and "prefixlen" in a
        )
        gw = gateways.get(name, "")
        out.append(Interface(name, addrs, gw, macs.get((name, gw), "") if gw else ""))
    for i, iface in enumerate(out):
        known = by_gateway.get(iface.gateway, set())
        if iface.gateway and not iface.gateway_mac and len(known) == 1:
            twin = any(
                o.gateway == iface.gateway and o.gateway_mac and set(o.networks) & set(iface.networks) for o in out
            )
            if twin:
                out[i] = replace(iface, gateway_mac=next(iter(known)))
    return out


def trusted_networks() -> list[TrustedNetwork]:
    out = []
    for entry in settings.get(SETTING, []) or []:
        with contextlib.suppress(TypeError, ValueError):
            t = TrustedNetwork(**{k: str(v) for k, v in entry.items() if k in ("cidr", "gateway_mac", "name")})
            _ = t.network  # validates the range
            out.append(t)
    return out


def save_trusted(nets: list[TrustedNetwork]) -> None:
    settings.put(SETTING, [asdict(t) for t in nets])
    _cache.clear()


def load_network_view() -> NetworkView:
    hit = _cache.get("view")
    if hit is not None and time.monotonic() - hit[0] < _CACHE_SECONDS:
        return hit[1]
    view = NetworkView(read_interfaces(), trusted_networks())
    _cache["view"] = (time.monotonic(), view)
    return view


def current_networks(view: NetworkView) -> list[TrustedNetwork]:
    """The IPv4 networks this machine reaches its router through, as entries you could trust."""
    seen: dict[str, TrustedNetwork] = {}
    for iface in view.interfaces:
        if iface.local_bridge or not iface.gateway:
            continue
        for net in iface.networks:
            if net.version == 4 and net.is_private and str(net) not in seen:
                seen[str(net)] = TrustedNetwork(str(net), iface.gateway_mac)
    return list(seen.values())


def trust(cidr: str, view: NetworkView, name: str = "") -> TrustedNetwork:
    """Add `cidr` (or the network it names here) to the trusted networks, tied to its router when
    this machine is on it now."""
    net = ipaddress.ip_network(cidr, strict=False)
    gateway_mac = next(
        (i.gateway_mac for i in view.interfaces if i.gateway_mac and any(n == net for n in i.networks)), ""
    )
    entry = TrustedNetwork(str(net), gateway_mac, name)
    save_trusted([t for t in trusted_networks() if t.network != net] + [entry])
    return entry


def untrust(cidr: str) -> bool:
    net = ipaddress.ip_network(cidr, strict=False)
    before = trusted_networks()
    after = [t for t in before if t.network != net]
    if len(after) != len(before):
        save_trusted(after)
    return len(after) != len(before)
