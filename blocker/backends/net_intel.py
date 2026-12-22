"""Network capability & live socket/eBPF intelligence (/proc/net, ELF DT_NEEDED, metadata, eBPF)."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import re
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path

from blocker.models import (
    AppArmorMode,
    AppArmorProfile,
    AppNetworkReport,
    DesktopApp,
    EbpfExeTraffic,
    LiveSocketEndpoint,
    NetExposure,
    format_bytes,
    unit_matches_app,
)

OBSERVED_CACHE_PATH = Path.home() / ".local" / "share" / "blocker" / "network_observed.json"

NETWORK_DESKTOP_CATEGORIES = {
    "Network",
    "WebBrowser",
    "Email",
    "InstantMessaging",
    "Chat",
    "IRCClient",
    "FileTransfer",
    "P2P",
    "RemoteDesktop",
    "Feed",
    "News",
    "Telephony",
    "VideoConference",
    "WebDevelopment",
}

NETWORK_URL_SCHEMES = (
    "x-scheme-handler/http",
    "x-scheme-handler/https",
    "x-scheme-handler/ftp",
    "x-scheme-handler/ssh",
    "x-scheme-handler/sftp",
    "x-scheme-handler/smb",
    "x-scheme-handler/mailto",
    "x-scheme-handler/irc",
    "x-scheme-handler/ircs",
    "x-scheme-handler/magnet",
    "x-scheme-handler/discord",
    "x-scheme-handler/slack",
    "x-scheme-handler/steam",
    "x-scheme-handler/tg",
)

NETWORK_SHARED_LIB_PREFIXES = (
    "libcurl",
    "libsoup-",
    "libQt6Network",
    "libQt5Network",
    "libQt6WebEngineCore",
    "libQt5WebEngineCore",
    "libQt6WebSockets",
    "libwebkit2gtk",
    "libwebkitgtk",
    "libjavascriptcoregtk",
    "libssl.so",
    "libgnutls",
    "libnss3",
    "libssh",
    "libtorrent-rasterbar",
    "libenet",
    "libnghttp2",
    "libnghttp3",
    "libquiche",
    "libwebsockets",
    "libnm.so",
    "libpcap",
    "librdp",
    "libfreerdp",
    "libvncclient",
)

KNOWN_NET_RUNTIMES = {
    "electron",
    "firefox",
    "brave",
    "chromium",
    "chrome",
    "vivaldi",
    "opera",
    "zen-browser",
    "thunderbird",
    "discord",
    "vesktop",
    "steam",
    "lutris",
    "heroic",
    "qbittorrent",
    "transmission-qt",
    "transmission-gtk",
    "localsend",
    "kdeconnect-app",
    "kdeconnectd",
    "signal-desktop",
    "telegram-desktop",
    "element-desktop",
    "slack",
    "spotify",
    "obs",
    "code",
    "codium",
    "antigravity",
    "zed",
}

_SCRIPT_TARGET_RE = re.compile(r"(/(?:opt|usr/lib|usr/share|usr/libexec)/[^\s\"']+)")

_GENERIC_BIN_NAMES = {
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "env",
    "python",
    "python3",
    "node",
    "java",
    "perl",
    "ruby",
    "flatpak",
    "snap",
    "wine",
    "wine64",
    "electron",
    "xdg-open",
    "gio",
    "pkexec",
    "sudo",
    "bwrap",
}


def resolve_wrapper_targets(binary_path: str) -> list[str]:
    """If `binary_path` is a shell launcher script (e.g. /usr/bin/brave), return real target binaries it execs."""
    if not binary_path:
        return []
    bp = Path(binary_path)
    out: list[str] = []
    with contextlib.suppress(OSError):
        if not bp.is_file() or bp.stat().st_size > 32768:
            return []
        head = bp.read_bytes()
        if not head.startswith(b"#!"):
            return []
        txt = head.decode("utf-8", errors="ignore")
        for m in _SCRIPT_TARGET_RE.findall(txt):
            cand = Path(m.rstrip(");,"))
            if cand.is_file():
                real = str(cand.resolve())
                if real not in out:
                    out.append(real)
    return out


def match_exe_keys(
    binary_path: str,
    binary_name: str,
    available_keys: set[str] | dict[str, object],
    *,
    wrapper_targets: list[str] | None = None,
) -> list[str]:
    """Find matching executable keys across realpath, wrapper-script targets, and non-generic basenames."""
    matched: list[str] = []
    seen: set[str] = set()

    def _add(k: str) -> None:
        if k and k in available_keys and k not in seen:
            seen.add(k)
            matched.append(k)

    if binary_path:
        _add(binary_path)
        p = Path(binary_path)
        if p.exists():
            _add(str(p.resolve()))

    for wt in wrapper_targets if wrapper_targets is not None else resolve_wrapper_targets(binary_path):
        _add(wt)

    bname_low = binary_name.lower()
    if len(bname_low) >= 3 and bname_low not in _GENERIC_BIN_NAMES:
        for k in available_keys:
            if k not in seen and Path(k).name.lower() == bname_low:
                seen.add(k)
                matched.append(k)

    return matched


_TCP_STATE_NAMES: dict[int, str] = {
    0x01: "ESTABLISHED",
    0x02: "SYN_SENT",
    0x03: "SYN_RECV",
    0x04: "FIN_WAIT1",
    0x05: "FIN_WAIT2",
    0x06: "TIME_WAIT",
    0x07: "CLOSE",
    0x08: "CLOSE_WAIT",
    0x09: "LAST_ACK",
    0x0A: "LISTEN",
    0x0B: "CLOSING",
}

WELL_KNOWN_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS / QUIC",
    465: "SMTPS",
    587: "SMTP Submission",
    631: "IPP / CUPS",
    853: "DNS-over-TLS",
    993: "IMAPS",
    1716: "KDE Connect",
    3478: "STUN / WebRTC",
    5222: "XMPP",
    5228: "Google Talk / FCM",
    5353: "mDNS",
    6697: "IRC-TLS",
    6881: "BitTorrent",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27015: "Steam",
    27031: "Steam Remote Play",
    27036: "Steam Remote Play",
    53317: "LocalSend",
}


def decode_proc_ip(ip_hex: str, ipv6: bool) -> str:
    """Decode Linux /proc/net/{tcp,tcp6,udp,udp6} little-endian hex IP string."""
    h = ip_hex.strip().upper()
    with contextlib.suppress(ValueError):
        if not ipv6 and len(h) == 8:
            raw = bytes.fromhex(h)[::-1]
            return str(ipaddress.IPv4Address(raw))
        if ipv6 and len(h) == 32:
            raw = b"".join(bytes.fromhex(h[i : i + 8])[::-1] for i in range(0, 32, 8))
            addr = ipaddress.IPv6Address(raw)
            if addr.ipv4_mapped is not None:
                return str(addr.ipv4_mapped)
            return str(addr)
    return ip_hex


@dataclass
class LiveExeSockets:
    active_count: int = 0
    listening_ports: set[int] = field(default_factory=set)
    remote_ports: set[int] = field(default_factory=set)
    endpoints: list[LiveSocketEndpoint] = field(default_factory=list)
    listeners: set[tuple[str, str, int]] = field(default_factory=set)  # (tcp|udp, local address, port)


@dataclass
class _ProcSock:
    proto: str
    local_ip_hex: str
    local_port: int
    rem_ip_hex: str
    rem_port: int
    state: int


def _is_loopback_hex(ip_hex: str, ipv6: bool) -> bool:
    if not ipv6:
        return ip_hex.endswith("7F") or ip_hex == "00000000"
    return ip_hex in (
        "00000000000000000000000000000000",
        "00000000000000000000000001000000",
    )


def _read_proc_net_table(path: Path, proto: str, ipv6: bool) -> dict[int, _ProcSock]:
    by_inode: dict[int, _ProcSock] = {}
    if not path.exists():
        return by_inode
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[1:]
    except OSError:
        return by_inode

    for line in lines:
        cols = line.split()
        if len(cols) < 10:
            continue
        try:
            lip_h, lport_h = cols[1].split(":")
            rem_ip_h, rport_h = cols[2].split(":")
            st = int(cols[3], 16)
            inode = int(cols[9])
            if inode == 0:
                continue
            by_inode[inode] = _ProcSock(
                proto=proto,
                local_ip_hex=lip_h.upper(),
                local_port=int(lport_h, 16),
                rem_ip_hex=rem_ip_h.upper(),
                rem_port=int(rport_h, 16),
                state=st,
            )
        except ValueError:
            continue
    return by_inode


def scan_live_sockets_by_exe() -> dict[str, LiveExeSockets]:
    """Map real executable paths to currently open TCP/UDP sockets in /proc."""
    inodes: dict[int, _ProcSock] = {}
    inodes.update(_read_proc_net_table(Path("/proc/net/tcp"), "tcp", ipv6=False))
    inodes.update(_read_proc_net_table(Path("/proc/net/tcp6"), "tcp6", ipv6=True))
    inodes.update(_read_proc_net_table(Path("/proc/net/udp"), "udp", ipv6=False))
    inodes.update(_read_proc_net_table(Path("/proc/net/udp6"), "udp6", ipv6=True))
    if not inodes:
        return {}

    by_exe: dict[str, LiveExeSockets] = {}
    seen_ep_keys: dict[str, set[tuple[str, str, int, str, int]]] = {}
    proc = Path("/proc")
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        fd_dir = entry / "fd"
        try:
            exe_real = str((entry / "exe").readlink()).removesuffix(" (deleted)")
            fd_entries = list(fd_dir.iterdir())
        except OSError:
            continue

        for fd in fd_entries:
            try:
                target = str(fd.readlink())
            except OSError:
                continue
            if not (target.startswith("socket:[") and target.endswith("]")):
                continue
            try:
                ino = int(target[8:-1])
            except ValueError:
                continue
            sock = inodes.get(ino)
            if sock is None:
                continue

            rec = by_exe.setdefault(exe_real, LiveExeSockets())
            is_v6 = sock.proto.endswith("6")
            state_name = _TCP_STATE_NAMES.get(sock.state, f"0x{sock.state:02X}")
            if sock.proto.startswith("udp"):
                state_name = "LISTEN" if sock.rem_port == 0 else "CONNECTED"

            is_listen = sock.proto.startswith("tcp") and sock.state == 0x0A
            is_udp_listen = sock.proto.startswith("udp") and sock.rem_port == 0 and sock.local_port > 0
            is_active = not _is_loopback_hex(sock.rem_ip_hex, is_v6) or sock.rem_port > 0

            if is_listen or is_udp_listen:
                rec.listeners.add(
                    ("tcp" if is_listen else "udp", decode_proc_ip(sock.local_ip_hex, is_v6), sock.local_port)
                )
            if is_listen:
                rec.listening_ports.add(sock.local_port)
            elif is_udp_listen:
                rec.listening_ports.add(sock.local_port)
                rec.active_count += 1
            elif is_active:
                rec.active_count += 1
                if sock.rem_port > 0:
                    rec.remote_ports.add(sock.rem_port)

            if (is_listen or is_udp_listen or is_active) and len(rec.endpoints) < 40:
                l_addr = decode_proc_ip(sock.local_ip_hex, is_v6)
                r_addr = "*" if sock.rem_port == 0 else decode_proc_ip(sock.rem_ip_hex, is_v6)
                ep_key = (sock.proto, l_addr, sock.local_port, r_addr, sock.rem_port)
                ep_seen = seen_ep_keys.setdefault(exe_real, set())
                if ep_key not in ep_seen:
                    ep_seen.add(ep_key)
                    hint_port = sock.rem_port if sock.rem_port > 0 else sock.local_port
                    rec.endpoints.append(
                        LiveSocketEndpoint(
                            proto=sock.proto.upper(),
                            state=state_name,
                            local_addr=l_addr,
                            local_port=sock.local_port,
                            remote_addr=r_addr,
                            remote_port=sock.rem_port,
                            pid=pid,
                            service_hint=WELL_KNOWN_PORTS.get(hint_port, ""),
                        )
                    )

    return by_exe


def load_observed_history() -> dict[str, dict]:
    if not OBSERVED_CACHE_PATH.exists():
        return {}
    try:
        data = json.loads(OBSERVED_CACHE_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_observed_history(history: dict[str, dict]) -> None:
    with contextlib.suppress(OSError):
        OBSERVED_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = OBSERVED_CACHE_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(history, indent=2) + "\n", encoding="utf-8")
        tmp.chmod(0o600)
        tmp.replace(OBSERVED_CACHE_PATH)


def update_observed_history(live_sockets: dict[str, LiveExeSockets]) -> dict[str, dict]:
    """Record binaries seen holding active network sockets so Blocker remembers them later."""
    history = load_observed_history()
    now = int(time.time())
    changed = False

    for exe, info in live_sockets.items():
        if info.active_count == 0 and not info.listening_ports:
            continue
        prev = history.get(exe)
        ports = sorted(info.listening_ports | info.remote_ports)[:8]
        if prev is None or prev.get("ports") != ports:
            entry = dict(prev) if isinstance(prev, dict) else {}
            entry["last_seen"] = now
            entry["ports"] = ports
            history[exe] = entry
            changed = True

    if changed:
        _save_observed_history(history)
    return history


def record_ebpf_observed_exes(exes: list[str]) -> None:
    """Persist executables observed sending/receiving packets by the live eBPF monitor."""
    if not exes:
        return
    history = load_observed_history()
    now = int(time.time())
    changed = False
    for exe in exes:
        prev = history.get(exe)
        if prev is None or not prev.get("ebpf"):
            entry = dict(prev) if isinstance(prev, dict) else {}
            entry["last_seen"] = now
            entry["ebpf"] = True
            history[exe] = entry
            changed = True
    if changed:
        _save_observed_history(history)


def read_elf_needed_libs(binary_path: Path) -> list[str]:
    """Fast pure-Python 64-bit ELF DT_NEEDED reader (zero subprocesses)."""
    try:
        with binary_path.open("rb") as f:
            hdr = f.read(64)
            if len(hdr) < 64 or hdr[:4] != b"\x7fELF":
                return []
            ei_class, ei_data = hdr[4], hdr[5]
            if ei_class != 2 or ei_data != 1:
                return []
            e_shoff = struct.unpack_from("<Q", hdr, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from("<HH", hdr, 58)
            if e_shoff == 0 or e_shnum == 0 or e_shnum > 256 or e_shentsize < 64:
                return []

            f.seek(e_shoff)
            sh_raw = f.read(e_shentsize * e_shnum)
            if len(sh_raw) < e_shentsize * e_shnum:
                return []

            dyn_offset = dyn_size = dyn_link = 0
            for i in range(e_shnum):
                base = i * e_shentsize
                sh_type = struct.unpack_from("<I", sh_raw, base + 4)[0]
                if sh_type == 6:
                    dyn_offset, dyn_size = struct.unpack_from("<QQ", sh_raw, base + 24)
                    dyn_link = struct.unpack_from("<I", sh_raw, base + 40)[0]
                    break

            if dyn_size == 0 or dyn_link >= e_shnum:
                return []

            str_base = dyn_link * e_shentsize
            str_offset, str_size = struct.unpack_from("<QQ", sh_raw, str_base + 24)
            if str_size == 0 or str_size > 4 * 1024 * 1024:
                return []

            f.seek(str_offset)
            dynstr = f.read(str_size)
            f.seek(dyn_offset)
            dyn_bytes = f.read(min(dyn_size, 65536))

            needed: list[str] = []
            for off in range(0, len(dyn_bytes) - 15, 16):
                d_tag, d_val = struct.unpack_from("<Qq", dyn_bytes, off)
                if d_tag == 0:
                    break
                if d_tag == 1 and 0 <= d_val < len(dynstr):
                    end = dynstr.find(b"\x00", d_val)
                    name = dynstr[d_val : end if end != -1 else len(dynstr)].decode("utf-8", errors="ignore")
                    if name:
                        needed.append(name)
            return needed
    except (OSError, struct.error):
        return []


def _inspect_wrapper_script(path: Path) -> tuple[list[str], bool]:
    """If an app's entry in /usr/bin is a shell wrapper, inspect its target binary or Electron runtime."""
    try:
        with path.open("rb") as f:
            head = f.read(4096)
    except OSError:
        return [], False

    if head.startswith(b"\x7fELF") or not head.startswith(b"#!"):
        return [], False

    txt = head.decode("utf-8", errors="ignore")
    uses_electron = "electron" in txt.lower() or "app.asar" in txt.lower()
    for m in _SCRIPT_TARGET_RE.finditer(txt):
        cand = Path(m.group(1))
        if cand.is_file():
            libs = read_elf_needed_libs(cand)
            if libs:
                return libs, uses_electron
    return [], uses_electron


@dataclass
class _Traffic:
    tx: int = 0
    rx: int = 0
    tx_rate: float = 0.0
    rx_rate: float = 0.0

    @property
    def any(self) -> bool:
        return (self.tx + self.rx) > 0


def _ebpf_traffic(
    app: DesktopApp, ebpf_traffic: dict[str, EbpfExeTraffic] | None, wrappers: list[str], signals: list[str]
) -> _Traffic:
    """1. Live eBPF session traffic (when the optional monitor runs)."""
    t = _Traffic()
    if not ebpf_traffic:
        return t
    candidates = list(match_exe_keys(app.binary_path, app.binary_name, ebpf_traffic, wrapper_targets=wrappers))
    # Short-lived helpers and wrapper-launched apps: attribute by systemd app scope as well
    candidates += [k for k, et in ebpf_traffic.items() if k not in candidates and unit_matches_app(et.unit, app.app_id)]
    for candidate in candidates:
        et = ebpf_traffic[candidate]
        t.tx += et.tx_bytes
        t.rx += et.rx_bytes
        t.tx_rate += et.tx_rate_bps
        t.rx_rate += et.rx_rate_bps
    if t.any:
        rate_str = ""
        if (t.tx_rate + t.rx_rate) >= 16.0:
            rate_str = f" (↑ {format_bytes(t.tx_rate)}/s · ↓ {format_bytes(t.rx_rate)}/s)"
        signals.append(f"eBPF live: ↑ {format_bytes(t.tx)} · ↓ {format_bytes(t.rx)}{rate_str}")
    return t


def _live_sockets(app: DesktopApp, live_sockets: dict[str, LiveExeSockets], wrappers: list[str], signals: list[str]):
    """2. Open sockets in /proc/net: (active count, listening ports, remote ports, endpoints)."""
    active, listening, remote = 0, set(), set()
    endpoints: list[LiveSocketEndpoint] = []
    listeners: set[tuple[str, str, int]] = set()
    for candidate in match_exe_keys(app.binary_path, app.binary_name, live_sockets, wrapper_targets=wrappers):
        ls = live_sockets[candidate]
        active += ls.active_count
        listening.update(ls.listening_ports)
        remote.update(ls.remote_ports)
        endpoints.extend(ls.endpoints)
        listeners.update(ls.listeners)
    if active > 0:
        rports = ", ".join(f":{pt}" for pt in sorted(remote)[:4])
        signals.append(f"Live sockets: {active} active" + (f" ({rports})" if rports else ""))
    if listening:
        signals.append(f"Listening ports: {', '.join(f':{pt}' for pt in sorted(listening)[:5])}")
    return active, listening, remote, endpoints, listeners


def _observed_before(
    app: DesktopApp, history: dict[str, dict], wrappers: list[str], quiet_now: bool, signals: list[str]
) -> bool:
    """3. Socket or eBPF activity recorded on this machine before."""
    from blocker.backends.netmon_client import recent_traffic

    counted = recent_traffic()
    exes = match_exe_keys(app.binary_path, app.binary_name, counted, wrapper_targets=wrappers)
    if exes:
        tx, rx = (sum(counted[k][way] for k in exes) for way in ("tx", "rx"))
        signals.append(f"Last 30 days: ↑ {format_bytes(tx)} · ↓ {format_bytes(rx)}")
    keys = match_exe_keys(app.binary_path, app.binary_name, history, wrapper_targets=wrappers)
    if not keys:
        return bool(exes)
    entry = history[keys[0]]
    if quiet_now:
        ports = entry.get("ports", []) if isinstance(entry, dict) else []
        via = "eBPF/sockets" if (isinstance(entry, dict) and entry.get("ebpf")) else "sockets"
        pt_str = f" ({', '.join(f':{p}' for p in ports[:4])})" if ports else ""
        signals.append(f"Observed previously via {via}{pt_str}")
    return True


def _linked_net_libs(
    app: DesktopApp, bin_real: str, elf_cache: dict[str, tuple[list[str], bool]], signals: list[str]
) -> list[str]:
    """4. Network libraries the binary links (or a wrapper script's runtime)."""
    linked: list[str] = []
    if bin_real and Path(bin_real).is_file():
        if bin_real not in elf_cache:
            bp = Path(bin_real)
            libs = read_elf_needed_libs(bp)
            elec = False
            if not libs:
                libs, elec = _inspect_wrapper_script(bp)
            elf_cache[bin_real] = (libs, elec)
        raw_libs, uses_electron = elf_cache[bin_real]
        linked = [lib for lib in raw_libs if any(lib.startswith(pref) for pref in NETWORK_SHARED_LIB_PREFIXES)]
        if linked:
            signals.append(f"Links network libs: {', '.join(linked[:3])}{'…' if len(linked) > 3 else ''}")
        if uses_electron:
            signals.append("Electron / Chromium runtime")
    if app.binary_name.lower() in KNOWN_NET_RUNTIMES and not linked:
        signals.append(f"Networked runtime ({app.binary_name})")
    return linked


def _metadata_hints(app: DesktopApp, signals: list[str]) -> bool:
    """5 and 6. Desktop categories, URL handlers and UFW presets that imply network use."""
    net_cats = [c for c in app.categories if c in NETWORK_DESKTOP_CATEGORIES]
    if net_cats:
        signals.append(f"Desktop category: {', '.join(net_cats[:2])}")
    schemes = [
        m.split("/", 1)[1] for m in app.mime_types if any(m.startswith(s) for s in NETWORK_URL_SCHEMES) and "/" in m
    ]
    if schemes:
        signals.append(f"Handles network URIs: {', '.join(schemes[:3])}")
    if app.matched_ufw_presets:
        signals.append(f"UFW port preset: {', '.join(app.matched_ufw_presets[:2])}")
    return bool(net_cats or schemes or app.matched_ufw_presets)


def _apparmor_blocks_network(app: DesktopApp, profiles_by_file: dict[str, AppArmorProfile], signals: list[str]) -> bool:
    """6. Whether an enforced profile denies all IP networking; notes profiles that declare network rules."""
    blocks = False
    for fname in app.matched_apparmor:
        prof = profiles_by_file.get(fname)
        if prof is None:
            continue
        ov = prof.managed_overrides
        if prof.mode == AppArmorMode.ENFORCE and ov.deny_network_ipv4 and ov.deny_network_ipv6:
            blocks = True
        if any(not r.startswith("deny") for r in prof.network_rules) or "nameservice" in prof.abstractions:
            signals.append(f"AppArmor '{prof.filename}' declares network rules")
            break
    return blocks


def analyze_app_network(
    app: DesktopApp,
    profiles_by_file: dict[str, AppArmorProfile],
    live_sockets: dict[str, LiveExeSockets],
    observed_history: dict[str, dict],
    elf_cache: dict[str, tuple[list[str], bool]],
    ebpf_traffic: dict[str, EbpfExeTraffic] | None = None,
) -> AppNetworkReport:
    """Combine live eBPF traffic, /proc/net sockets, ELF linkage, AppArmor, UFW, and metadata."""
    signals: list[str] = []
    bin_real = ""
    if app.binary_path:
        p = Path(app.binary_path)
        bin_real = str(p.resolve()) if p.exists() else app.binary_path
    wrappers = resolve_wrapper_targets(app.binary_path)

    traffic = _ebpf_traffic(app, ebpf_traffic, wrappers, signals)
    active, listening, remote, endpoints, listeners = _live_sockets(app, live_sockets, wrappers, signals)
    quiet_now = active == 0 and not listening and not traffic.any
    observed = _observed_before(app, observed_history, wrappers, quiet_now, signals)
    linked_net = _linked_net_libs(app, bin_real, elf_cache, signals)
    hinted = _metadata_hints(app, signals)
    aa_blocks = _apparmor_blocks_network(app, profiles_by_file, signals)

    bwrap_blocks = (app.is_bwrap_overridden or app.has_saved_bwrap) and not app.bwrap_shares_net
    if bwrap_blocks:
        signals.insert(0, "Blocked via bwrap (--unshare-net)")
    if aa_blocks:
        signals.insert(0, "Blocked via AppArmor (deny network)")
    is_blocked = aa_blocks or bwrap_blocks
    is_live = not quiet_now
    uses_network = is_live or observed or bool(linked_net) or hinted or app.binary_name.lower() in KNOWN_NET_RUNTIMES

    if is_blocked:
        exposure = NetExposure.BLOCKED
    elif is_live:
        exposure = NetExposure.LIVE
    elif uses_network:
        exposure = NetExposure.KNOWN
    else:
        exposure = NetExposure.LOCAL

    return AppNetworkReport(
        exposure=exposure,
        uses_network=uses_network,
        is_blocked=is_blocked,
        active_sockets=active,
        listening_ports=sorted(listening),
        remote_ports=sorted(remote),
        live_endpoints=endpoints,
        listeners=sorted(listeners),
        linked_net_libs=linked_net,
        signals=signals,
        ebpf_tx_bytes=traffic.tx,
        ebpf_rx_bytes=traffic.rx,
        ebpf_tx_rate=traffic.tx_rate,
        ebpf_rx_rate=traffic.rx_rate,
        observed_before=observed,
    )
