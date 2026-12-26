"""Blocker policy: what each app may reach, written once, whatever ends up enforcing it.

The blueprint is PipeWire over ALSA. Front-ends (the GUI, blockerctl, blocker-mcp, config
management) edit policy; a planner decides which layer enforces each permission on this machine;
small renderers (policy_render.py) turn it into Bubblewrap arguments and AppArmor rules. The
Bubblewrap JSON and AppArmor local/ files Blocker wrote before are now generated output.

Policies are YAML, layered like systemd and PipeWire configuration. Later layers override earlier
ones key by key, and inside a layer files apply in name order:

    vendor  <blocker package>/data/{policy.d,presets}, /usr/share/blocker/{policy.d,presets}
    admin   /etc/blocker/{policy.d,presets}
    user    $XDG_CONFIG_HOME/blocker/{policy.d,presets}

A file can `extends:` presets, add `when:` blocks that apply only when a condition about the
machine holds (with all/any/not for addon-style checks), and, in vendor and admin files,
`locked:` keys that later files may only make stricter. There is deliberately no scripting:
policies stay reviewable as diffs. See docs/policy.md.
"""

from __future__ import annotations

import contextlib
import fnmatch
import functools
import glob
import grp
import ipaddress
import os
import re
import shutil
import socket
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar

import yaml

SCHEMA_VERSION = 1
MAX_FILE_BYTES = 256 * 1024
DATA_DIR = Path(__file__).resolve().parent / "data"


def _config_home() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")


def layer_dirs() -> list[tuple[str, list[Path]]]:
    """(layer name, base directories) from weakest to strongest."""
    return [
        ("vendor", [DATA_DIR, Path("/usr/share/blocker")]),
        ("admin", [Path("/etc/blocker")]),
        ("user", [_config_home() / "blocker"]),
    ]


def user_apps_dir() -> Path:
    """Recommendations you accepted that a package could change otherwise (see recommend.py)."""
    return _config_home() / "blocker" / "apps"


def user_policy_dir() -> Path:
    return _config_home() / "blocker" / "policy.d"


# ---------------------------------------------------------------------------
# Vocabulary. Each permission's values are listed from strictest to loosest; locks use that order.
# ---------------------------------------------------------------------------
XDG_KEYS = ("downloads", "documents", "pictures", "music", "videos", "desktop")
ACCESS: dict[str, tuple[str, ...]] = {
    "network": ("block", "internet-only", "allow"),
    "display.wayland": ("block", "allow"),
    "display.x11": ("block", "allow"),
    "display.control": ("block", "allow"),
    "audio": ("block", "allow"),
    "camera": ("block", "allow"),
    "gpu": ("block", "allow"),
    "usb": ("block", "allow"),
    "system-bus": ("block", "allow"),
    "files.home": ("empty", "sandbox", "read-only", "allow"),
    **{f"files.{x}": ("hidden", "ro", "rw") for x in XDG_KEYS},
    "files.keys": ("hidden", "allow"),
    "files.private": ("own", "hidden", "allow"),
    "files.drives": ("hidden", "ro", "rw"),
    "files.startup": ("read-only", "allow"),
    "session-bus.mode": ("block", "filtered", "unfiltered"),
    "isolation.processes": ("hidden", "visible"),
    "isolation.groups": ("drop", "keep"),
    "isolation.secrets": ("clear", "remove", "keep"),
    "isolation.syscalls": ("block", "allow"),
}
# Legacy aliases normalized on load and when comparing lock strength ("block" -> "hidden" in 0.21).
_VALUE_ALIASES: dict[tuple[str, str], str] = {("files.private", "block"): "hidden"}
LIST_KEYS = ("session-bus.talk", "session-bus.own", "files.extra", "inbound")
# Keys the firewall enforces (through the plan), not the launcher: kept as they are when Blocker
# rewrites a user policy from the sandbox settings
FIREWALL_KEYS = ("inbound",)
# Bubblewrap-only settings, namespaced like a PipeWire node's ALSA properties. Value = strict setting.
LAUNCHER_BOOLS: dict[str, bool] = {
    "launcher.new-session": True,
    "launcher.die-with-parent": True,
    "launcher.isolate-ipc": True,
    "launcher.isolate-uts": True,
    "launcher.opt-read-only": True,
    "launcher.etc-read-only": True,
    "launcher.landlock": True,
}
LAUNCHER_LISTS = ("launcher.args",)
SANDBOX_MODES = ("every-launch", "on-demand", "off")
ENFORCE_LAYERS = ("launcher", "kernel")
GROUPS = {
    "display": ("wayland", "x11", "control"),
    "files": ("home", *XDG_KEYS, "drives", "keys", "private", "startup", "extra"),
    "session-bus": ("mode", "talk", "own"),
    "isolation": ("processes", "groups", "secrets", "syscalls"),
}
TOP_KEYS = {
    "blocker",
    "app",
    "match",
    "extends",
    "description",
    "permissions",
    "launcher",
    "sandbox",
    "enforce",
    "when",
    "locked",
}
MADE_FROM = "made-from"  # in a recommendation you accepted: the package it is for, as it was then
PRESET_KEYS = (TOP_KEYS - {"app", "match"}) | {"for", MADE_FROM}
WHEN_KEYS = {"if", "permissions", "launcher", "sandbox", "enforce"}
COND_KEYS = {"kernel", "session", "distro", "host", "group", "exists", "package", "all", "any", "not"}
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,200}$")
_BUS_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z_*][A-Za-z0-9_*-]*)+$")


class PolicyError(ValueError):
    """A policy file that cannot be used; the message names the file and line."""


# ---------------------------------------------------------------------------
# Loading: safe YAML only, no aliases, line numbers kept for error messages.
# ---------------------------------------------------------------------------
class _Map(dict):
    lines: dict


class _Loader(yaml.SafeLoader):
    """SafeLoader with YAML 1.2 booleans: only true/false are booleans, so `sandbox: off` stays "off"."""

    yaml_implicit_resolvers: ClassVar[dict] = {
        ch: [(tag, rx) for tag, rx in resolvers if tag != "tag:yaml.org,2002:bool"]
        for ch, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }


_Loader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF")
)


def _construct_map(loader: _Loader, node: yaml.MappingNode) -> _Map:
    loader.flatten_mapping(node)
    out = _Map()
    out.lines = {}
    for k_node, v_node in node.value:
        key = loader.construct_object(k_node, deep=True)
        if key in out:
            raise PolicyError(f"line {k_node.start_mark.line + 1}: duplicate key {key!r}")
        out[key] = loader.construct_object(v_node, deep=True)
        out.lines[key] = k_node.start_mark.line + 1
    return out


_Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_map)


@dataclass
class PolicyFile:
    path: Path
    layer: str
    doc: _Map
    is_preset: bool = False

    @property
    def is_recommendation(self) -> bool:
        """A preset made for particular apps (`for:`), or a base such presets share."""
        return self.is_preset and "for" in self.doc

    def where(self, key: str | None = None, mapping: dict | None = None) -> str:
        line = getattr(mapping if mapping is not None else self.doc, "lines", {}).get(key) if key else None
        return f"{self.path}:{line}" if line else str(self.path)


def parse_file(path: Path, layer: str = "user", *, is_preset: bool = False) -> PolicyFile:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise PolicyError(f"{path}: cannot read ({exc.strerror})") from exc
    return parse_text(raw.decode("utf-8", errors="replace"), path, layer, is_preset=is_preset)


def parse_text(text: str, path: Path, layer: str = "user", *, is_preset: bool = False) -> PolicyFile:
    """Parse policy text that came from somewhere other than its file (`path` names it in messages)."""
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise PolicyError(f"{path}: larger than {MAX_FILE_BYTES // 1024} KiB")
    try:
        if any(isinstance(ev, yaml.AliasEvent) for ev in yaml.parse(text, Loader=yaml.SafeLoader)):
            raise PolicyError(f"{path}: YAML aliases (*name) are not allowed in policies")
        # _Loader subclasses SafeLoader, so this is a safe load
        doc = yaml.load(text, Loader=_Loader)  # noqa: S506  # nosec B506
    except PolicyError as exc:
        raise PolicyError(f"{path}: {exc}") if not str(exc).startswith(str(path)) else exc from None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f"{path}:{mark.line + 1}" if mark else str(path)
        raise PolicyError(f"{where}: not valid YAML ({getattr(exc, 'problem', exc)})") from None
    if doc is None:
        doc = _Map()
        doc.lines = {}
    if not isinstance(doc, dict):
        raise PolicyError(f"{path}: a policy must be a mapping of keys to values")
    pf = PolicyFile(path, layer, doc, is_preset)
    validate(pf)
    return pf


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------
def _as_list(value: Any) -> list:
    return list(value) if isinstance(value, list) else [value]


def _check_enforce(value: Any, where: str) -> None:
    if value == "auto":
        return
    if not all(v in ENFORCE_LAYERS for v in _as_list(value)) or not _as_list(value):
        raise PolicyError(f"{where}: enforce must be auto, launcher, kernel or a list of launcher/kernel")


def flatten_permissions(perms: Any, pf: PolicyFile, *, at: str = "permissions") -> dict[str, tuple[Any, Any]]:
    """{"display.x11": (value, enforce or None)} from a nested permissions mapping, validated."""
    if not isinstance(perms, dict):
        raise PolicyError(f"{pf.where()}: {at} must be a mapping")
    out: dict[str, tuple[Any, Any]] = {}

    def leaf(key: str, raw: Any, where: str) -> None:
        enforce = None
        value = raw
        if isinstance(raw, dict) and key not in LIST_KEYS:
            unknown = set(raw) - {"access", "enforce"}
            if unknown or "access" not in raw:
                raise PolicyError(f"{where}: {key} takes a value or {{access: ..., enforce: ...}}")
            value, enforce = raw["access"], raw.get("enforce")
            if enforce is not None:
                _check_enforce(enforce, where)
        if isinstance(value, str):
            value = _VALUE_ALIASES.get((key, value), value)
        if key in ACCESS:
            if value not in ACCESS[key]:
                raise PolicyError(f"{where}: {key} must be one of {', '.join(ACCESS[key])}, not {value!r}")
        elif key == "files.extra":
            value = _check_extra(value, where)
        elif key == "inbound":
            value = _check_inbound(value, where)
        elif key in LIST_KEYS and (
            not isinstance(value, list) or not all(isinstance(n, str) and _BUS_RE.match(n) for n in value)
        ):
            raise PolicyError(f"{where}: {key} must be a list of D-Bus names")
        out[key] = (value, enforce)

    for name, raw in perms.items():
        where = pf.where(name, perms)
        if name in GROUPS:
            if not isinstance(raw, dict):
                raise PolicyError(f"{where}: {name} is a group; give its entries ({', '.join(GROUPS[name])})")
            for sub, sub_raw in raw.items():
                if sub not in GROUPS[name]:
                    raise PolicyError(f"{pf.where(sub, raw)}: unknown {name} entry {sub!r}")
                leaf(f"{name}.{sub}", sub_raw, pf.where(sub, raw))
        elif name in ACCESS or name in FIREWALL_KEYS:
            leaf(name, raw, where)
        else:
            raise PolicyError(f"{where}: unknown permission {name!r}")
    return out


def _check_extra(value: Any, where: str) -> list[dict]:
    if not isinstance(value, list):
        raise PolicyError(f"{where}: files.extra must be a list of {{path: ..., mode: ro|rw}}")
    out = []
    for item in value:
        if not isinstance(item, dict) or set(item) - {"path", "mode", "to"} or not isinstance(item.get("path"), str):
            raise PolicyError(f"{where}: each files.extra entry needs path (and optional mode, to)")
        if item.get("mode", "ro") not in ("ro", "rw", "tmpfs"):
            raise PolicyError(f"{where}: files.extra mode must be ro, rw or tmpfs")
        entry = {"path": item["path"], "mode": item.get("mode", "ro")}
        if item.get("to"):
            entry["to"] = item["to"]
        out.append(entry)
    return out


_INBOUND_SHORT = re.compile(r"^(\d+(?:-\d+)?)(?:/(tcp|udp|both))?$")


def _check_inbound(value: Any, where: str) -> list[dict]:
    """Incoming ports an app needs -> normalised {port, proto, from} entries.

    Each entry is a port (6881), a range with a protocol ("6881-6889/udp") or a mapping
    {port: ..., proto: tcp|udp|both, from: any | 192.168.1.0/24}. TCP unless a protocol is given.
    """
    shape = "a list of ports like 6881 or 6881-6889/udp, or {port: ..., proto: ..., from: ...}"
    if not isinstance(value, list):
        raise PolicyError(f"{where}: inbound must be {shape}")
    out = []
    for item in value:
        if isinstance(item, (int, str)) and not isinstance(item, bool):
            m = _INBOUND_SHORT.match(str(item).strip())
            if m is None:
                raise PolicyError(f"{where}: inbound entry {item!r} is not a port like 6881 or 6881-6889/udp")
            item = {"port": m[1], "proto": m[2] or "tcp"}
        if not isinstance(item, dict) or set(item) - {"port", "proto", "from"} or "port" not in item:
            raise PolicyError(f"{where}: inbound must be {shape}")
        lo, _, hi = str(item["port"]).partition("-")
        if not (lo.isdigit() and (not hi or hi.isdigit())) or not 1 <= int(lo) <= int(hi or lo) <= 65535:
            raise PolicyError(f"{where}: inbound port must be 1-65535 or a range like 6881-6889, not {item['port']!r}")
        proto = item.get("proto", "tcp")
        if proto not in ("tcp", "udp", "both"):
            raise PolicyError(f"{where}: inbound proto must be tcp, udp or both, not {proto!r}")
        src = str(item.get("from", "any"))
        if src != "any":
            try:
                src = str(ipaddress.ip_network(src, strict=False))
            except ValueError as exc:
                raise PolicyError(f"{where}: inbound from must be any or a network like 192.168.1.0/24") from exc
        out.append({"port": f"{int(lo)}-{int(hi)}" if hi and hi != lo else str(int(lo)), "proto": proto, "from": src})
    return out


def flatten_launcher(raw: Any, pf: PolicyFile) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise PolicyError(f"{pf.where('launcher')}: launcher must be a mapping")
    out: dict[str, Any] = {}
    for name, value in raw.items():
        key = f"launcher.{name}"
        where = pf.where(name, raw)
        if key in LAUNCHER_BOOLS:
            if not isinstance(value, bool):
                raise PolicyError(f"{where}: {key} must be true or false")
        elif key in LAUNCHER_LISTS:
            if not isinstance(value, list) or not all(isinstance(a, str) for a in value):
                raise PolicyError(f"{where}: {key} must be a list of strings")
        else:
            raise PolicyError(f"{where}: unknown launcher setting {name!r}")
        out[key] = value
    return out


def _check_condition(cond: Any, where: str) -> None:
    if not isinstance(cond, dict) or not cond:
        raise PolicyError(f"{where}: a condition is a mapping such as {{kernel: apparmor}}")
    for key, value in cond.items():
        if key not in COND_KEYS:
            raise PolicyError(f"{where}: unknown condition {key!r} (use {', '.join(sorted(COND_KEYS))})")
        if key in ("all", "any"):
            if not isinstance(value, list) or not value:
                raise PolicyError(f"{where}: {key} takes a list of conditions")
            for sub in value:
                _check_condition(sub, where)
        elif key == "not":
            _check_condition(value, where)
        elif not all(isinstance(v, str) and v for v in _as_list(value)):
            raise PolicyError(f"{where}: {key} takes a name or a list of names")


def validate(pf: PolicyFile) -> None:
    doc = pf.doc
    allowed = PRESET_KEYS if pf.is_preset else TOP_KEYS
    for key in doc:
        if key not in allowed:
            raise PolicyError(f"{pf.where(key)}: unknown key {key!r}")
    version = doc.get("blocker", SCHEMA_VERSION)
    if version != SCHEMA_VERSION:
        raise PolicyError(f"{pf.where('blocker')}: this Blocker reads policy version {SCHEMA_VERSION}, not {version!r}")
    if not pf.is_preset:
        app = doc.get("app")
        if app is None and "match" not in doc:
            raise PolicyError(f'{pf.where()}: say which app this is for with app: <desktop id> (or "*")')
        if app is not None and (not isinstance(app, str) or not (app == "*" or _NAME_RE.match(app))):
            raise PolicyError(f'{pf.where("app")}: app must be a desktop file ID without .desktop, or "*"')
        if "match" in doc:
            m = doc["match"]
            if not isinstance(m, dict) or set(m) - {"binaries", "desktop-ids"}:
                raise PolicyError(f"{pf.where('match')}: match takes binaries and/or desktop-ids lists")
            for vals in m.values():
                if not all(isinstance(v, str) for v in _as_list(vals)):
                    raise PolicyError(f"{pf.where('match')}: match entries are names")
    if not all(isinstance(v, str) and v for v in _as_list(doc.get("for", []))):
        raise PolicyError(f"{pf.where('for')}: for takes desktop IDs or program names")
    origin = doc.get(MADE_FROM, {})
    if not isinstance(origin, dict) or not all(isinstance(v, str) for v in origin.values()):
        raise PolicyError(f"{pf.where(MADE_FROM)}: {MADE_FROM} takes package, version and by")
    for name in _as_list(doc.get("extends", [])):
        if not isinstance(name, str) or not _NAME_RE.match(name):
            raise PolicyError(f"{pf.where('extends')}: extends takes preset names")
    if "permissions" in doc:
        flatten_permissions(doc["permissions"], pf)
    if "launcher" in doc:
        flatten_launcher(doc["launcher"], pf)
    if "sandbox" in doc and doc["sandbox"] not in SANDBOX_MODES:
        raise PolicyError(f"{pf.where('sandbox')}: sandbox must be one of {', '.join(SANDBOX_MODES)}")
    if "enforce" in doc:
        _check_enforce(doc["enforce"], pf.where("enforce"))
    for i, block in enumerate(_as_list(doc.get("when", []))):
        where = f"{pf.where('when')} (block {i + 1})"
        if not isinstance(block, dict) or "if" not in block or set(block) - WHEN_KEYS:
            raise PolicyError(f"{where}: each when block has if: plus permissions, launcher, sandbox or enforce")
        _check_condition(block["if"], where)
        if "permissions" in block:
            flatten_permissions(block["permissions"], pf)
        if "launcher" in block:
            flatten_launcher(block["launcher"], pf)
        if "sandbox" in block and block["sandbox"] not in SANDBOX_MODES:
            raise PolicyError(f"{where}: sandbox must be one of {', '.join(SANDBOX_MODES)}")
        if "enforce" in block:
            _check_enforce(block["enforce"], where)
    locked = doc.get("locked", [])
    if not isinstance(locked, list) or not all(isinstance(k, str) and is_lockable(k) for k in locked):
        raise PolicyError(f"{pf.where('locked')}: locked takes permission keys such as network or files.documents")


def is_lockable(key: str) -> bool:
    return key in ACCESS or key in LIST_KEYS or key in LAUNCHER_BOOLS or key in LAUNCHER_LISTS or key == "sandbox"


# ---------------------------------------------------------------------------
# Facts about this machine, for when: conditions
# ---------------------------------------------------------------------------
@dataclass
class Facts:
    kernel: frozenset[str] = frozenset()
    session: str = ""
    distro: frozenset[str] = frozenset()
    host: str = ""
    groups: frozenset[str] = frozenset()
    packages: dict[str, bool] = field(default_factory=dict)  # filled on demand

    def has_package(self, name: str) -> bool:
        if name not in self.packages:
            self.packages[name] = _package_installed(name)
        return self.packages[name]


def _package_installed(name: str) -> bool:
    for tool, argv in (
        ("pacman", ["pacman", "-Q", name]),
        ("dpkg-query", ["dpkg-query", "-W", "-f=${Status}", name]),
        ("rpm", ["rpm", "-q", name]),
    ):
        exe = shutil.which(tool)
        if not exe:
            continue
        try:
            res = subprocess.run([exe, *argv[1:]], capture_output=True, text=True, timeout=5, check=False)
        except (OSError, subprocess.SubprocessError):
            return False
        return res.returncode == 0 and ("install ok installed" in res.stdout if tool == "dpkg-query" else True)
    return False


@functools.lru_cache(maxsize=1)
def host_facts() -> Facts:
    from blocker.backends.mac import detect_mac_support

    lsm: set[str] = set()
    with contextlib.suppress(OSError):
        lsm = set(Path("/sys/kernel/security/lsm").read_text(encoding="utf-8").strip().split(","))
    kernel = {x for x in ("selinux", "landlock") if x in lsm}
    if detect_mac_support().apparmor:
        kernel.add("apparmor")
    distro: set[str] = set()
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith(("ID=", "ID_LIKE=")):
                distro.update(line.split("=", 1)[1].strip().strip('"').split())
    except OSError:
        pass
    names = set()
    for gid in {*os.getgroups(), os.getgid()}:
        try:
            names.add(grp.getgrgid(gid).gr_name)
        except KeyError:
            continue
    return Facts(
        kernel=frozenset(kernel),
        session=os.environ.get("XDG_SESSION_TYPE", "").lower(),
        distro=frozenset(distro),
        host=socket.gethostname(),
        groups=frozenset(names),
    )


def expand_path(path: str) -> str:
    """~ and ${HOME}/${XDG_*} expansion for exists: conditions and extra folders."""
    from blocker.xdg_dirs import user_dir

    def var(m: re.Match[str]) -> str:
        name = m.group(1)
        xdg = {f"XDG_{k.upper()}_DIR": k.capitalize() for k in XDG_KEYS}
        if name in xdg:
            return str(user_dir(xdg[name]))
        if name == "XDG_CONFIG_HOME":
            return str(_config_home())
        if name == "XDG_DATA_HOME":
            return os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
        if name == "HOME":
            return str(Path.home())
        return m.group(0)

    return str(Path(re.sub(r"\$\{([A-Z_]+)\}", var, path)).expanduser())


def evaluate(cond: dict, facts: Facts) -> bool:
    """All keys of one condition must hold; a list value holds if any entry does."""
    for key, value in cond.items():
        vals = _as_list(value)
        if key == "all":
            ok = all(evaluate(c, facts) for c in value)
        elif key == "any":
            ok = any(evaluate(c, facts) for c in value)
        elif key == "not":
            ok = not evaluate(value, facts)
        elif key == "kernel":
            ok = any(v in facts.kernel for v in vals)
        elif key == "session":
            ok = facts.session in vals
        elif key == "distro":
            ok = any(v in facts.distro for v in vals)
        elif key == "host":
            ok = any(fnmatch.fnmatch(facts.host, v) for v in vals)
        elif key == "group":
            ok = any(v in facts.groups for v in vals)
        elif key == "exists":
            ok = any(glob.glob(expand_path(v)) for v in vals)  # noqa: PTH207 - absolute patterns
        elif key == "package":
            ok = any(facts.has_package(v) for v in vals)
        else:  # validated away
            ok = False
        if not ok:
            return False
    return True


# ---------------------------------------------------------------------------
# Store and resolution
# ---------------------------------------------------------------------------
@dataclass
class Setting:
    value: Any
    origin: str
    enforce: Any = None


@dataclass
class Resolved:
    app_id: str
    settings: dict[str, Setting] = field(default_factory=dict)
    enforce: Any = "launcher"
    enforce_origin: str = ""
    locked: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    explicit: bool = False  # a file names this app (not only "*" defaults)

    def value(self, key: str, default: Any = None) -> Any:
        s = self.settings.get(key)
        return s.value if s is not None else default

    def enforce_for(self, key: str) -> tuple[str, ...]:
        """Which layers should enforce `key`; ("launcher",) unless the policy says otherwise."""
        s = self.settings.get(key)
        e = s.enforce if s is not None and s.enforce is not None else self.enforce
        if e == "auto":
            return ENFORCE_LAYERS
        return tuple(_as_list(e))


def stricter_or_equal(key: str, new: Any, old: Any) -> bool:
    if key in ACCESS:
        order = ACCESS[key]
        norm_new = _VALUE_ALIASES.get((key, new), new) if isinstance(new, str) else new
        norm_old = _VALUE_ALIASES.get((key, old), old) if isinstance(old, str) else old
        return order.index(norm_new) <= order.index(norm_old)
    if key in LAUNCHER_BOOLS:
        return new == old or new == LAUNCHER_BOOLS[key]
    if key == "sandbox":
        return SANDBOX_MODES.index(new) <= SANDBOX_MODES.index(old)
    if key in LIST_KEYS or key in LAUNCHER_LISTS:
        as_key = {
            "files.extra": lambda e: e["path"],
            "inbound": lambda e: (str(e["port"]), e["proto"], e["from"]),
        }.get(key, lambda e: e)
        return {as_key(e) for e in new} <= {as_key(e) for e in old}
    return new == old


class PolicyStore:
    """Every policy file and preset on this machine, parsed once; bad files become errors, not crashes."""

    def __init__(self, layers: list[tuple[str, list[Path]]] | None = None) -> None:
        self.files: list[PolicyFile] = []
        self.presets: dict[str, PolicyFile] = {}
        self.errors: list[str] = []
        self.bad_paths: set[str] = set()
        for layer, bases in layers if layers is not None else layer_dirs():
            for base in bases:
                for path in sorted((base / "presets").glob("*.yaml")) if (base / "presets").is_dir() else []:
                    try:
                        self.presets[path.stem] = parse_file(path, layer, is_preset=True)  # stronger layers shadow
                    except PolicyError as exc:
                        self.errors.append(str(exc))
                        self.bad_paths.add(str(path))
                # Recommendations: presets for one app each, used only once a policy extends them
                for path in sorted((base / "apps").glob("*.yaml")) if (base / "apps").is_dir() else []:
                    try:
                        self.presets[path.stem] = parse_file(path, layer, is_preset=True)
                    except PolicyError as exc:
                        self.errors.append(str(exc))
                        self.bad_paths.add(str(path))
            found: dict[str, Path] = {}
            for base in bases:
                pdir = base / "policy.d"
                for path in sorted(pdir.glob("*.yaml")) if pdir.is_dir() else []:
                    found.setdefault(path.name, path)  # first directory of a layer wins for a file name
            for name in sorted(found):
                try:
                    self.files.append(parse_file(found[name], layer))
                except PolicyError as exc:
                    self.errors.append(str(exc))
                    self.bad_paths.add(str(found[name]))

    def applies(self, pf: PolicyFile, app_id: str, binary: str = "") -> bool:
        app = pf.doc.get("app")
        if app in ("*", app_id):
            return True
        m = pf.doc.get("match") or {}
        return app_id in _as_list(m.get("desktop-ids", [])) or bool(
            binary and binary in _as_list(m.get("binaries", []))
        )

    def _contribution(self, pf: PolicyFile, facts: Facts, chain: tuple[str, ...]) -> tuple[dict[str, Setting], Any]:
        out: dict[str, Setting] = {}
        enforce: Any = None
        for name in _as_list(pf.doc.get("extends", [])):
            preset = self.presets.get(name)
            if preset is None:
                raise PolicyError(f"{pf.where('extends')}: no preset named {name!r}")
            if name in chain:
                loop = " -> ".join((*chain, name))
                raise PolicyError(f"{pf.where('extends')}: presets extend each other in a loop ({loop})")
            sub, sub_enf = self._contribution(preset, facts, (*chain, name))
            out.update(sub)
            enforce = sub_enf if sub_enf is not None else enforce

        def take(src: dict, where_tag: str) -> None:
            nonlocal enforce
            if "permissions" in src:
                for key, (value, enf) in flatten_permissions(src["permissions"], pf).items():
                    out[key] = Setting(value, f"{pf.where()}{where_tag}", enf)
            if "launcher" in src:
                for key, value in flatten_launcher(src["launcher"], pf).items():
                    out[key] = Setting(value, f"{pf.where()}{where_tag}")
            if "sandbox" in src:
                out["sandbox"] = Setting(src["sandbox"], f"{pf.where('sandbox', src)}{where_tag}")
            if "enforce" in src:
                enforce = src["enforce"]

        take(pf.doc, "")
        for i, block in enumerate(_as_list(pf.doc.get("when", []))):
            if evaluate(block["if"], facts):
                take(block, f" (when block {i + 1})")
        return out, enforce

    def resolve(
        self,
        app_id: str,
        binary: str = "",
        facts: Facts | None = None,
        *,
        replace: dict[str, PolicyFile | None] | None = None,
    ) -> Resolved:
        """The merged policy for an app. `replace` swaps files by path (None leaves one out)."""
        facts = facts or host_facts()
        res = Resolved(app_id=app_id)
        files = self.files
        if replace:
            files = [replace.get(str(pf.path), pf) for pf in self.files]
            files = [pf for pf in files if pf is not None]
        for pf in files:
            if not self.applies(pf, app_id, binary):
                continue
            try:
                contrib, enforce = self._contribution(pf, facts, ())
            except PolicyError as exc:
                res.warnings.append(str(exc))
                continue
            res.files.append(str(pf.path))
            res.explicit = res.explicit or pf.doc.get("app") != "*"
            for key, setting in contrib.items():
                if (
                    key in res.locked
                    and key in res.settings
                    and not stricter_or_equal(key, setting.value, res.settings[key].value)
                ):
                    res.warnings.append(
                        f"{setting.origin}: {key}: {setting.value!r} ignored, locked by {res.locked[key]}"
                    )
                    continue
                res.settings[key] = setting
            if enforce is not None:
                res.enforce, res.enforce_origin = enforce, pf.where("enforce")
            for key in pf.doc.get("locked", []):
                if pf.layer == "user":
                    res.warnings.append(f"{pf.where('locked')}: locks only count in vendor and admin files")
                elif key in res.settings:
                    res.locked.setdefault(key, pf.where("locked"))
        return res


def without_settings(pf: PolicyFile) -> PolicyFile:
    """The same file with only its structure (extends, when, match, enforce): what it builds on."""
    doc = _Map({k: v for k, v in pf.doc.items() if k not in ("permissions", "launcher", "sandbox", "locked")})
    doc.lines = getattr(pf.doc, "lines", {})
    return PolicyFile(pf.path, pf.layer, doc, pf.is_preset)


def load_store() -> PolicyStore:
    return PolicyStore()


# ---------------------------------------------------------------------------
# Writing the user's file (the GUI and every existing save path go through here)
# ---------------------------------------------------------------------------
HEADER = (
    "# Blocker policy for {app}. Blocker updates this file when you change the app's permissions;\n"
    "# your own keys (extends, when, match, description) are kept, comments are not.\n"
)


def nest(flat: dict[str, Any]) -> dict:
    perms: dict[str, Any] = {}
    launcher: dict[str, Any] = {}
    for key, value in flat.items():
        if key.startswith("launcher."):
            launcher[key.split(".", 1)[1]] = value
            continue
        if "." in key:
            group, sub = key.split(".", 1)
            perms.setdefault(group, {})[sub] = value
        else:
            perms[key] = value
    return {"permissions": perms, "launcher": launcher}


def write_user_policy(
    app_id: str,
    flat: dict[str, Any],
    *,
    enforce: dict[str, Any] | None = None,
    sandbox: str | None = None,
    extends: Sequence[str] = (),
    not_extends: Sequence[str] = (),
    directory: Path | None = None,
) -> Path:
    """Write the user's policy for an app: every key in `flat`, keeping their other top-level keys."""
    if not _NAME_RE.match(app_id):
        raise PolicyError(f"not a valid app ID: {app_id!r}")
    directory = directory or user_policy_dir()
    path = directory / f"{app_id}.yaml"
    keep: dict[str, Any] = {}
    old_enforce: dict[str, Any] = {}
    flat = dict(flat)
    if path.exists():
        try:
            old = parse_file(path, "user")
            keep = {k: old.doc[k] for k in ("extends", "match", "description", "when", "enforce") if k in old.doc}
            for key, (v, enf) in flatten_permissions(old.doc.get("permissions", {}), old).items():
                if enf is not None:
                    old_enforce[key] = enf
                if key in FIREWALL_KEYS:
                    flat.setdefault(key, v)
        except PolicyError:
            keep = {}  # an unreadable file is replaced; its content stays in history and .bak
            path.replace(path.with_suffix(".yaml.bak"))
    per_key = {**old_enforce, **(enforce or {})}
    shaped = {
        k: ({"access": v, "enforce": per_key[k]} if per_key.get(k) is not None and k in ACCESS else v)
        for k, v in flat.items()
    }
    nested = nest(shaped)
    doc: dict[str, Any] = {"blocker": SCHEMA_VERSION, "app": app_id}
    for k in ("description", "extends", "match"):
        if k in keep:
            doc[k] = keep[k]
    if extends or not_extends:
        others = (e for e in _as_list(keep.get("extends", [])) if e not in (*extends, *not_extends))
        doc["extends"] = [*others, *extends]
    if sandbox:
        doc["sandbox"] = sandbox
    if "enforce" in keep:
        doc["enforce"] = keep["enforce"]
    doc["permissions"] = nested["permissions"]
    if nested["launcher"]:
        doc["launcher"] = nested["launcher"]
    if "when" in keep:
        doc["when"] = keep["when"]
    text = HEADER.format(app=app_id) + yaml.safe_dump(_plain(doc), sort_keys=False, default_flow_style=False)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".yaml.tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)
    return path


def write_recommendation(name: str, doc: dict[str, Any], header: str) -> Path:
    """Keep a recommendation among the user's own files, where no package changes it."""
    if not _NAME_RE.match(name):
        raise PolicyError(f"not a valid name: {name!r}")
    text = f"# {header}\n{yaml.safe_dump(_plain(doc), sort_keys=False, default_flow_style=None, width=110)}"
    path = user_apps_dir() / f"{name}.yaml"
    parse_text(text, path, is_preset=True)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".yaml.tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)
    return path


def remove_user_policy(app_id: str, directory: Path | None = None) -> None:
    path = (directory or user_policy_dir()) / f"{app_id}.yaml"
    if _NAME_RE.match(app_id) and path.exists():
        path.unlink()


def _plain(obj: Any) -> Any:
    """Plain dicts/lists so safe_dump never sees the line-tracking mapping type."""
    if isinstance(obj, dict):
        return {k: _plain(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_plain(v) for v in obj]
    return obj


def cat_policy(res: Resolved, facts: Facts | None = None, defaults: dict[str, Any] | None = None) -> str:
    """The merged policy as YAML, each value commented with the file (and line) that set it.

    `defaults` are Blocker's built-in values for the app; keys no file sets are listed with them.
    """
    facts = facts or host_facts()
    lines = [
        f"# Effective policy for {res.app_id}",
        f"# Machine: kernel={','.join(sorted(facts.kernel)) or 'none'} session={facts.session or '?'} "
        f"distro={','.join(sorted(facts.distro)) or '?'} host={facts.host}",
    ]
    lines += [f"#   from {f}" for f in res.files] or ["#   no policy file applies; built-in defaults only"]
    lines += [f"# warning: {w}" for w in res.warnings]
    lines.append(f"enforce: {res.enforce}" + (f"  # {res.enforce_origin}" if res.enforce_origin else ""))
    for key in sorted(res.settings):
        s = res.settings[key]
        value = yaml.safe_dump(_plain(s.value), default_flow_style=True).strip().removesuffix("...").strip()
        extra = f" enforce={s.enforce}" if s.enforce is not None else ""
        lock = f" locked by {res.locked[key]}" if key in res.locked else ""
        lines.append(f"{key}: {value}  # {s.origin}{extra}{lock}")
    for key in sorted(set(defaults or {}) - set(res.settings)):
        value = yaml.safe_dump(_plain(defaults[key]), default_flow_style=True).strip().removesuffix("...").strip()
        lines.append(f"{key}: {value}  # built-in default")
    return "\n".join(lines)
