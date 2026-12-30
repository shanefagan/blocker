"""Rules worth keeping, from rules suggested one AppArmor message at a time.

A rule made from a single log line names that exact path: a USB hub's place on the PCI bus, a
Flatpak build's content hash, one icon out of thousands. Allowed as they are, such rules break when
a device moves to another port or the app updates, and a folder of files becomes a list nobody
reads. Shaping does three things, each only where it can't widen access much:

1. Generalise: a path segment of a known shape becomes the apparmor.d variable for that shape (a
   PCI address chain -> @{pci}, a USB bus or device node number -> @{int}, a 32- or 64-digit
   hash -> @{hex32} / @{hex64}). Where those variables aren't defined, read-only rules fall back to globs and other
   rules keep the literal.
2. Abstractions: reads a stock abstraction covers become its include (USB device details ->
   abstractions/devices-usb-read), when that abstraction is installed.
3. Fold: FOLD_AT or more files in one folder with the same access become `folder/*`, never for a
   shallow folder (your home, ~/.local/share, /etc, /usr/share ...) or a sensitive one.

`deny_rule` turns a suggestion into the explicit deny that keeps an access blocked without
logging it ("Keep Blocked, Stop Logging").
"""

from __future__ import annotations

import functools
import re
from collections.abc import Container, Iterable
from dataclasses import dataclass, replace
from pathlib import Path

from blocker.backends.log_tuner import SENSITIVE_PATH_FRAGMENTS, AppArmorLogSuggestion

APPARMOR_ROOT = Path("/etc/apparmor.d")
FOLD_AT = 5

_FILE_RULE_RE = re.compile(r'^(?P<owner>owner )?(?P<q>"?)(?P<path>[/@][^"]*?)(?P=q) (?P<perms>[a-z]+),$')
_VAR_DEF_RE = re.compile(r"^[ \t]*@\{([A-Za-z0-9_]+)\}[ \t]*\+?=", re.MULTILINE)
# /pci0000:00/0000:00:02.1/0000:05:00.0 ... : the bus, then one PCI address per bridge
_PCI_CHAIN_RE = re.compile(r"/pci[0-9a-f]{4}:[0-9a-f]{2}((?:/[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-9a-f])*)(?=/)")
_USB_BUS_RE = re.compile(r"/usb\d+(?=/|$)")
_USB_PORT_RE = re.compile(r"(?<=/)\d+-\d+(?:\.\d+)*(?::\d+\.\d+)?(?=/|$)")  # 6-3.1, 6-3.1:1.2
_UDEV_DATA_RE = re.compile(r"^(?P<run>/run/|@\{run\}/)udev/data/(?P<kind>[a-z]+\d*):\d+$")  # c189:640
# +hid:0003:046D:C54D.000B -> +hid:* (one subsystem's devices, whichever are plugged in)
_UDEV_SUBSYS_RE = re.compile(r"^(?P<run>/run/|@\{run\}/)udev/data/\+(?P<subsys>[a-z0-9_]+):[^/]+$")
_HEX_SEG_RE = re.compile(r"(?<=/)[0-9a-fA-F]{32,}(?=/|$)")
_DEV_NODE_RE = re.compile(r"^(/dev/(?:[a-z]+/)*[a-z]+)\d+$")  # /dev/input/event10, /dev/dri/card1, /dev/video0
_PCI_MAX_BRIDGES = 8  # apparmor.d's @{pci} covers the bus and up to 8 addresses


@dataclass(frozen=True)
class FileRule:
    path: str  # an AppArmor path: variables and globs, the literal rest escaped
    perms: str
    owner: bool = False

    @classmethod
    def parse(cls, rule: str) -> FileRule | None:
        m = _FILE_RULE_RE.match(rule.strip())
        if m is None:
            return None
        return cls(path=m.group("path"), perms=m.group("perms"), owner=bool(m.group("owner")))

    @property
    def read_only(self) -> bool:
        return set(self.perms) <= {"r"}

    def text(self) -> str:
        path = f'"{self.path}"' if " " in self.path else self.path
        return f"{'owner ' if self.owner else ''}{path} {self.perms},"


@dataclass(frozen=True)
class Abstraction:
    name: str
    covers: tuple[re.Pattern[str], ...]  # read access to a path matching one of these


_SYS = r"(?:/sys/|@\{sys\}/)"
_RUN = r"(?:/run/|@\{run\}/)"
_NUM = r"(?:\d+|@\{int\}|\[0-9\]\*)"
ABSTRACTIONS = (
    Abstraction(
        "devices-usb-read",
        (
            re.compile(rf"^{_SYS}devices/.*/usb{_NUM}(?:/.*)?$"),
            re.compile(rf"^{_SYS}bus/usb(?:/.*)?$"),
            re.compile(rf"^{_SYS}class/usbmisc/?$"),
            re.compile(rf"^{_RUN}udev/data/(?:\+usb:.*|c1(?:6[67]|8[089]):{_NUM})$"),
            re.compile(r"^/dev/bus/usb(?:/.*)?$"),
        ),
    ),
)


def defined_variables(root: Path | None = None) -> frozenset[str]:
    """Names of the AppArmor variables the installed tunables define (apparmor.d adds many)."""
    return _defined_variables(root or APPARMOR_ROOT)


@functools.lru_cache(maxsize=4)
def _defined_variables(root: Path) -> frozenset[str]:
    names: set[str] = set()
    tunables = root / "tunables"
    try:
        files = [f for f in tunables.rglob("*") if f.is_file()]
    except OSError:
        return frozenset()
    for f in files:
        try:
            names.update(_VAR_DEF_RE.findall(f.read_text(encoding="utf-8", errors="replace")))
        except OSError:
            continue
    return frozenset(names)


def _hex_token(seg: str, v: frozenset[str], ro: bool) -> str:
    if len(seg) == 32 and "hex32" in v:
        return "@{hex32}"
    if len(seg) == 64 and "hex64" in v:
        return "@{hex64}"
    if "hex" in v and len(seg) <= 64:
        return "@{hex}"
    return "[0-9a-fA-F]*" if ro else seg


def generalise(rule: str, variables: frozenset[str] | None = None) -> str:
    """`rule` with machine-specific segments (PCI chains, USB buses and ports, udev device
    numbers, content hashes) turned into variables or globs. Other rules come back unchanged."""
    fr = FileRule.parse(rule)
    if fr is None:
        return rule
    v = defined_variables() if variables is None else variables
    path, ro = fr.path, fr.read_only
    if path.startswith("/sys/") and "sys" in v:
        path = "@{sys}/" + path[len("/sys/") :]
    if path.startswith("/run/udev/") and "run" in v:
        path = "@{run}/" + path[len("/run/") :]
    if path.startswith(("@{sys}/", "/sys/")):

        def pci(m: re.Match[str]) -> str:
            if "pci" in v and m.group(1).count("/") <= _PCI_MAX_BRIDGES:
                return "/@{pci}"
            return "/**" if ro else m.group(0)

        path = _PCI_CHAIN_RE.sub(pci, path)
        if "int" in v:
            path = _USB_BUS_RE.sub("/usb@{int}", path)
        elif ro:
            path = _USB_BUS_RE.sub("/usb[0-9]*", path)
        if ro:
            path = _USB_PORT_RE.sub("*", path)
    if (m := _UDEV_DATA_RE.match(path)) and ("int" in v or ro):
        path = f"{m.group('run')}udev/data/{m.group('kind')}:" + ("@{int}" if "int" in v else "[0-9]*")
    elif (m := _UDEV_SUBSYS_RE.match(path)) and ro and not path.endswith(":*"):
        path = f"{m.group('run')}udev/data/+{m.group('subsys')}:*"
    if (m := _DEV_NODE_RE.match(path)) and ("int" in v or ro):
        path = m.group(1) + ("@{int}" if "int" in v else "[0-9]*")
    path = _HEX_SEG_RE.sub(lambda m: _hex_token(m.group(0), v, ro), path)
    return replace(fr, path=path).text() if path != fr.path else rule


def abstraction_for(rule: str, root: Path | None = None) -> str | None:
    """`include <abstractions/NAME>` when an installed stock abstraction covers this read."""
    fr = FileRule.parse(rule)
    if fr is None or not fr.read_only:
        return None
    root = root or APPARMOR_ROOT
    for ab in ABSTRACTIONS:
        if any(p.match(fr.path) for p in ab.covers) and (root / "abstractions" / ab.name).is_file():
            return f"include <abstractions/{ab.name}>"
    return None


def _segments(path: str) -> tuple[str, list[str]]:
    """(root, folders below it): the leading variable (@{HOME}, @{sys} ...) or '' for an absolute path."""
    head, _, rest = path.partition("/")
    if head.startswith("@{"):
        return head, [s for s in rest.split("/") if s]
    return "", [s for s in path.split("/") if s]


def foldable_folder(path: str) -> str | None:
    """The folder a file rule could fold into, or None where `folder/*` would reach too far."""
    folder, _, name = path.rpartition("/")
    if not folder or not name or "**" in folder or any(frag in path for frag in SENSITIVE_PATH_FRAGMENTS):
        return None
    root, segs = _segments(folder)
    if root == "@{HOME}":
        need = 3 if segs and segs[0] in (".local", ".var") else 2
    elif root == "@{run}" and segs[:2] == ["user", "@{uid}"]:
        need = 3  # never the whole runtime folder
    elif root:
        need = 2
    else:
        need = 3
    return folder if len(segs) >= need else None


def fold_map(rules: Iterable[str]) -> dict[str, str]:
    """{rule: folder rule} for file rules that share an owner, folder and access with at least
    FOLD_AT - 1 others; rules that stay as they are aren't in the map."""
    groups: dict[tuple[bool, str, str], set[str]] = {}
    for rule in rules:
        fr = FileRule.parse(rule)
        if fr is None or fr.path.endswith("/*"):
            continue
        folder = foldable_folder(fr.path)
        if folder is not None:
            groups.setdefault((fr.owner, folder, fr.perms), set()).add(rule)
    out: dict[str, str] = {}
    for (owner, folder, perms), members in groups.items():
        if len(members) >= FOLD_AT:
            target = FileRule(f"{folder}/*", perms, owner).text()
            out.update(dict.fromkeys(members, target))
    return out


def folded_into(rule: str, existing: Container[str]) -> str | None:
    """The folder rule among `existing` that already covers `rule`, if any."""
    fr = FileRule.parse(rule)
    if fr is None:
        return None
    folder = foldable_folder(fr.path)
    if folder is None:
        return None
    target = FileRule(f"{folder}/*", fr.perms, fr.owner).text()
    return target if target in existing else None


def shape(items: list[AppArmorLogSuggestion], root: Path | None = None) -> list[AppArmorLogSuggestion]:
    """Generalise, swap in abstractions and fold one profile's suggestions, merging duplicates."""
    root = root or APPARMOR_ROOT
    variables = defined_variables(root)
    first: dict[str, str] = {}
    for it in items:
        first[it.suggested_rule] = abstraction_for(it.suggested_rule, root) or generalise(it.suggested_rule, variables)
    folded = fold_map(first.values())
    merged: dict[str, AppArmorLogSuggestion] = {}
    for it in items:
        rule = first[it.suggested_rule]
        rule = folded.get(rule, rule)
        cur = merged.get(rule)
        member = first[it.suggested_rule]
        if cur is None:
            merged[rule] = replace(it, suggested_rule=rule, members=[member])
            continue
        if member not in cur.members:
            cur.members.append(member)
        cur.count += it.count
        cur.covers += it.covers
        cur.last_ts = max(cur.last_ts, it.last_ts)
        if it.event_type == "DENIED":
            cur.event_type = "DENIED"
        cur.sensitive_warning = cur.sensitive_warning or it.sensitive_warning
    out = list(merged.values())
    for it in out:
        if it.covers > 1 and not it.target_display.endswith(" more)"):
            it.target_display = f"{it.target_display} (and {it.covers - 1} more)"
    out.sort(key=lambda x: (0 if x.event_type == "DENIED" else 1, -x.count, x.suggested_rule))
    return out


def deny_rules(sug: AppArmorLogSuggestion) -> list[str]:
    """Explicit denies for Keep Blocked: one per rule a folded suggestion stands for, so a deny
    never reaches further than what was logged (a deny overrides every allow in the profile)."""
    rules = [deny_rule(m) for m in (sug.members or [sug.suggested_rule])]
    return [r for r in rules if r is not None] if all(rules) else []


def deny_rule(rule: str) -> str | None:
    """The explicit deny that keeps `rule`'s access blocked without logging it (None for an
    include, which can't be denied as a whole)."""
    s = rule.strip()
    if s.startswith("deny "):
        return s
    if s.startswith(("capability ", "network ")):
        return f"deny {s}"
    fr = FileRule.parse(s)
    if fr is None:
        return None
    perms = "".join(dict.fromkeys(ch for ch in fr.perms if ch in "rwakml" or ch == "x")) or "r"
    return f"deny {fr.text()[: -len(fr.perms) - 1]}{perms},"
