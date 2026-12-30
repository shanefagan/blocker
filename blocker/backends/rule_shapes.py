"""Rules worth keeping, from rules suggested one AppArmor message at a time.

A rule made from a single log line names that exact path: a USB hub's place on the PCI bus, a
Flatpak build's content hash, one icon out of thousands. Allowed as they are, such rules break when
a device moves to another port or the app updates, and a folder of files becomes a list nobody
reads. Shaping does three things, each only where it can't widen access much:

1. Generalise: a path segment of a known shape becomes the apparmor.d variable for that shape (a
   PCI address chain -> @{pci}, a USB bus or device node number -> @{int}, a 32- or 64-digit
   hash -> @{hex32} / @{hex64}). Where those variables aren't defined, read-only rules fall back to globs and other
   rules keep the literal.
   Names a program makes up get one too, or the rule never matches again: a temporary folder
   (tmp.1bihKOUapz -> tmp.@{rand10}), a file written under another name first (mimeinfo.cache.S2MC03),
   one that was never given a name (#23163452), and a store that names files by their hash.
2. Abstractions: reads a stock abstraction covers become its include (USB device details ->
   abstractions/devices-usb-read), when that abstraction is installed.
3. Fold: FOLD_AT or more files in one folder with the same access become `folder/*`, never for a
   shallow folder (your home, ~/.local/share, /etc, /usr/share ...) or a sensitive one. The same for
   everything in one of the program's own temporary folders, and for reading TREE_AT or more files
   spread over a tree: both become `folder/{,**}`.

`deny_rule` turns a suggestion into the explicit deny that keeps an access blocked without
logging it ("Keep Blocked, Stop Logging").
"""

from __future__ import annotations

import functools
import re
from collections.abc import Collection, Container, Iterable
from dataclasses import dataclass, replace
from pathlib import Path

from blocker.backends.log_tuner import SENSITIVE_PATH_FRAGMENTS, AppArmorLogSuggestion

APPARMOR_ROOT = Path("/etc/apparmor.d")
FOLD_AT = 5
TREE_AT = 12  # files read in FOLD_AT or more folders below one: it goes through all of them
TREE = "{,**}"

_FILE_RULE_RE = re.compile(r'^(?P<owner>owner )?(?P<q>"?)(?P<path>[/@][^"]*?)(?P=q) (?P<perms>[a-z]+),$')
_VAR_DEF_RE = re.compile(r"^[ \t]*@\{([A-Za-z0-9_]+)\}[ \t]*\+?=", re.MULTILINE)
# /pci0000:00/0000:00:02.1/0000:05:00.0 ... : the bus, then one PCI address per bridge
_PCI_CHAIN_RE = re.compile(r"/pci[0-9a-f]{4}:[0-9a-f]{2}((?:/[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-9a-f])*)(?=/)")
_USB_BUS_RE = re.compile(r"/usb\d+(?=/|$)")
_USB_PORT_RE = re.compile(r"(?<=/)\d+-\d+(?:\.\d+)*(?::\d+\.\d+)?(?=/|$)")  # 6-3.1, 6-3.1:1.2
_UDEV_DATA_RE = re.compile(r"^(?P<run>/run/|@\{run\}/)udev/data/(?P<kind>[a-z]+\d*):\d+$")  # c189:640
# +hid:0003:046D:C54D.000B -> +hid:* (one subsystem's devices, whichever are plugged in)
_UDEV_SUBSYS_RE = re.compile(r"^(?P<run>/run/|@\{run\}/)udev/data/\+(?P<subsys>[a-z0-9_]+):[^/]+$")
_HEX_SEG_RE = re.compile(r"(?<=[/.-])[0-9a-fA-F]{32,}(?=[/.-]|$)")
_DEV_NODE_RE = re.compile(r"^(/dev/(?:[a-z]+/)*[a-z]+)\d+$")  # /dev/input/event10, /dev/dri/card1, /dev/video0
_SYS_NUMBER_RE = re.compile(r"(?<=/)([a-z_]*)\d+(?=/|$)")  # cpu/cpu5, cache/index1, nodes/1
_TASK_RE = re.compile(r"^(@\{PROC\}/@\{pid\}/task/)\d+(?=/|$)")
_NAMELESS_RE = re.compile(r"(?<=/\\#)\d+$")  # a file without a name is logged as #inode
# objects/eb/3ef788...dirtree: folders of two digits, then the rest of the hash
_STORE_RE = re.compile(r"((?:/[0-9a-f]{2})+)/[0-9a-f]{30,}((?:\.[A-Za-z0-9_-]+)*)$")
_STORE_FOLDER_RE = re.compile(r"(/(?:objects|[^/]*(?:cache|store|blobs)[^/]*))((?:/[0-9a-f]{2})+)/$")
_NO_TREE_RE = re.compile(r"@\{(?:sys|PROC|run)\}|/(?:sys|proc|run|dev|tmp)/")  # never read as a whole
_TEMP_RE = re.compile(r"^(/tmp/|/var/tmp/|@\{run\}/user/@\{uid\}/)")
_UUID_RE = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
# six characters that mkstemp put at the end of a name, or GLib (capitals and digits)
_MADE_UP_RE = re.compile(r"(?<=[^/][.-])[A-Za-z0-9]{6}(?=/|$)")
_TAIL_RE = re.compile(r"[A-Za-z0-9]+$")
# word, WORD, word12, 32bit, CamelCase and camelCase: chosen by a person, so it stays
_WORD_RE = re.compile(r"[a-z]+\d*|[A-Z]+\d*|\d+[a-z]*|(?:[A-Z][a-z]+)+\d*|[a-z]+(?:[A-Z][a-z]+)+\d*")
_LIBRARY_RE = re.compile(r"\.so(?:\.\d+)+(?:[.-][A-Za-z0-9-]+)*$")  # libz.so.1.3.1.zlib-ng
_PYTHON_RE = re.compile(r"(?<=/python3\.)\d+(?=/)|(?<=\.cpython-)\d+(?=[.-])")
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


def _made_up_tail(seg: str) -> int:
    """How many characters at the end of a temporary name were made up (0: none that show)."""
    if re.search(r"^tmp[a-z0-9_]{8}$|^\.mount_.{7,12}$", seg):  # Python, and an AppImage
        return 8 if seg.startswith("tmp") else 6
    m = re.search(r"(?<=[.-])[a-z0-9_]{8}$", seg)  # Python, with a prefix
    if m and re.search(r"\d", m.group()) and not _WORD_RE.fullmatch(m.group()):
        return 8
    m = _TAIL_RE.search(seg)
    if m is None or len(m.group()) < 4 or _WORD_RE.fullmatch(m.group()):
        return 0
    if len(m.group()) <= (10 if m.start() else 6):  # tmp.1bihKOUapz: all that follows the last separator
        return len(m.group())
    return 6 if re.search("[A-Z]", m.group()) else 8  # prefix and all in one: mkstemp has 6, Python 8


def _mask(n: int, v: frozenset[str]) -> str:
    """`n` characters that nobody knows beforehand. Python's 8 may have a _, which @{rand8} doesn't match."""
    return f"@{{rand{n}}}" if n != 8 and f"rand{n}" in v else "?" * n


def _matcher(path: str) -> re.Pattern[str] | None:
    """What a path with a made-up name matches, for the names that look like a word by chance."""
    if "@{rand" not in path and "???" not in path:
        return None
    out = re.sub(r"@\\\{rand(\d+)\\\}", r"[A-Za-z0-9]{\1}", re.escape(path))
    return re.compile(out.replace(r"\?", "[^/]"))


def _made_up(path: str, v: frozenset[str]) -> str:
    """`path` with the names a program makes up for a while replaced by their shape."""
    number = "@{int}" if "int" in v else "[0-9]*"
    path = _NAMELESS_RE.sub(lambda m: number, path)
    two = "@{hex2}" if "hex2" in v else "??"
    path = _STORE_RE.sub(lambda m: f"/{two}" * m.group(1).count("/") + "/*" + m.group(2), path)
    path = _STORE_FOLDER_RE.sub(lambda m: m.group(1) + f"/{two}" * m.group(2).count("/") + "/", path)

    if m := _TEMP_RE.match(path):
        segs = path[m.end() :].split("/")
        for i, seg in enumerate(segs[:3]):
            if u := _UUID_RE.search(seg):
                any_uuid = "@{uuid}" if "uuid" in v else re.sub("[0-9a-f]", "?", u.group())
                segs[i] = seg[: u.start()] + any_uuid + seg[u.end() :]
            elif n := _made_up_tail(seg):
                segs[i] = seg[:-n] + _mask(n, v)
            else:
                segs[i] = re.sub(r"(?<=[a-z][.-])\d{2,}$", lambda m: number, seg)  # a process, or a run
        path = m.group() + "/".join(segs)

    # mimeinfo.cache.S2MC03, sync/download-0c7QtF: written there first, then renamed
    def six(m: re.Match[str]) -> str:
        glib = m.string[m.start() - 1] == "." and m.group().isupper()  # it uses capitals and digits only
        return _mask(6, v) if glib or not _WORD_RE.fullmatch(m.group()) else m.group()

    return _MADE_UP_RE.sub(six, path)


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
            path = _SYS_NUMBER_RE.sub(lambda m: m.group(1) + ("@{int}" if "int" in v else "[0-9]*"), path)
    if (m := _UDEV_DATA_RE.match(path)) and ("int" in v or ro):
        path = f"{m.group('run')}udev/data/{m.group('kind')}:" + ("@{int}" if "int" in v else "[0-9]*")
    elif (m := _UDEV_SUBSYS_RE.match(path)) and ro and not path.endswith(":*"):
        path = f"{m.group('run')}udev/data/+{m.group('subsys')}:*"
    if (m := _DEV_NODE_RE.match(path)) and ("int" in v or ro):
        path = m.group(1) + ("@{int}" if "int" in v else "[0-9]*")
    path = _TASK_RE.sub(lambda m: m.group(1) + ("@{tid}" if "tid" in v else "[0-9]*"), path)
    if ro or fr.owner:
        path = _made_up(path, v)
    path = _HEX_SEG_RE.sub(lambda m: _hex_token(m.group(0), v, ro), path)
    if set(fr.perms) <= {"r", "m"}:  # the next update has another one
        path = _LIBRARY_RE.sub(".so.*", path)
        path = _PYTHON_RE.sub("@{int}" if "int" in v else "[0-9]*", path)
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


def _temp_folder(path: str) -> str | None:
    """The program's own folder in /tmp that `path` is in, if it is in one."""
    m = re.match(r"^((?:/var)?/tmp/[^/]+)/", path)
    return m.group(1) if m and not any(frag in path for frag in SENSITIVE_PATH_FRAGMENTS) else None


def _tree_root(path: str) -> str | None:
    """The shallowest folder above `path` that reading may fold into as a whole, or None."""
    folder = foldable_folder(path.rstrip("/"))
    if folder is None or _NO_TREE_RE.match(folder):
        return None
    while (up := foldable_folder(folder)) is not None:
        folder = up
    return folder


def _common(folders: Iterable[str]) -> str:
    """The deepest folder that all of them are in."""
    split = [f.split("/") for f in folders]
    same = [a[0] for a in zip(*split, strict=False) if len(set(a)) == 1]
    first = next((i for i, a in enumerate(zip(*split, strict=False)) if len(set(a)) > 1), len(same))
    return "/".join(same[:first])


def fold_map(rules: Collection[str]) -> dict[str, str]:
    """{rule: folder rule} for file rules that share an owner, folder and access with at least
    FOLD_AT - 1 others; rules that stay as they are aren't in the map."""
    groups: dict[tuple[bool, str, str], set[str]] = {}
    trees: dict[tuple[bool, str, str], dict[str, str]] = {}
    for rule in rules:
        fr = FileRule.parse(rule)
        if fr is None or "**" in fr.path:
            continue
        root = _temp_folder(fr.path) if fr.owner and not set(fr.perms) & set("mx") else None
        if root is None and fr.read_only:
            root = _tree_root(fr.path)
        if root is not None:
            trees.setdefault((fr.owner, root, fr.perms), {})[rule] = fr.path.rstrip("/").rpartition("/")[0]
        folder = None if fr.path.endswith("/*") else foldable_folder(fr.path)
        if folder is not None:
            groups.setdefault((fr.owner, folder, fr.perms), set()).add(rule)
    out: dict[str, str] = {}
    for (owner, folder, perms), members in groups.items():
        if len(members) >= FOLD_AT:
            target = FileRule(f"{folder}/*", perms, owner).text()
            out.update(dict.fromkeys(members, target))
    for (owner, root, perms), where in trees.items():
        temp = _temp_folder(root + "/") is not None
        folders = set(where.values())
        if len(where) < (FOLD_AT if temp else TREE_AT) or not (temp or len(folders) >= FOLD_AT):
            continue
        folder = root if temp else _common(folders)
        out.update(dict.fromkeys(where, FileRule(f"{folder}/{TREE}", perms, owner).text()))
    everything = {*rules, *out.values()}
    wider = {r for r in everything if TREE in r}
    masks = [(fr, m) for r in everything if (fr := FileRule.parse(r)) and (m := _matcher(fr.path))]

    def covered(rule: str) -> str:
        """The tree that `rule` is in, or the made-up name it is an example of; or itself."""
        fr = FileRule.parse(rule)
        if fr is None or rule in wider:
            return rule
        if (into := folded_into(rule, wider)) is not None:
            return into
        same = (mask for mask, m in masks if (mask.owner, mask.perms) == (fr.owner, fr.perms) and m.fullmatch(fr.path))
        return next((mask.text() for mask in same if mask.path != fr.path), rule)

    for rule in rules:
        into = covered(out.get(rule, rule))
        if into != rule:
            out[rule] = into
    return out


def folded_into(rule: str, existing: Container[str]) -> str | None:
    """The folder rule among `existing` that already covers `rule`, if any."""
    fr = FileRule.parse(rule)
    if fr is None or any(frag in fr.path for frag in SENSITIVE_PATH_FRAGMENTS):
        return None
    folder = foldable_folder(fr.path)
    if folder is not None and (target := FileRule(f"{folder}/*", fr.perms, fr.owner).text()) in existing:
        return target
    if not fr.read_only and _temp_folder(fr.path) is None:
        return None
    above = fr.path  # `folder/` itself, then what it is in
    while above := above.rpartition("/")[0]:
        if (target := FileRule(f"{above}/{TREE}", fr.perms, fr.owner).text()) in existing:
            return target
    return None


def _one_per_path(rules: Iterable[str]) -> dict[str, str]:
    """{rule: rule} for file rules that differ only in the access: `r`, `w` and `rw` are one `rw`."""
    paths: dict[tuple[bool, str], set[str]] = {}
    for rule in rules:
        if (fr := FileRule.parse(rule)) is not None and set(fr.perms) <= set("rwkm"):
            paths.setdefault((fr.owner, fr.path), set()).add(fr.perms)
    out: dict[str, str] = {}
    for (owner, path), perms in paths.items():
        every = "".join(ch for ch in "rwkm" if any(ch in p for p in perms))
        # writing and running the same file is something to decide on its own
        if len(perms) > 1 and not {"w", "m"} <= set(every):
            for p in perms:
                out[FileRule(path, p, owner).text()] = FileRule(path, every, owner).text()
    return out


def shape(items: list[AppArmorLogSuggestion], root: Path | None = None) -> list[AppArmorLogSuggestion]:
    """Generalise, swap in abstractions and fold one profile's suggestions, merging duplicates."""
    root = root or APPARMOR_ROOT
    variables = defined_variables(root)
    first: dict[str, str] = {}
    for it in items:
        first[it.suggested_rule] = abstraction_for(it.suggested_rule, root) or generalise(it.suggested_rule, variables)
    folded = fold_map(set(first.values()))
    where = {rule: folded.get(rule, rule) for rule in first.values()}
    together = _one_per_path(where.values())
    merged: dict[str, AppArmorLogSuggestion] = {}
    for it in items:
        member = first[it.suggested_rule]
        rule = together.get(where[member], where[member])
        cur = merged.get(rule)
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
