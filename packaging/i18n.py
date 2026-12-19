#!/usr/bin/env python3
"""Translation catalogues for Blocker, with the standard library only (no gettext tools needed).

    python packaging/i18n.py pot   # po/blocker.pot from every tr(), trn() and N_() in blocker/
    python packaging/i18n.py mo    # po/<lang>.po -> blocker/locale/<lang>/LC_MESSAGES/blocker.mo

Translators copy po/blocker.pot to po/<lang>.po (or update theirs with msgmerge) and fill in
msgstr lines. The compiled .mo files are committed next to the .po files, so the wheel and every
distribution package carry them without a build step.
"""

from __future__ import annotations

import ast
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PO_DIR = ROOT / "po"
LOCALE_DIR = ROOT / "blocker" / "locale"
DOMAIN = "blocker"
KEYWORDS = {"tr": 1, "N_": 1, "trn": 2}  # function name -> number of message arguments


def extract(paths: list[Path]) -> dict[tuple[str, str | None], list[str]]:
    """{(msgid, msgid_plural): ["file:line", ...]} for every marked string."""
    found: dict[tuple[str, str | None], list[str]] = {}
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in KEYWORDS):
                continue
            n = KEYWORDS[node.func.id]
            args = node.args[:n]
            if len(args) < n or not all(isinstance(a, ast.Constant) and isinstance(a.value, str) for a in args):
                continue
            key = (args[0].value, args[1].value if n == 2 else None)
            found.setdefault(key, []).append(f"{path.relative_to(ROOT)}:{node.lineno}")
    return found


def _po_str(s: str) -> str:
    esc = s.replace("\\", "\\\\").replace('"', '\\"').replace("\t", "\\t")
    lines = esc.split("\n")
    if len(lines) == 1:
        return f'"{esc}"'
    parts = [f'"{ln}\\n"' for ln in lines[:-1]] + ([f'"{lines[-1]}"'] if lines[-1] else [])
    return '""\n' + "\n".join(parts)


def write_pot(out: Path) -> int:
    msgs = extract(sorted((ROOT / "blocker").rglob("*.py")))
    head = (
        "# Blocker translation template.\n"
        "# Copy to po/<language>.po (for example po/de.po) and fill in the msgstr lines.\n"
        'msgid ""\nmsgstr ""\n'
        '"Project-Id-Version: blocker\\n"\n'
        f'"POT-Creation-Date: {time.strftime("%Y-%m-%d %H:%M%z")}\\n"\n'
        '"MIME-Version: 1.0\\n"\n"Content-Type: text/plain; charset=UTF-8\\n"\n'
        '"Content-Transfer-Encoding: 8bit\\n"\n"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n'
    )
    blocks = [head]

    def first_ref(item: tuple) -> tuple[str, int]:
        file, _, line = item[1][0].rpartition(":")
        return file, int(line)

    for (msgid, plural), refs in sorted(msgs.items(), key=first_ref):
        flag = "#, python-brace-format\n" if "{" in msgid else ""
        lines = "".join(f"#: {r}\n" for r in refs) + flag + f"msgid {_po_str(msgid)}\n"
        if plural is None:
            lines += 'msgstr ""\n'
        else:
            lines += f'msgid_plural {_po_str(plural)}\nmsgstr[0] ""\nmsgstr[1] ""\n'
        blocks.append(lines)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(blocks), encoding="utf-8")
    return len(msgs)


def parse_po(text: str) -> dict[str, str]:
    """msgid -> msgstr (plural forms joined with NUL, as .mo files store them); fuzzy entries skipped."""
    catalogue: dict[str, str] = {}
    entry: dict[str, list[str]] = {}
    current: list[str] | None = None
    fuzzy = False

    def flush() -> None:
        nonlocal entry, fuzzy
        if "msgid" in entry and not fuzzy:
            msgid = "".join(entry["msgid"])
            if "msgid_plural" in entry:
                msgid += "\0" + "".join(entry["msgid_plural"])
                forms = [("".join(v), k) for k, v in sorted(entry.items()) if k.startswith("msgstr[")]
                msgstr = "\0".join(f for f, _ in forms)
                complete = all(f for f, _ in forms)
            else:
                msgstr = "".join(entry.get("msgstr", []))
                complete = bool(msgstr)
            if complete or not msgid:
                catalogue[msgid] = msgstr
        entry, fuzzy = {}, False

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            flush()
            current = None
        elif line.startswith("#,") and "fuzzy" in line:
            fuzzy = True
        elif line.startswith("#"):
            continue
        elif line.startswith('"'):
            if current is not None:
                current.append(ast.literal_eval(line))
        else:
            key, _, rest = line.partition(" ")
            if key == "msgid" and "msgid" in entry:
                flush()
            current = entry.setdefault(key, [])
            current.append(ast.literal_eval(rest))
    flush()
    return catalogue


def write_mo(catalogue: dict[str, str], out: Path) -> None:
    """GNU .mo format, as gettext reads it (same layout as CPython's Tools/i18n/msgfmt.py)."""
    keys = sorted(catalogue)
    ids = strs = b""
    offsets = []
    for k in keys:
        kb, vb = k.encode("utf-8"), catalogue[k].encode("utf-8")
        offsets.append((len(ids), len(kb), len(strs), len(vb)))
        ids += kb + b"\0"
        strs += vb + b"\0"
    n = len(keys)
    keystart = 7 * 4 + 16 * n
    valuestart = keystart + len(ids)
    koffsets: list[int] = []
    voffsets: list[int] = []
    for o1, l1, o2, l2 in offsets:
        koffsets += [l1, o1 + keystart]
        voffsets += [l2, o2 + valuestart]
    header = struct.pack("Iiiiiii", 0x950412DE, 0, n, 7 * 4, 7 * 4 + n * 8, 0, 0)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(
        header + struct.pack(f"{len(koffsets)}i", *koffsets) + struct.pack(f"{len(voffsets)}i", *voffsets) + ids + strs
    )


def compile_all(po_dir: Path = PO_DIR, locale_dir: Path = LOCALE_DIR) -> list[Path]:
    written = []
    for po in sorted(po_dir.glob("*.po")):
        out = locale_dir / po.stem / "LC_MESSAGES" / f"{DOMAIN}.mo"
        write_mo(parse_po(po.read_text(encoding="utf-8")), out)
        written.append(out)
    return written


def main(argv: list[str]) -> int:
    if argv[:1] == ["pot"]:
        print(f"{write_pot(PO_DIR / f'{DOMAIN}.pot')} messages -> po/{DOMAIN}.pot")
        return 0
    if argv[:1] == ["mo"]:
        for out in compile_all():
            print(out.relative_to(ROOT))
        return 0
    sys.stderr.write(__doc__ or "")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
