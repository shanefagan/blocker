"""Everything 1.x promises to keep (docs/stable.md), as data: what policy files may say, `blockerctl`'s
commands, options and JSON, the D-Bus interface, Polkit's actions and names that files refer to.

tests/data/stable.json is the record of it, and tests/test_stable.py compares. `just record-stable` adds
what is new, and refuses to take anything out."""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
RECORD = ROOT / "tests" / "data" / "stable.json"
POLKIT = ROOT / "packaging" / "com.performativenonsense.blocker.policy"


def policy_words() -> dict[str, Any]:
    from blocker import policy

    return {
        "schema": policy.SCHEMA_VERSION,
        "permissions": {k: list(v) for k, v in policy.ACCESS.items()},  # strictest first, for locks
        "old spellings": {f"{key}: {old}": new for (key, old), new in policy._VALUE_ALIASES.items()},
        "lists": sorted(policy.LIST_KEYS),
        "launcher": sorted([*policy.LAUNCHER_BOOLS, *policy.LAUNCHER_LISTS]),
        "keys": sorted(policy.TOP_KEYS),
        "preset keys": sorted(policy.PRESET_KEYS),
        "when": sorted(policy.WHEN_KEYS),
        "conditions": sorted(policy.COND_KEYS),
        "sandbox": sorted(policy.SANDBOX_MODES),
        "enforce": sorted(policy.ENFORCE_LAYERS),
        "presets": sorted(p.stem for p in (policy.DATA_DIR / "presets").glob("*.yaml")),
    }


def commands() -> dict[str, Any]:
    from blocker import cli

    parser = cli.build_parser()
    subs = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    out = {}
    for name, sub in subs.choices.items():
        options, args = {}, []
        for a in sub._actions:
            if isinstance(a, argparse._HelpAction):
                continue
            if a.option_strings:
                options.update(dict.fromkeys(a.option_strings, "flag" if a.nargs == 0 else "value"))
            else:
                args.append(f"[{a.dest}]" if a.nargs in ("?", "*") else a.dest)
        out[name] = {"options": options, "arguments": args}
    return out


def exit_codes() -> dict[str, int]:
    from blocker import exits

    return {k: v for k, v in vars(exits).items() if k.isupper()}


def dbus() -> list[str]:
    from blocker.helper import service

    own = service.INTROSPECT.split("<interface ")[1]
    out = [re.search(r'name="([^"]+)"', own)[1]]
    for kind, name, body in re.findall(r'<(method|signal) name="(\w+)"[^>]*?(?:/>|>(.*?)</\1>)', own, re.S):
        args = [
            f"{d or 'out'} {n}: {t}"
            for n, t, d in re.findall(r'<arg name="(\w+)" type="(\w+)"(?: direction="(\w+)")?', body)
        ]
        out.append(f"{kind} {name}({', '.join(args)})")
    out += [f"property {n}: {t}" for n, t in re.findall(r'<property name="(\w+)" type="(\w+)"', own)]
    return out


def polkit() -> list[str]:
    return re.findall(r'<action id="([^"]+)"', POLKIT.read_text())


def settings() -> list[str]:
    from blocker import preferences

    return [p.key for p in preferences.PREFERENCES]


def shape(value: Any, at: str = "", names: tuple[str, ...] = ()) -> dict[str, str]:
    """{"items[].change": "text"} for parsed JSON. Objects keyed by data (apps, days, programs), whose
    paths are in `names`, count as {} of whatever they hold."""
    if isinstance(value, dict):
        if at in names:
            out = {at: "by name"}
            return merged(out, *(shape(v, f"{at}{{}}", names) for v in value.values()))
        out = {at: "object"} if at else {}
        for k, v in value.items():
            out |= shape(v, f"{at}.{k}" if at else k, names)
        return out
    if isinstance(value, list):
        return merged({at: "list"} if at else {}, *(shape(v, f"{at}[]", names) for v in value))
    kinds = {bool: "yes or no", int: "number", float: "number", str: "text", type(None): "nothing"}
    return {at: kinds[type(value)]}


def merged(*shapes: dict[str, str]) -> dict[str, str]:
    """A field seen as text and as nothing is "text or nothing"."""
    out: dict[str, set[str]] = {}
    for s in shapes:
        for k, v in s.items():
            out.setdefault(k, set()).update(v.replace("yes or no", "yes/no").split(" or "))
    text = {k: " or ".join(sorted(v, key=lambda x: (x == "nothing", x))) for k, v in sorted(out.items())}
    return {k: v.replace("yes/no", "yes or no") for k, v in text.items()}


def without_json() -> dict[str, Any]:
    return {
        "policy files": policy_words(),
        "commands": commands(),
        "exit status": exit_codes(),
        "D-Bus": dbus(),
        "Polkit": polkit(),
        "settings": settings(),
    }


def missing(old: Any, new: Any, at: str = "") -> list[str]:
    """What `old` promises and `new` doesn't keep."""
    if isinstance(old, dict):
        if not isinstance(new, dict):
            return [at]
        return [x for k, v in old.items() for x in (missing(v, new[k], f"{at} › {k}") if k in new else [f"{at} › {k}"])]
    if isinstance(old, list):
        kept = [x for x in new if x in old] if isinstance(new, list) else []
        return [] if kept == old else [f"{at}: {[x for x in old if x not in kept] or 'another order'}"]
    return [] if old == new else [f"{at}: {old} is now {new}"]
