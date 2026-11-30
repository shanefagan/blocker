"""Unprivileged UFW configuration, rule tuple, and application preset backend."""

from __future__ import annotations

import configparser
import contextlib
import shutil
import subprocess
import urllib.parse
from pathlib import Path

from blocker.models import UfwAppPreset, UfwRule, UfwState

UFW_ETC = Path("/etc/ufw")
UFW_CONF = UFW_ETC / "ufw.conf"
UFW_DEFAULT = Path("/etc/default/ufw")
UFW_USER_RULES = UFW_ETC / "user.rules"
UFW_USER6_RULES = UFW_ETC / "user6.rules"
UFW_APPS_DIR = UFW_ETC / "applications.d"


def _decode_hex_comment(raw: str) -> str:
    if not raw.startswith("comment="):
        return ""
    hex_part = raw[len("comment=") :].strip()
    try:
        return bytes.fromhex(hex_part).decode("utf-8", errors="replace")
    except ValueError:
        return hex_part


def parse_tuple_line(line: str, index: int, ipv6: bool) -> UfwRule | None:
    """Parse a UFW '### tuple ### ...' line from /etc/ufw/user.rules or user6.rules."""
    prefix = "### tuple ###"
    if not line.startswith(prefix):
        return None
    body = line[len(prefix) :].strip()
    tokens = body.split()
    if len(tokens) < 6:
        return None

    action = tokens[0]
    protocol = tokens[1]
    dst_port = tokens[2]
    dst_addr = tokens[3]
    src_port = tokens[4]
    src_addr = tokens[5]
    rest = tokens[6:]

    comment = ""
    if rest and rest[-1].startswith("comment="):
        comment = _decode_hex_comment(rest.pop())

    direction = "in"
    interface = ""
    app_name = ""

    if rest:
        dir_tok = rest[-1]
        if "_" in dir_tok and dir_tok.split("_", 1)[0] in ("in", "out"):
            direction, interface = dir_tok.split("_", 1)
            rest = rest[:-1]
        elif dir_tok in ("in", "out"):
            direction = dir_tok
            rest = rest[:-1]

        app_tokens = [t for t in rest if t != "-"]
        if app_tokens:
            app_name = urllib.parse.unquote(app_tokens[0])

    return UfwRule(
        index=index,
        ipv6=ipv6,
        action=action,
        direction=direction,
        protocol=protocol,
        dst_port=dst_port,
        dst_addr=dst_addr,
        src_port=src_port,
        src_addr=src_addr,
        app_name=app_name,
        interface=interface,
        comment=comment,
        raw_tuple=body,
    )


def parse_rules_file(path: Path, ipv6: bool, start_index: int = 1) -> list[UfwRule]:
    rules: list[UfwRule] = []
    if not path.exists():
        return rules
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return rules

    idx = start_index
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("### tuple ###"):
            rule = parse_tuple_line(stripped, index=idx, ipv6=ipv6)
            if rule is not None:
                rules.append(rule)
                idx += 1
    return rules


def load_app_presets(apps_dir: Path = UFW_APPS_DIR) -> list[UfwAppPreset]:
    presets: list[UfwAppPreset] = []
    if not apps_dir.exists():
        return presets

    for entry in sorted(apps_dir.iterdir(), key=lambda p: p.name.lower()):
        if entry.is_dir() or entry.name.startswith("."):
            continue
        cp = configparser.ConfigParser(interpolation=None)
        try:
            cp.read(entry, encoding="utf-8")
        except (OSError, configparser.Error):
            continue
        for section in cp.sections():
            presets.append(
                UfwAppPreset(
                    name=section,
                    title=cp.get(section, "title", fallback=section).strip(),
                    description=cp.get(section, "description", fallback="").strip(),
                    ports=cp.get(section, "ports", fallback="").strip(),
                    source_file=entry.name,
                )
            )
    return presets


def _parse_kv_file(path: Path) -> dict[str, str]:
    kv: dict[str, str] = {}
    if not path.exists():
        return kv
    with contextlib.suppress(OSError):
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            kv[k.strip()] = v.strip().strip('"').strip("'")
    return kv


def is_ufw_service_active() -> bool:
    if not shutil.which("systemctl"):
        return False
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        res = subprocess.run(
            ["systemctl", "is-active", "ufw"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return res.stdout.strip() == "active"
    return False


def load_ufw_state() -> UfwState:
    conf = _parse_kv_file(UFW_CONF)
    defaults = _parse_kv_file(UFW_DEFAULT)

    v4_rules = parse_rules_file(UFW_USER_RULES, ipv6=False, start_index=1)
    v6_rules = parse_rules_file(UFW_USER6_RULES, ipv6=True, start_index=len(v4_rules) + 1)

    return UfwState(
        enabled_in_conf=conf.get("ENABLED", "no").lower() == "yes",
        service_active=is_ufw_service_active(),
        ipv6_enabled=defaults.get("IPV6", "yes").lower() == "yes",
        log_level=conf.get("LOGLEVEL", "low"),
        default_input=defaults.get("DEFAULT_INPUT_POLICY", "DROP"),
        default_output=defaults.get("DEFAULT_OUTPUT_POLICY", "ACCEPT"),
        default_forward=defaults.get("DEFAULT_FORWARD_POLICY", "DROP"),
        rules=v4_rules + v6_rules,
        app_presets=load_app_presets(),
    )


def build_ufw_delete_argv(rule: UfwRule) -> list[str]:
    """Construct 'ufw --force delete ...' argv matching a parsed UfwRule."""
    is_route = rule.action.startswith("route:")
    act = rule.action.split(":", 1)[1] if is_route else rule.action

    argv: list[str] = ["ufw", "--force", "delete"]
    if is_route:
        argv.append("route")
    argv.append(act)

    if rule.interface:
        argv.extend([rule.direction, "on", rule.interface])
    else:
        argv.append(rule.direction)

    if rule.app_name:
        argv.extend(["from", rule.src_addr, "to", rule.dst_addr, "app", rule.app_name])
        return argv

    argv.extend(["from", rule.src_addr])
    if rule.src_port != "any":
        argv.extend(["port", rule.src_port])

    argv.extend(["to", rule.dst_addr])
    if rule.dst_port != "any":
        argv.extend(["port", rule.dst_port])

    if rule.protocol != "any":
        argv.extend(["proto", rule.protocol])

    return argv


def build_ufw_add_argv(
    action: str,
    direction: str,
    protocol: str = "any",
    port: str = "",
    peer_addr: str = "any",
    interface: str = "",
    app_preset: str = "",
    comment: str = "",
) -> list[str]:
    """Construct 'ufw <allow|deny|reject|limit> ...' argv for adding a firewall rule."""
    argv: list[str] = ["ufw", action]
    if interface.strip():
        argv.extend([direction, "on", interface.strip()])
    else:
        argv.append(direction)

    peer = peer_addr.strip() or "any"
    if app_preset.strip():
        if direction == "in":
            argv.extend(["from", peer, "to", "any", "app", app_preset.strip()])
        else:
            argv.extend(["from", "any", "to", peer, "app", app_preset.strip()])
    else:
        if direction == "in":
            argv.extend(["from", peer, "to", "any"])
        else:
            argv.extend(["from", "any", "to", peer])

        if port.strip() and port.strip() != "any":
            argv.extend(["port", port.strip()])
        if protocol and protocol != "any":
            argv.extend(["proto", protocol])

    if comment.strip():
        argv.extend(["comment", comment.strip()])
    return argv
