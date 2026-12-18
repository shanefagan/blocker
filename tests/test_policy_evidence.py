"""Log-tuner escaping and "blocked as intended" detection for Blocker's own deny rules."""

from __future__ import annotations

from pathlib import Path

from blocker.backends.apparmor import aa_glob_to_regex, managed_deny_matches
from blocker.backends.log_tuner import escape_apparmor_literal, parse_audit_kv, suggest_rule_from_kv
from blocker.models import AppArmorManagedOverrides


def test_logged_filenames_cannot_become_globs(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    for evil in ("*", "{,**}", "a[bc]", "x?y", "@{HOME}", 'q"uote'):
        _, rule, _ = suggest_rule_from_kv(
            {"operation": "open", "name": f"{tmp_path}/Downloads/{evil}", "denied_mask": "r", "fsuid": "1", "ouid": "1"}
        )
        literal = rule.split("@{HOME}/Downloads/", 1)[1].rsplit(" ", 1)[0].strip('"')
        assert all(ch == "\\" or literal[i - 1] == "\\" for i, ch in enumerate(literal) if ch in '*?[]{}@"'), rule
    assert escape_apparmor_literal("a*b") == "a\\*b"


def test_hex_encoded_audit_names_are_decoded() -> None:
    kv = parse_audit_kv('apparmor="DENIED" operation="open" name=2F746D702F6120622A profile="x"')
    assert kv["name"] == "/tmp/a b*"
    assert kv["profile"] == "x"


def test_glob_translation() -> None:
    assert aa_glob_to_regex("/home/u/.ssh/{,**}").match("/home/u/.ssh/")
    assert aa_glob_to_regex("/home/u/.ssh/{,**}").match("/home/u/.ssh/id_ed25519")
    assert not aa_glob_to_regex("/dev/video*").match("/dev/video0/x")
    assert aa_glob_to_regex("/tmp/a\\*b").match("/tmp/a*b")
    assert not aa_glob_to_regex("/tmp/a\\*b").match("/tmp/aXb")


def test_own_deny_rules_count_as_blocked_as_intended(tmp_path) -> None:
    home = str(tmp_path)
    ov = AppArmorManagedOverrides(
        deny_network_ipv4=True, deny_ssh_gpg=True, deny_camera=True, xdg_access={"Documents": "deny"}
    )
    assert managed_deny_matches(ov, {"operation": "create", "family": "inet", "sock_type": "stream"}, home)
    assert not managed_deny_matches(ov, {"operation": "create", "family": "inet6", "sock_type": "stream"}, home)
    assert managed_deny_matches(ov, {"operation": "open", "name": f"{home}/.ssh/id_ed25519"}, home)
    assert managed_deny_matches(ov, {"operation": "open", "name": "/dev/video0"}, home)
    assert managed_deny_matches(ov, {"operation": "open", "name": f"{home}/Documents/tax.pdf"}, home)
    # An access no Blocker rule mentions is a real (implicit) denial
    assert not managed_deny_matches(ov, {"operation": "open", "name": "/usr/share/app/data.bin"}, home)
    x11 = AppArmorManagedOverrides(deny_x11=True)
    assert managed_deny_matches(x11, {"operation": "connect", "peer_addr": "@/tmp/.X11-unix/X0"}, home)
