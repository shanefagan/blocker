"""What runs as root gets nonsense: every bad plan is refused with a reason, before anything changes."""

from __future__ import annotations

import contextlib
import itertools
import json
import random

import pytest

from blocker.helper import authz, filewatch, service
from blocker.helper import privileged_apply as pa
from blocker.helper import selinux_module as sm

JUNK = (
    None,
    True,
    0,
    -1,
    1.5,
    "",
    "x",
    "\0",
    "\n",
    "../../etc/passwd",
    "/etc/shadow",
    [],
    ["x"],
    [1],
    {},
    {"a": []},
    "é" * 300,
)
FIELDS = ("target_path", "new_content", "argv", "enabled", "description")


@pytest.fixture(autouse=True)
def tree(tmp_path, monkeypatch):
    root = tmp_path / "apparmor.d"
    for d in ("local", "disable", "force-complain", "abstractions"):
        (root / d).mkdir(parents=True)
    (root / "foo").write_text("profile foo {}")
    monkeypatch.setattr(pa, "APPARMOR_ROOT", root)
    monkeypatch.setattr(pa, "DISABLE_DIR", root / "disable")
    monkeypatch.setattr(pa, "FORCE_COMPLAIN_DIR", root / "force-complain")
    monkeypatch.setattr(pa, "STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(pa, "_run_checked", lambda argv, **kw: pytest.fail(f"ran {argv}"))
    monkeypatch.setattr(pa, "journal_log", lambda *a, **k: None)
    monkeypatch.setattr(sm, "STORE", tmp_path / "selinux")
    return root


def _good(root) -> dict[str, dict]:
    foo = str(root / "foo")
    return {
        "write_file": {"target_path": foo, "new_content": "profile foo {}"},
        "delete_file": {"target_path": foo},
        "set_disable_symlink": {"target_path": foo, "enabled": True},
        "set_force_complain_symlink": {"target_path": foo, "enabled": False},
        "reload_apparmor": {"target_path": foo},
        "unload_apparmor": {"target_path": foo},
        "ufw_cmd": {"argv": ["ufw", "deny", "22"]},
        "firewalld_cmd": {"argv": ["firewall-cmd", "--permanent", "--zone=home", "--add-port=80/tcp"]},
        "audit_log_group": {"argv": ["root"]},
        "audit_retention": {"argv": ["8", "5"]},
        "service_cmd": {"argv": ["systemctl", "restart", "ufw"]},
        "network_monitor": {"enabled": True},
        "selinux_confine": {"target_path": "/usr/bin/env", "argv": ["enforce", "network"]},
        "pacman_install": {"argv": ["pacman", "-S", "apparmor.d"]},
    }


def test_the_good_ones_are_good(tree):
    good = _good(tree)
    assert set(good) == set(pa._HANDLERS)  # a new kind of change needs its line here
    for kind, act in good.items():
        if kind != "selinux_confine":  # (env runs other programs, so that one is refused)
            pa.validate_action({"kind": kind, **act})


def test_one_wrong_field_is_refused_or_harmless(tree):
    """Each field of each change replaced by each kind of junk: a ValueError, or a change that is still
    inside what this kind may touch."""
    for kind, act in _good(tree).items():
        for field, junk in itertools.product(FIELDS, JUNK):
            bad = {"kind": kind, **act, field: junk}
            try:
                pa.validate_action(bad)
                authz.needed([bad])
                authz.describe([bad])
            except ValueError:
                continue
            if "target_path" in act and kind != "selinux_confine":
                assert str(bad["target_path"]).startswith(str(tree))
            if "argv" in act:
                assert bad["argv"][0] == act["argv"][0]


def test_random_plans_never_get_past_the_checks(tree):
    dice = random.Random(1)  # noqa: S311 - the same plans every time
    kinds = [*pa._HANDLERS, "rollback_transaction", "", None, 7]
    before = sorted(p for p in tree.rglob("*"))
    for _ in range(3000):
        act = {"kind": dice.choice(kinds)} | {f: dice.choice(JUNK) for f in dice.sample(FIELDS, dice.randrange(6))}
        for check in (pa.validate_action, lambda a: authz.needed([a])):
            with contextlib.suppress(ValueError):
                check(act)
        for raw in (json.dumps({"actions": [act]}), json.dumps(act), json.dumps([act]), json.dumps(act)[:-3]):
            try:
                service._needed(service.parse_plan(raw))
            except service.CallError as exc:
                assert str(exc)
    assert sorted(p for p in tree.rglob("*")) == before


@pytest.mark.parametrize(
    "path", ["foo", "/etc/apparmor.d/../passwd", "/etc/passwd", "~/x", "", "/etc/apparmor.d/", "/"]
)
def test_paths_outside_are_refused(path, monkeypatch, tree):
    monkeypatch.setattr(pa, "APPARMOR_ROOT", pa.Path("/etc/apparmor.d"))
    with pytest.raises(ValueError, match=r"path|Path|filename|protected"):
        pa.validate_action({"kind": "write_file", "target_path": path, "new_content": ""})


def test_a_final_newline_doesnt_slip_through(tmp_path):
    for bad in ("20261223T010101-0123abcd\n",):
        with pytest.raises(ValueError, match="Invalid"):
            pa.Transaction.load(bad, tmp_path)
    assert not pa.FIREWALLD_ZONE_RE.match("home\n") and not sm._PATH_RE.match("/usr/bin/x\n")
    assert not sm.NAME_RE.match("blocker_x_01234567\n")


def test_a_surprise_halfway_puts_everything_back(tree, tmp_path, monkeypatch):
    """Not only the errors somebody thought of: whatever goes wrong, the first change is undone."""
    monkeypatch.setitem(pa._HANDLERS, "delete_file", lambda act: {}["nope"])
    monkeypatch.setattr(pa, "compile_check", lambda actions: None)
    monkeypatch.setattr(pa, "_reload_profiles", lambda paths: [])
    plan = [
        {"kind": "write_file", "target_path": str(tree / "foo"), "new_content": "changed"},
        {"kind": "delete_file", "target_path": str(tree / "foo")},
    ]
    out = pa.apply_plan(plan, "1000", tmp_path / "tx")
    assert not out["ok"] and out["rolled_back"] and (tree / "foo").read_text() == "profile foo {}"


def test_a_kernel_that_refuses_is_asked_once(monkeypatch):
    tries = []
    watch = filewatch.FileWatch(None)
    monkeypatch.setattr(watch, "_attach", lambda: tries.append(1) or (_ for _ in ()).throw(StopIteration()))
    for _ in range(3):
        with pytest.raises(RuntimeError, match="StopIteration"):
            watch.watch(1, 1000)
    assert tries == [1]
