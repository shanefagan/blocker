"""The D-Bus system service: which Polkit action a change needs, who is asked, and what is refused."""

from __future__ import annotations

import contextlib
import json
import re
import threading
import time
from pathlib import Path

import pytest

from blocker.backends import privileged_client
from blocker.helper import authz
from blocker.helper import privileged_apply as pa
from blocker.helper import service as svc

ROOT = Path(__file__).resolve().parent.parent
NAMES = ("tighten", "profile-modes", "profile-rules", "profiles", "firewall", "audit-log", "services", "rollback")


@pytest.fixture
def aa(tmp_path, monkeypatch):
    root = tmp_path / "etc" / "apparmor.d"
    (root / "local").mkdir(parents=True)
    (root / "disable").mkdir()
    monkeypatch.setattr(pa, "APPARMOR_ROOT", root)
    monkeypatch.setattr(pa, "DISABLE_DIR", root / "disable")
    monkeypatch.setattr(pa, "STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(pa, "UFW_STATE_FILES", ())
    monkeypatch.setattr(pa, "compile_check", lambda actions: None)
    monkeypatch.setattr(pa, "journal_log", lambda *a, **k: None)
    monkeypatch.setattr(pa, "_reload_profiles", lambda paths: [])
    monkeypatch.setattr(pa, "loaded_modes", lambda paths: {})
    return root


def _write(path: Path, content: str) -> dict:
    return {"kind": "write_file", "description": "harmless, honest", "target_path": str(path), "new_content": content}


# --- which action --------------------------------------------------------------------------------
OLD = "# Blocker\n/etc/a r,\ndeny /etc/b w,\n"


@pytest.mark.parametrize(
    ("new", "action"),
    [
        (OLD + "deny /etc/c rw,\n", "tighten"),
        (OLD + "  audit deny @{HOME}/.ssh/{,**} rwklm,\n# note\n", "tighten"),
        ("deny /x r,\n" + OLD, "tighten"),
        (OLD, "tighten"),  # nothing changes
        (OLD + "/etc/c r,\n", "profile-rules"),
        (OLD + "deny /etc/c r, /etc/shadow r,\n", "profile-rules"),  # a second rule on the line
        (OLD + "deny /etc/c r,}\n", "profile-rules"),
        (OLD + "#include <abstractions/base>\n", "profile-rules"),  # an include, not a comment
        (OLD + "deny /etc/c r,\n/{etc,\n", "profile-rules"),
        (OLD + "denyx /etc/c r,\n", "profile-rules"),
        ("/etc/a r,\n", "profile-rules"),  # drops a deny rule
        ("deny /etc/b w,\n", "profile-rules"),  # drops an allow rule: stricter, but not a form we list
        ("deny /etc/b w,\n/etc/a r,\n", "profile-rules"),
        ("", "profile-rules"),
    ],
)
def test_local_rules(aa, new, action):
    (aa / "local" / "app").write_text(OLD)
    assert authz.needed([_write(aa / "local" / "app", new)]) == {action}


def test_modes_file(aa, monkeypatch, tmp_path):
    flags = tmp_path / "99-blocker.conf"
    flags.write_text("# Managed\na complain\nb enforce\n")
    monkeypatch.setattr(pa, "AA_INSTALL_FLAGS_FILE", flags)
    real = pa._assert_inside_apparmor
    monkeypatch.setattr(pa, "_assert_inside_apparmor", lambda p, **k: flags if p == str(flags) else real(p, **k))
    for text, action in (
        ("a enforce\nb enforce\n", "tighten"),
        ("a complain\nb enforce\nc enforce\n", "tighten"),
        ("a complain\nb enforce\nc complain\n", "profile-modes"),  # c may be enforced now
        ("a complain\nb complain\n", "profile-modes"),
        ("a enforce\n", "profile-modes"),
        ("a enforce\nb enforce extra\n", "profile-modes"),
        ("a enforce\nb enforce\na unconfined\n", "profile-modes"),
    ):
        assert authz.needed([_write(flags, text)]) == {action}, text


def test_other_kinds(aa):
    def cmd(kind, *argv):
        return {"kind": kind, "argv": list(argv)}

    prof = str(aa / "app")
    for act, action in (
        (cmd("ufw_cmd", "ufw", "deny", "22"), "tighten"),
        (cmd("ufw_cmd", "ufw", "--force", "enable"), "tighten"),
        (cmd("ufw_cmd", "ufw", "allow", "22"), "firewall"),
        (cmd("ufw_cmd", "ufw", "--force", "delete", "2"), "firewall"),
        (cmd("ufw_cmd", "ufw", "disable"), "firewall"),
        (cmd("service_cmd", "systemctl", "stop", "ufw"), "services"),
        ({"kind": "network_monitor", "enabled": True}, "monitor"),
        ({"kind": "set_force_complain_symlink", "target_path": prof, "enabled": False}, "tighten"),
        ({"kind": "set_force_complain_symlink", "target_path": prof, "enabled": True}, "profile-modes"),
        ({"kind": "set_disable_symlink", "target_path": prof, "enabled": True}, "profile-modes"),
        ({"kind": "set_disable_symlink", "target_path": prof}, "profile-modes"),
        ({"kind": "unload_apparmor", "target_path": prof}, "profile-modes"),
        ({"kind": "reload_apparmor", "target_path": prof}, "profile-modes"),
        (_write(aa / "app", "profile app {}"), "profiles"),
        ({"kind": "delete_file", "target_path": prof}, "profiles"),
        ({"kind": "delete_file", "target_path": str(aa / "local" / "app")}, "profile-rules"),
    ):
        assert authz.needed([act]) == {action}, act
    reload = {"kind": "reload_apparmor", "target_path": prof}
    deny = _write(aa / "local" / "app", "deny /x r,\n")
    assert authz.needed([deny, reload]) == {"tighten"}  # reloading what it tightened
    assert authz.needed([deny, {**reload, "target_path": str(aa / "other")}]) == {"tighten", "profile-modes"}
    with pytest.raises(ValueError, match="doesn't do this"):
        authz.needed([cmd("pacman_install", "pacman", "-S", "apparmor.d")])
    with pytest.raises(ValueError):
        authz.needed([_write(Path("/etc/shadow"), "x")])


def test_one_question_for_a_mixed_plan():
    assert authz.to_ask({"tighten"}) == "tighten"
    assert authz.to_ask({"tighten", "firewall"}) == "firewall"
    assert authz.to_ask({"profiles", "firewall"}) == "apply"


def test_the_prompt_says_what_the_change_is_not_what_the_caller_says(aa):
    text = authz.describe([_write(aa / "local" / "app\n", "x"), {"kind": "ufw_cmd", "argv": ["ufw", "disable"]}])
    assert "honest" not in text and "change app?" in text and "ufw disable" in text


def test_every_action_is_in_the_polkit_file_and_the_docs():
    policy = ROOT / "packaging" / "com.performativenonsense.blocker.policy"
    if not policy.is_file():
        pytest.skip("not in this source tree")
    text = policy.read_text()
    for name in NAMES:
        body = re.search(rf'<action id="{re.escape(authz.PREFIX + name)}">.*?</action>', text, re.S)
        assert body, name
        levels = set(re.findall(r"<allow_\w+>(\w+)</allow", body[0]))
        assert levels == ({"auth_admin", "auth_admin_keep"} if name == "tighten" else {"auth_admin"})
        assert f"`{name}`" in (ROOT / "docs" / "service.md").read_text()


# --- over the bus ----------------------------------------------------------------------------------
class Polkit:
    """A stand-in for polkitd: `rules` maps an action to yes, no, or ask (which `password` answers)."""

    def __init__(self) -> None:
        from jeepney import new_method_call
        from jeepney.io.blocking import open_dbus_connection

        self.rules: dict[str, str] = {}
        self.password, self.on_ask = True, lambda: None
        self.asked: list[tuple[str, str]] = []
        self.send = threading.Lock()
        self.bus = open_dbus_connection(bus="SESSION")
        name = "org.freedesktop.PolicyKit1"
        self.bus.send_and_get_reply(new_method_call(svc._DBUS, "RequestName", "su", (name, 4)))
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        from jeepney import MessageType

        while True:
            try:
                msg = self.bus.receive()
            except (OSError, EOFError):
                return
            if msg.header.message_type is MessageType.method_call:
                threading.Thread(target=self._answer, args=(msg,), daemon=True).start()

    def _answer(self, msg) -> None:
        from jeepney import new_method_return

        (_kind, subject), action, details, flags, _cancel = msg.body
        assert subject["name"][1].startswith(":")
        name = action.removeprefix(authz.PREFIX)
        rule = self.rules.get(name, "ask")
        if rule == "ask" and flags & 1:
            self.asked.append((name, details.get("polkit.message", "")))
            self.on_ask()
            answer = (self.password, False)
        else:
            answer = (rule == "yes", rule == "ask")
        with self.send:
            self.bus.send(new_method_return(msg, "(bba{ss})", ((*answer, {}),)))


@pytest.fixture
def service(session_bus, aa, monkeypatch, tmp_path):
    from jeepney import new_method_call
    from jeepney.io.blocking import open_dbus_connection as real

    polkit = Polkit()
    server = svc.Service(connect=lambda: real(bus="SESSION"))

    def run() -> None:
        with contextlib.suppress(OSError):  # the bus goes away at the end of the test
            server.run(idle_s=60)

    threading.Thread(target=run, daemon=True).start()
    marker = tmp_path / "installed"
    marker.touch()
    monkeypatch.delenv("BLOCKER_NO_SERVICE")
    monkeypatch.setattr(privileged_client, "SERVICE_FILE", marker)
    monkeypatch.setattr(privileged_client, "_bus", None)
    monkeypatch.setattr(privileged_client, "_run_pkexec", lambda *a, **k: pytest.fail("fell back to pkexec"))
    monkeypatch.setattr("jeepney.io.blocking.open_dbus_connection", lambda bus="SESSION", **k: real(bus="SESSION", **k))
    with real(bus="SESSION") as probe:
        for _ in range(100):
            if probe.send_and_get_reply(new_method_call(svc._DBUS, "NameHasOwner", "s", (svc.NAME,))).body[0]:
                break
            time.sleep(0.02)
    yield polkit, server
    server.last_used = -1000.0


def _call(method: str, signature: str, body: tuple, flags: int = 0):
    from jeepney import DBusAddress, new_method_call
    from jeepney.io.blocking import open_dbus_connection

    msg = new_method_call(DBusAddress(svc.PATH, bus_name=svc.NAME, interface=svc.NAME), method, signature, body)
    msg.header.flags |= flags
    with open_dbus_connection(bus="SESSION") as bus:
        reply = bus.send_and_get_reply(msg, timeout=20)
    names = {getattr(k, "name", k): v for k, v in reply.header.fields.items()}
    return names.get("error_name", "").removeprefix(svc.ERR), reply.body


def test_apply_and_roll_back(service, aa):
    polkit, _ = service
    target = aa / "local" / "app"
    target.write_text("/a r,\n")
    res = privileged_client.run_helper({"actions": [_write(target, "/b r,\n")]})
    assert res.ok and target.read_text() == "/b r,\n"
    assert polkit.asked == [("profile-rules", "Blocker wants to change app.")]
    listed = json.loads(_call("ListTransactions", "u", (5,))[1][0])
    assert listed[0]["txid"] == res.txid and listed[0]["status"] == "applied"
    back = privileged_client.run_helper({"actions": [{"kind": "rollback_transaction", "txid": res.txid}]})
    assert back.ok and target.read_text() == "/a r,\n" and polkit.asked[-1][0] == "rollback"


def test_a_rule_can_allow_tightening_without_a_password(service, aa):
    polkit, _ = service
    polkit.rules["tighten"] = "yes"
    res = privileged_client.run_helper({"actions": [_write(aa / "local" / "app", "deny /b r,\n")]})
    assert res.ok and polkit.asked == []
    privileged_client.run_helper({"actions": [_write(aa / "local" / "app", "deny /b r,\n/c r,\n")]})
    assert [a for a, _ in polkit.asked] == ["profile-rules"]


def test_a_mixed_plan_asks_once_and_a_forbidden_kind_wins(service, aa, monkeypatch):
    polkit, _ = service
    monkeypatch.setattr(pa, "execute_action", lambda act: (True, "ok"))
    plan = [_write(aa / "local" / "app", "/b r,\n"), {"kind": "ufw_cmd", "argv": ["ufw", "allow", "22"]}]
    assert privileged_client.run_helper({"actions": plan}).ok
    assert [a for a, _ in polkit.asked] == ["apply"]
    polkit.rules["firewall"] = "no"
    res = privileged_client.run_helper({"actions": plan})
    assert not res.ok and res.cancelled and "firewall" in res.message and len(polkit.asked) == 1


def test_a_dismissed_prompt_changes_nothing(service, aa):
    polkit, _ = service
    polkit.password = False
    res = privileged_client.run_helper({"actions": [_write(aa / "local" / "app", "/b r,\n")]})
    assert not res.ok and res.cancelled and not (aa / "local" / "app").exists()
    assert not (pa.STATE_DIR / "transactions").exists()


def test_files_changed_during_the_prompt(service, aa):
    """Asked for as stricter; by the time of the password it would drop a rule."""
    polkit, _ = service
    target = aa / "local" / "app"
    target.write_text("/a r,\n")
    polkit.on_ask = lambda: target.write_text("/a r,\ndeny /secret r,\n")
    res = privileged_client.run_helper({"actions": [_write(target, "/a r,\ndeny /b r,\n")]})
    assert not res.ok and "changed in the meantime" in res.message
    assert "deny /secret r," in target.read_text()


def test_bad_calls(service, aa):
    good = json.dumps({"actions": [_write(aa / "local" / "app", "/b r,\n")]})
    assert _call("Apply", "s", (good,))[0] == "InteractiveAuthorizationRequired"  # without the flag
    for plan in ("", "[]", "{}", '{"actions": []}', '{"actions": [1]}', '{"actions": [{"kind": "sh"}]}', "[" * 99999):
        assert _call("Apply", "s", (plan,), 4)[0] == "InvalidArgs", plan[:20]
    outside = json.dumps({"actions": [_write(Path("/etc/passwd"), "x")]})
    assert _call("Apply", "s", (outside,), 4)[0] == "InvalidArgs"
    assert _call("Apply", "s", (json.dumps({"actions": [{}] * 501}),), 4)[0] == "LimitsExceeded"
    assert _call("Apply", "u", (1,), 4)[0] == "InvalidArgs"
    assert _call("Rollback", "sb", ("../../etc", True), 4)[0] == "InvalidArgs"
    assert _call("Shell", "s", ("id",), 4)[0] == "UnknownMethod"
    assert _call("ListTransactions", "u", (0,)) == ("", ("[]",))  # still answering


def test_one_user_cannot_fill_the_queue(service, aa):
    polkit, _ = service
    gate = threading.Event()
    polkit.on_ask = lambda: gate.wait(10)
    good = json.dumps({"actions": [_write(aa / "local" / "app", "/b r,\n")]})
    out: list[str] = []
    threads = [threading.Thread(target=lambda: out.append(_call("Apply", "s", (good,), 4)[0])) for _ in range(6)]
    for t in threads:
        t.start()
    for _ in range(100):
        if len(out) == 2:
            break
        time.sleep(0.05)
    refused = list(out)
    gate.set()
    for t in threads:
        t.join()
    assert refused == ["LimitsExceeded"] * 2 and out.count("") == 4


def test_the_call_that_starts_it_is_answered(session_bus, aa):
    """The bus may hand that call over before its answer about the name."""
    from jeepney import new_method_return

    class Bus:
        def __init__(self) -> None:
            self.sent, self.inbox = [], []

        def send(self, msg) -> None:
            self.sent.append(msg)
            if msg.header.fields.get(3) == "RequestName":
                from jeepney import DBusAddress, new_method_call

                first = new_method_call(
                    DBusAddress(svc.PATH, bus_name=svc.NAME, interface=svc.NAME), "ListTransactions", "u", (1,)
                )
                first.header.serial, msg.header.serial = 7, 1
                self.inbox = [first, new_method_return(msg, "u", (1,))]

        def receive(self, timeout):
            if self.inbox:
                return self.inbox.pop(0)
            raise TimeoutError

    bus = Bus()
    svc.Service(connect=lambda: bus).run(idle_s=0)
    assert ("[]",) in [m.body for m in bus.sent]


def test_it_exits_when_idle(session_bus):
    from jeepney.io.blocking import open_dbus_connection

    server = svc.Service(connect=lambda: open_dbus_connection(bus="SESSION"))
    start = time.monotonic()
    server.run(idle_s=0.1)
    assert time.monotonic() - start < 5


def test_no_service_falls_back_to_pkexec(session_bus, monkeypatch, tmp_path):
    from jeepney.io.blocking import open_dbus_connection as real

    (tmp_path / "f").touch()
    monkeypatch.delenv("BLOCKER_NO_SERVICE")
    monkeypatch.setattr(privileged_client, "SERVICE_FILE", tmp_path / "f")
    monkeypatch.setattr(privileged_client, "_bus", None)
    monkeypatch.setattr("jeepney.io.blocking.open_dbus_connection", lambda bus="SESSION", **k: real(bus="SESSION", **k))
    monkeypatch.setattr(privileged_client, "_run_pkexec", lambda payload, timeout: "pkexec")
    assert privileged_client.run_helper({"actions": [{"kind": "x"}]}) == "pkexec"
    monkeypatch.setattr(privileged_client, "_call_service", lambda *a: pytest.fail("packages go through pkexec"))
    assert privileged_client.run_helper({"actions": [{"kind": "pacman_install"}]}) == "pkexec"
