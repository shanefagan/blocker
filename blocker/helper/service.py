"""com.performativenonsense.Blocker1: Blocker's root changes as a D-Bus system service.

systemd starts it when a call arrives and it exits when idle. It runs the same transactions as the
pkexec helper (`privileged_apply`), but Polkit is asked about the caller for the kind of change
(`authz`), so administrators can allow each kind separately, and a remembered password belongs to
the one program that got it, not to every program of the user.

Methods (JSON in and out, the helper's own format):
  Apply(s plan) -> s result
  Rollback(s txid, b force) -> s result
  ListTransactions(u limit) -> s [{txid, uid, created_at, status, actions}]
Property: Version (s). Signal: Changed(s txid, b ok, u uid).
"""

from __future__ import annotations

import contextlib
import json
import os
import signal
import sys
import threading
import time

from jeepney import DBusAddress, MessageFlag, MessageType, new_error, new_method_call, new_method_return, new_signal
from jeepney.io.blocking import open_dbus_connection

from blocker import __version__
from blocker.helper import authz
from blocker.helper import privileged_apply as pa

NAME = "com.performativenonsense.Blocker1"
PATH = "/com/performativenonsense/Blocker1"
IDLE_S = 60
AUTH_TIMEOUT_S = 300
MAX_PLAN_BYTES = 8 * 1024**2
MAX_ACTIONS = 500
MAX_CALLS, MAX_CALLS_PER_UID = 16, 4  # calls waiting for a password or for their turn

_DBUS = DBusAddress("/org/freedesktop/DBus", bus_name="org.freedesktop.DBus", interface="org.freedesktop.DBus")
_POLKIT = DBusAddress(
    "/org/freedesktop/PolicyKit1/Authority",
    bus_name="org.freedesktop.PolicyKit1",
    interface="org.freedesktop.PolicyKit1.Authority",
)
ERR = "org.freedesktop.DBus.Error."
INTROSPECT = f"""<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
 <interface name="{NAME}">
  <method name="Apply"><arg name="plan" type="s" direction="in"/><arg name="result" type="s" direction="out"/></method>
  <method name="Rollback"><arg name="txid" type="s" direction="in"/><arg name="force" type="b" direction="in"/>
   <arg name="result" type="s" direction="out"/></method>
  <method name="ListTransactions"><arg name="limit" type="u" direction="in"/>
   <arg name="transactions" type="s" direction="out"/></method>
  <signal name="Changed"><arg name="txid" type="s"/><arg name="ok" type="b"/><arg name="uid" type="u"/></signal>
  <property name="Version" type="s" access="read"/>
 </interface>
 <interface name="org.freedesktop.DBus.Introspectable">
  <method name="Introspect"><arg type="s" direction="out"/></method>
 </interface>
 <interface name="org.freedesktop.DBus.Properties">
  <method name="Get"><arg type="s" direction="in"/><arg type="s" direction="in"/>
   <arg type="v" direction="out"/></method>
  <method name="GetAll"><arg type="s" direction="in"/><arg type="a{{sv}}" direction="out"/></method>
 </interface>
</node>
"""


class CallError(Exception):
    """An error reply: a D-Bus error name and what to tell the caller."""

    def __init__(self, name: str, message: str) -> None:
        super().__init__(message)
        self.name = name


def parse_plan(raw: str) -> list[dict]:
    if len(raw.encode("utf-8", "surrogatepass")) > MAX_PLAN_BYTES:
        raise CallError(ERR + "LimitsExceeded", "The plan is too large")
    try:
        actions = json.loads(raw)["actions"]
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise CallError(ERR + "InvalidArgs", f"Not a plan: {exc}") from None
    if not isinstance(actions, list) or not actions or not all(isinstance(a, dict) for a in actions):
        raise CallError(ERR + "InvalidArgs", "A plan needs a list of actions")
    if len(actions) > MAX_ACTIONS:
        raise CallError(ERR + "LimitsExceeded", "The plan has too many changes")
    return actions


def _needed(actions: list[dict]) -> set[str]:
    try:
        return authz.needed(actions)
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        raise CallError(ERR + "InvalidArgs", str(exc)) from None


class Caller:
    """The program that called, as the bus and Polkit know it."""

    def __init__(self, bus, sender: str, interactive: bool) -> None:
        self.bus, self.sender, self.interactive = bus, sender, interactive

    def uid(self) -> int:
        reply = self.bus.send_and_get_reply(
            new_method_call(_DBUS, "GetConnectionUnixUser", "s", (self.sender,)), timeout=5
        )
        if reply.header.message_type is not MessageType.method_return:
            raise CallError(ERR + "AccessDenied", "The caller has gone")
        return int(reply.body[0])

    def _check(self, action: str, message: str, ask: bool) -> tuple[bool, bool]:
        details = {"polkit.message": message} if message else {}
        body = (("system-bus-name", {"name": ("s", self.sender)}), authz.PREFIX + action, details, int(ask), "")
        call = new_method_call(_POLKIT, "CheckAuthorization", "(sa{sv})sa{ss}us", body)
        reply = self.bus.send_and_get_reply(call, timeout=AUTH_TIMEOUT_S if ask else 10)
        if reply.header.message_type is not MessageType.method_return:
            raise CallError(ERR + "AccessDenied", str(reply.body[0]) if reply.body else "Polkit refused")
        authorized, challenge, _details = reply.body[0]
        return bool(authorized), bool(challenge)

    def authorize(self, needs: set[str], message: str = "") -> None:
        """Pass only when Polkit allows every action; asks for a password at most once."""
        missing = set()
        for action in sorted(needs):
            authorized, challenge = self._check(action, "", ask=False)
            if not authorized and not challenge:
                raise CallError(ERR + "AccessDenied", f"This machine's rules don't allow {authz.PREFIX}{action}")
            if not authorized:
                missing.add(action)
        if not missing:
            return
        if not self.interactive:
            raise CallError(ERR + "InteractiveAuthorizationRequired", "This change needs a password")
        try:
            authorized, _ = self._check(authz.to_ask(missing), message, ask=True)
        except TimeoutError:
            raise CallError(ERR + "AccessDenied", "Nobody answered the password prompt") from None
        if not authorized:
            raise CallError(ERR + "AccessDenied", "Authentication was dismissed or not authorized.")


def _apply(caller: Caller, body: tuple) -> dict:
    actions = parse_plan(body[0])
    needs = _needed(actions)
    caller.authorize(needs, authz.describe(actions))
    with pa.locked():
        # Files can have changed while the password prompt was open: a change that was only
        # stricter then may not be now
        if not _needed(actions) - {authz.TIGHTEN} <= needs:
            raise CallError(ERR + "AccessDenied", "The files changed in the meantime. Review the changes again.")
        return pa.apply_plan(actions, str(caller.uid()))


def _rollback(caller: Caller, body: tuple) -> dict:
    txid, force = body
    if not pa.TXID_RE.match(txid):
        raise CallError(ERR + "InvalidArgs", "Not a transaction ID")
    caller.authorize({authz.ROLLBACK}, "Blocker wants to undo an earlier change to AppArmor, SELinux or the firewall.")
    with pa.locked():
        return pa.rollback_transaction(txid, str(caller.uid()), force=bool(force))


def _transactions(limit: int) -> list[dict]:
    root = pa.STATE_DIR / "transactions"
    out = []
    names = sorted((p.name for p in root.iterdir() if pa.TXID_RE.match(p.name)), reverse=True) if root.is_dir() else []
    for name in names[: min(limit, pa.KEEP_TRANSACTIONS) or pa.KEEP_TRANSACTIONS]:
        with contextlib.suppress(OSError, ValueError):
            data = json.loads((root / name / "manifest.json").read_text(encoding="utf-8"))
            out.append({k: data.get(k) for k in ("txid", "uid", "created_at", "status", "actions", "rollback_of")})
    return out


class Service:
    def __init__(self, connect=lambda: open_dbus_connection(bus="SYSTEM")) -> None:
        self.connect = connect
        self.bus = connect()
        self._send = threading.Lock()
        self._calls: dict[int, int] = {}  # uid -> calls in progress
        self._threads: list[threading.Thread] = []
        self._count = threading.Lock()
        self.last_used = time.monotonic()
        self._name_ok: bool | None = None

    def _reply(self, msg) -> None:
        with self._send:
            self.bus.send(msg)

    def busy(self) -> bool:
        self._threads = [t for t in self._threads if t.is_alive()]
        return bool(self._threads)

    def run(self, idle_s: float = IDLE_S) -> None:
        # The call that started the service can arrive before the answer about its name, so answer
        # calls while waiting for it (send_and_get_reply would drop them)
        self._reply(new_method_call(_DBUS, "RequestName", "su", (NAME, 4)))
        deadline = time.monotonic() + 10
        while self._name_ok is None and time.monotonic() < deadline:
            self._step(1.0)
        if not self._name_ok:
            raise RuntimeError(f"Could not get the name {NAME}")
        while self.busy() or time.monotonic() - self.last_used < idle_s:
            self._step(1.0)
        # Give the name up first, so a call that comes now starts a new service, then answer
        # what had already arrived (waiting for the reply here would drop those calls)
        self._reply(new_method_call(_DBUS, "ReleaseName", "s", (NAME,)))
        while self._step(0.2) or self.busy():
            pass

    def _step(self, timeout: float) -> bool:
        try:
            msg = self.bus.receive(timeout=timeout)
        except TimeoutError:
            return False
        kind = msg.header.message_type
        if self._name_ok is None and kind in (MessageType.method_return, MessageType.error):
            self._name_ok = kind is MessageType.method_return and msg.body == (1,)
        if kind is MessageType.method_call:
            self.last_used = time.monotonic()
            try:
                self._dispatch(msg)
            except CallError as exc:
                self._reply(new_error(msg, exc.name, "s", (str(exc),)))
            except Exception as exc:  # noqa: BLE001 - one bad message must not take the service down
                self._reply(new_error(msg, ERR + "InvalidArgs", "s", (str(exc),)))
        return True

    def _dispatch(self, msg) -> None:
        fields = {getattr(k, "name", k): v for k, v in msg.header.fields.items()}
        member, iface = fields.get("member"), fields.get("interface", "")
        signature = fields.get("signature", "")
        if iface == "org.freedesktop.DBus.Peer" and member == "Ping":
            return self._reply(new_method_return(msg))
        if member == "Introspect":
            return self._reply(new_method_return(msg, "s", (INTROSPECT,)))
        if fields.get("path") != PATH:
            raise CallError(ERR + "UnknownObject", f"No object at {fields.get('path')}")
        if iface == "org.freedesktop.DBus.Properties":
            if member == "GetAll":
                return self._reply(new_method_return(msg, "a{sv}", ({"Version": ("s", __version__)},)))
            if member == "Get" and signature == "ss" and msg.body[1] == "Version":
                return self._reply(new_method_return(msg, "v", (("s", __version__),)))
            raise CallError(ERR + "UnknownProperty", "Only Version, and it is read-only")
        method = {"Apply": ("s", _apply), "Rollback": ("sb", _rollback), "ListTransactions": ("u", None)}.get(member)
        if method is None or iface not in ("", NAME):
            raise CallError(ERR + "UnknownMethod", f"No method {iface}.{member}")
        if signature != method[0]:
            raise CallError(ERR + "InvalidArgs", f"{member} takes ({method[0]}), not ({signature})")
        if member == "ListTransactions":
            return self._reply(new_method_return(msg, "s", (json.dumps(_transactions(msg.body[0])),)))
        # Passwords take time: each change waits in its own thread, on its own bus connection
        interactive = bool(msg.header.flags & MessageFlag.allow_interactive_authorization)
        if self.busy() and len(self._threads) >= MAX_CALLS:
            raise CallError(ERR + "LimitsExceeded", "Too many changes are waiting already")
        worker = threading.Thread(target=self._work, args=(msg, fields["sender"], interactive, method[1]), daemon=True)
        self._threads.append(worker)
        worker.start()
        return None

    @contextlib.contextmanager
    def _slot(self, uid: int):
        with self._count:
            if self._calls.get(uid, 0) >= MAX_CALLS_PER_UID:
                raise CallError(ERR + "LimitsExceeded", "Too many changes are waiting already")
            self._calls[uid] = self._calls.get(uid, 0) + 1
        try:
            yield
        finally:
            with self._count:
                self._calls[uid] -= 1
                if not self._calls[uid]:
                    del self._calls[uid]
            self.last_used = time.monotonic()

    def _work(self, msg, sender: str, interactive: bool, method) -> None:
        try:
            with self.connect() as bus:
                caller = Caller(bus, sender, interactive)
                uid = caller.uid()
                with self._slot(uid):
                    out = method(caller, msg.body)
                    self._reply(new_method_return(msg, "s", (json.dumps(out),)))
                    body = (str(out.get("txid") or ""), bool(out.get("ok")), uid)
                    self._reply(new_signal(DBusAddress(PATH, interface=NAME), "Changed", "sbu", body))
        except CallError as exc:
            self._reply(new_error(msg, exc.name, "s", (str(exc),)))
        except Exception as exc:  # noqa: BLE001 - the caller is waiting: always answer
            with contextlib.suppress(OSError):  # unless the bus itself is gone
                self._reply(new_error(msg, ERR + "Failed", "s", (str(exc) or type(exc).__name__,)))


def main() -> int:
    os.environ["PATH"] = pa.SAFE_PATH
    os.umask(0o022)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        Service().run()
    finally:
        with pa.locked():  # a stop waits for the transaction in progress, and lets no other start
            os._exit(0)
    return 0
