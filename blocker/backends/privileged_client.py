"""Single client for Blocker's root changes: the system service, else the helper through pkexec.

The service (com.performativenonsense.Blocker1) runs the same transactions but asks Polkit about
the kind of change, so rules can allow some without a password. pkexec stays for machines without
the service (another init system, a container) and for installing packages, which the service won't do."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

SYSTEM_HELPER_BIN = Path("/usr/lib/blocker/blocker-apply")
LOCAL_HELPER_SCRIPT = Path(__file__).resolve().parents[1] / "helper" / "privileged_apply.py"
DEV_HELPER_ENV = "BLOCKER_DEV_HELPER"
SERVICE_NAME = "com.performativenonsense.Blocker1"
SERVICE_FILE = Path(f"/usr/share/dbus-1/system-services/{SERVICE_NAME}.service")
NO_SERVICE_ENV = "BLOCKER_NO_SERVICE"  # =1 goes back to pkexec
AUTH_WAIT_S = 300
TX_ROOT = Path("/var/lib/blocker/transactions")
SELINUX_STORE = "/var/lib/blocker/selinux/"
TXID_RE = re.compile(r"^\d{8}T\d{6}-[0-9a-f]{8}$")


class HelperUnavailableError(RuntimeError):
    pass


@dataclass
class HelperResult:
    ok: bool
    message: str
    results: list[dict] = field(default_factory=list)
    txid: str | None = None
    rolled_back: bool = False
    drifted: list[str] = field(default_factory=list)
    cancelled: bool = False
    details: str = ""  # raw tool output for a "Show Details" box; never the headline
    apparmor_inactive: bool = False  # saved, but the running kernel has AppArmor off
    restore_errors: list[str] = field(default_factory=list)
    loaded: dict[str, dict[str, str]] = field(default_factory=dict)  # profile file -> {name: kernel mode}


APPARMOR_OFF_SENTENCE = "AppArmor isn't running in this kernel, so the profile could not be loaded."
_KNOWN_FAILURES: tuple[tuple[tuple[str, ...], str], ...] = (
    (
        ("interface file missing", "unable to find a suitable fs", "Kernel needs AppArmor", "AppArmor not enabled"),
        APPARMOR_OFF_SENTENCE,
    ),
    (
        ("attempted to load a profile while confined",),
        "The kernel refused to load the profile because the loader was itself confined.",
    ),
    (
        ("You need policy admin privileges",),
        "The kernel refused to load the profile: the loader has no AppArmor admin rights.",
    ),
)
_PARSER_ERROR_RE = re.compile(
    r"AppArmor parser error for (?P<file>\S+?)(?: in profile \S+)? at line (?P<line>\d+): (?P<msg>[^\n]+)"
)
_TAG_RE = re.compile(r"\s*\((?:AI suggestion|Blocker)[^)]*\)")


def explain_tool_output(raw: str) -> str:
    """One plain sentence for a failed tool run (apparmor_parser, ufw, systemctl...)."""
    text = (raw or "").strip()
    if not text:
        return "The command failed without saying why."
    for needles, sentence in _KNOWN_FAILURES:
        if any(n in text for n in needles):
            return sentence
    if m := _PARSER_ERROR_RE.search(text):
        return f"{Path(m['file']).name}, line {m['line']}: {m['msg'].strip().rstrip('.')}."
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    useful = [ln for ln in lines if not ln.lower().startswith(("warning", "use --"))] or lines
    first = re.sub(r"^(?:ERROR|Error|error):\s*", "", useful[0])
    return first if len(first) <= 200 else first[:197] + "…"


def _failure_summary(parsed: dict, results: list[dict], txid: str | None) -> tuple[str, str, list[str]]:
    desc, out = parsed.get("failed_action"), parsed.get("tool_output")
    if isinstance(desc, str) and isinstance(out, str):
        summary = f"{_TAG_RE.sub('', desc).strip()} failed. {explain_tool_output(out)}"
        details = out.strip()
    else:  # older helper: a single "description: output" string
        raw = str(parsed.get("error", "") or "")
        if not raw:
            failed = [r for r in results if not r.get("ok")]
            raw = f"{failed[0].get('description')}: {failed[0].get('message')}" if failed else ""
        summary, details = explain_tool_output(raw), raw.strip()
    restore = [str(x) for x in parsed.get("restore_errors", []) if isinstance(x, str)]
    if parsed.get("rolled_back"):
        summary += "\n\nNothing was changed: Blocker put the previous files back."
    elif restore:
        summary += (
            f"\n\nBlocker could not fully restore the previous state (transaction {txid}). "
            "Check History & Rollback before trying again."
        )
    if restore:
        details += "\n\nWhile restoring:\n" + "\n".join(restore)
    return summary, details, restore


def helper_command() -> list[str]:
    """Command prefix for the root helper.

    Only the packaged, root-owned helper is used. Running the source tree's copy as root (a
    user-writable script) needs an explicit `BLOCKER_DEV_HELPER=1`.
    """
    pkexec = shutil.which("pkexec")
    if not pkexec:
        raise HelperUnavailableError("pkexec not found on this system (install polkit).")
    if SYSTEM_HELPER_BIN.is_file():
        return [pkexec, str(SYSTEM_HELPER_BIN)]
    if os.environ.get(DEV_HELPER_ENV) == "1":
        return [pkexec, sys.executable, "-I", str(LOCAL_HELPER_SCRIPT)]
    raise HelperUnavailableError(
        f"{SYSTEM_HELPER_BIN} is not installed. Install the Blocker package, or set {DEV_HELPER_ENV}=1 "
        "to run the source tree's helper as root during development."
    )


def _loaded(raw: object) -> dict[str, dict[str, str]]:
    if not isinstance(raw, dict):
        return {}
    return {
        str(path): {str(n): str(m) for n, m in modes.items()} for path, modes in raw.items() if isinstance(modes, dict)
    }


class _ServiceMissing(Exception):
    """The service can't be reached and nothing was changed, so pkexec can be tried instead."""


_bus_lock = threading.Lock()
_bus = None  # one connection, opened at the first change


@contextmanager
def _text_agent() -> Iterator[None]:
    """In a terminal, let Polkit ask there when no desktop prompt is available (as systemctl does)."""
    agent = shutil.which("pkttyagent")
    if not agent or not sys.stdin.isatty():
        yield
        return
    ready, signal = os.pipe()
    cmd = [agent, "--fallback", "--process", str(os.getpid()), "--notify-fd", str(signal)]
    proc = subprocess.Popen(cmd, pass_fds=(signal,))
    os.close(signal)
    os.read(ready, 1)  # registered, or gone
    os.close(ready)
    try:
        yield
    finally:
        proc.terminate()
        proc.wait()


def _call_service(payload: dict, timeout: int) -> dict:
    """One call to the service. Raises _ServiceMissing only when it can't have started the change."""
    global _bus
    try:
        from jeepney import DBusAddress, MessageFlag, MessageType, new_method_call
        from jeepney.io.blocking import open_dbus_connection
    except ImportError as exc:
        raise _ServiceMissing from exc
    actions = payload.get("actions", [])
    addr = DBusAddress("/com/performativenonsense/Blocker1", bus_name=SERVICE_NAME, interface=SERVICE_NAME)
    if len(actions) == 1 and actions[0].get("kind") == "rollback_transaction":
        call = new_method_call(addr, "Rollback", "sb", (str(actions[0].get("txid", "")), bool(actions[0].get("force"))))
    else:
        call = new_method_call(addr, "Apply", "s", (json.dumps(payload),))
    call.header.flags |= MessageFlag.allow_interactive_authorization
    with _bus_lock:
        try:
            if _bus is None:
                _bus = open_dbus_connection(bus="SYSTEM")
        except (OSError, KeyError, ValueError) as exc:
            raise _ServiceMissing from exc
        try:
            with _text_agent():
                reply = _bus.send_and_get_reply(call, timeout=timeout + AUTH_WAIT_S)
        except TimeoutError:
            return {"ok": False, "error": "Timed out waiting for Polkit authentication or command completion."}
        except OSError as exc:
            _bus = None
            return {"ok": False, "error": f"The connection to Blocker's service was lost ({exc}). Check History."}
    if reply.header.message_type is MessageType.method_return:
        parsed = json.loads(reply.body[0])
        return parsed if isinstance(parsed, dict) else {"ok": False, "error": "The service gave no result"}
    fields = {getattr(k, "name", k): v for k, v in reply.header.fields.items()}
    name, text = fields.get("error_name", ""), str(reply.body[0]) if reply.body else ""
    short = name.removeprefix("org.freedesktop.DBus.Error.")
    if short in ("ServiceUnknown", "NameHasNoOwner") or short.startswith("Spawn."):
        raise _ServiceMissing(text)
    return {"ok": False, "error": text or name, "denied": short in ("AccessDenied", "InteractiveAuthorizationRequired")}


def service_available() -> bool:
    return SERVICE_FILE.is_file() and os.environ.get(NO_SERVICE_ENV) != "1"


def _result(parsed: dict) -> HelperResult:
    results = parsed.get("results", []) if isinstance(parsed.get("results"), list) else []
    txid = parsed.get("txid") if isinstance(parsed.get("txid"), str) and TXID_RE.match(parsed["txid"]) else None
    ok = bool(parsed.get("ok", False))
    inactive = bool(parsed.get("apparmor_inactive", False))
    details, restore = "", []
    if ok:
        msg = "All security changes applied and recorded in history."
        if inactive:
            msg = (
                "Saved and recorded in history. AppArmor is off in the kernel you booted, so the "
                "AppArmor rules take effect the next time you boot with it enabled."
            )
    else:
        msg, details, restore = _failure_summary(parsed, results, txid)
    return HelperResult(
        ok=ok,
        message=msg,
        results=results,
        txid=txid,
        rolled_back=bool(parsed.get("rolled_back", False)),
        drifted=[str(x) for x in parsed.get("drifted", []) if isinstance(x, str)],
        details=details,
        apparmor_inactive=inactive,
        restore_errors=restore,
        loaded=_loaded(parsed.get("loaded")),
    )


def _beyond_the_service(actions: list[dict]) -> bool:
    """Changes to programs in /usr, which the service's own sandbox keeps it from: installing a
    package, and labelling a program for SELinux (or undoing that)."""
    for act in actions:
        if act.get("kind") in ("pacman_install", "selinux_confine"):
            return True
        if act.get("kind") == "rollback_transaction":
            files = (read_transaction(str(act.get("txid", ""))) or {}).get("files", {})
            if any(str(f).startswith(SELINUX_STORE) for f in files):
                return True
    return False


def run_helper(payload: dict, *, timeout: int = 180) -> HelperResult:
    if any(a.get("kind") == "selinux_confine" for a in payload.get("actions", [])):
        timeout = max(timeout, 600)  # compiling the whole SELinux policy takes a while on small machines
    if service_available() and not _beyond_the_service(payload.get("actions", [])):
        try:
            parsed = _call_service(payload, timeout)
        except _ServiceMissing:
            pass  # nothing has happened yet: ask through pkexec instead
        else:
            if parsed.get("denied"):
                return HelperResult(False, str(parsed["error"]), cancelled=True)
            return _result(parsed)
    return _run_pkexec(payload, timeout=timeout)


def _run_pkexec(payload: dict, *, timeout: int) -> HelperResult:
    try:
        cmd = helper_command()
    except HelperUnavailableError as exc:
        return HelperResult(False, str(exc))
    try:
        res = subprocess.run(
            cmd, input=json.dumps(payload), capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return HelperResult(False, "Timed out waiting for Polkit authentication or command completion.")
    except OSError as exc:
        return HelperResult(False, str(exc))

    if res.returncode in (126, 127):
        return HelperResult(
            False, "Authentication was dismissed or not authorized.", cancelled=True, details=res.stderr.strip()
        )

    stdout = res.stdout.strip()
    if stdout:
        try:
            parsed = json.loads(stdout.splitlines()[-1])
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            return _result(parsed)
    combined = "\n".join(x for x in (stdout, res.stderr.strip()) if x)
    if not combined:
        return HelperResult(False, f"The helper exited with status {res.returncode} without saying why.")
    return HelperResult(False, explain_tool_output(combined), details=combined)


def read_transaction(txid: str, root: Path = TX_ROOT) -> dict | None:
    """Read a transaction manifest (world-readable metadata, written only by the root helper)."""
    if not TXID_RE.match(txid):
        return None
    try:
        data = json.loads((root / txid / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None
