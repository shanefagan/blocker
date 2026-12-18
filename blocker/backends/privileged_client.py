"""Single client for the root helper (`/usr/lib/blocker/blocker-apply` via pkexec)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

SYSTEM_HELPER_BIN = Path("/usr/lib/blocker/blocker-apply")
LOCAL_HELPER_SCRIPT = Path(__file__).resolve().parents[1] / "helper" / "privileged_apply.py"
DEV_HELPER_ENV = "BLOCKER_DEV_HELPER"
TX_ROOT = Path("/var/lib/blocker/transactions")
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


def run_helper(payload: dict, *, timeout: int = 180) -> HelperResult:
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
        return HelperResult(False, res.stderr.strip() or "Authentication dismissed or not authorized.", cancelled=True)

    stdout = res.stdout.strip()
    if stdout:
        try:
            parsed = json.loads(stdout.splitlines()[-1])
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            results = parsed.get("results", []) if isinstance(parsed.get("results"), list) else []
            txid = parsed.get("txid") if isinstance(parsed.get("txid"), str) and TXID_RE.match(parsed["txid"]) else None
            ok = bool(parsed.get("ok", False))
            msg = str(parsed.get("error", "") or "")
            if not ok and not msg:
                failed = [r for r in results if not r.get("ok")]
                if failed:
                    msg = f"{failed[0].get('description')}: {failed[0].get('message')}"
            return HelperResult(
                ok=ok,
                message=msg if not ok else "All security changes applied and recorded in history.",
                results=results,
                txid=txid,
                rolled_back=bool(parsed.get("rolled_back", False)),
                drifted=[str(x) for x in parsed.get("drifted", []) if isinstance(x, str)],
            )
    combined = "\n".join(x for x in (stdout, res.stderr.strip()) if x)
    return HelperResult(False, combined or f"Helper exited with status {res.returncode}")


def read_transaction(txid: str, root: Path = TX_ROOT) -> dict | None:
    """Read a transaction manifest (world-readable metadata, written only by the root helper)."""
    if not TXID_RE.match(txid):
        return None
    try:
        data = json.loads((root / txid / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None
