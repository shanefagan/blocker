"""Every test gets private policy layers, so nothing reads or writes the real /etc or ~/.config."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolated_policy_layers(tmp_path, monkeypatch):
    from blocker import policy, policy_render

    root = tmp_path / "policy-layers"
    monkeypatch.setattr(
        policy,
        "layer_dirs",
        lambda: [("vendor", [policy.DATA_DIR]), ("admin", [root / "etc"]), ("user", [root / "user"])],
    )
    monkeypatch.setattr(policy, "user_policy_dir", lambda: root / "user" / "policy.d")
    policy_render._cache.update(sig=None, store=None)
    policy.host_facts.cache_clear()
    yield root
    policy_render._cache.update(sig=None, store=None)


@pytest.fixture
def session_bus(tmp_path, monkeypatch):
    daemon = shutil.which("dbus-daemon")
    if not daemon:
        pytest.skip("dbus-daemon not installed")
    sock_dir = Path(tempfile.mkdtemp(prefix="bus"))  # unix socket paths must stay under 108 bytes
    conf = tmp_path / "bus.conf"
    conf.write_text(
        "<busconfig><type>session</type>"
        f"<listen>unix:path={sock_dir}/bus</listen><auth>EXTERNAL</auth>"
        '<policy context="default"><allow send_destination="*" eavesdrop="true"/>'
        '<allow eavesdrop="true"/><allow own="*"/></policy></busconfig>'
    )
    proc = subprocess.Popen([daemon, f"--config-file={conf}", "--nofork", "--print-address"], stdout=subprocess.PIPE)
    address = proc.stdout.readline().decode().strip()
    if not address:
        proc.kill()
        pytest.skip("dbus-daemon did not start")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", address)
    yield address
    proc.kill()
    proc.wait()
    shutil.rmtree(sock_dir, ignore_errors=True)
