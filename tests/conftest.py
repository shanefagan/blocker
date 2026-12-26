"""Every test gets private policy layers, so nothing reads or writes the real /etc or ~/.config. None can ask
for root, and none sees the desktop of whoever runs them."""

from __future__ import annotations

import atexit
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

AS_ROOT = {"pkexec", "sudo", "sudo-rs", "su", "doas", "run0", "kdesu", "kdesudo", "gksu"}
_which = shutil.which


def _for_root(command) -> str:
    """The program that would run something as root on this machine, or "" (a test's own stand-in is fine)."""
    path = _which(os.fsdecode(command)) or ""
    return path if Path(path).name in AS_ROOT and not path.startswith(tempfile.gettempdir()) else ""


def _nothing_as_root(event: str, args: tuple) -> None:
    """Whatever a test starts, it can't be something that puts a password prompt on the screen of the person
    who runs the tests, or changes their system without one."""
    if event == "subprocess.Popen":
        command = args[0] or (args[1] if isinstance(args[1], (str, bytes)) else args[1][0])
    elif event in ("os.exec", "os.posix_spawn"):
        command = args[0]
    else:
        return
    if path := _for_root(command):
        pytest.fail(f"a test tried to run something as root ({path})")


sys.addaudithook(_nothing_as_root)


def _no_desktop() -> None:
    """The tests run on people's own desktops too, as a part of building the package. What they expect must not
    depend on its style or language, and nothing they do may show there."""
    for name in list(os.environ):
        if name.startswith(("KDE_", "GNOME_", "QT_STYLE", "QT_QPA_PLATFORMTHEME", "WAYLAND_")) or name in (
            "AT_SPI_BUS_ADDRESS", "DESKTOP_SESSION", "DISPLAY", "SESSION_MANAGER", "XAUTHORITY",
            "XDG_CURRENT_DESKTOP", "XDG_SESSION_DESKTOP", "XDG_SESSION_TYPE",
        ):  # fmt: skip
            del os.environ[name]
    run = tempfile.mkdtemp(prefix="blk-")  # (socket paths must stay short)
    atexit.register(shutil.rmtree, run, ignore_errors=True)
    os.environ["XDG_RUNTIME_DIR"] = run
    os.environ["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={run}/bus"  # where none is


_no_desktop()


@pytest.fixture(scope="session")
def _no_sandbox() -> str:
    """Why this system can't show a test what a sandbox does, or ""."""
    if _which("bwrap") is None:
        return "Bubblewrap isn't installed"
    told, tells = os.pipe()
    argv = ["bwrap", "--unshare-all", "--ro-bind", "/", "/", "--info-fd", str(tells), "--", "sleep", "10"]
    proc = subprocess.Popen(argv, pass_fds=(tells,), stderr=subprocess.DEVNULL)
    os.close(tells)
    try:
        with os.fdopen(told) as answer:
            info = answer.read()
        if not info:
            return "this system stops sandboxes"
        os.stat(f"/proc/{json.loads(info)['child-pid']}/ns/net")
    except PermissionError:
        # apparmor.d's profile for makepkg says "deny ptrace", which counts in complain mode too
        return "the AppArmor profile that the tests run under lets nobody look into a sandbox"
    finally:
        proc.kill()
        proc.wait()
    return ""


@pytest.fixture
def sandbox(_no_sandbox) -> None:
    """For tests that start a real sandbox and look into it."""
    if _no_sandbox:
        pytest.skip(_no_sandbox)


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
    monkeypatch.setattr(policy, "user_apps_dir", lambda: root / "user" / "apps")
    policy_render._cache.update(sig=None, store=None)
    policy_render._offered.clear()
    policy.host_facts.cache_clear()
    yield root
    policy_render._cache.update(sig=None, store=None)


@pytest.fixture(autouse=True)
def _private_home_paths(tmp_path, monkeypatch):
    """Nothing a test does may write to the real home folder (sandboxes, launchers, ledgers, history)."""
    from blocker import app_updates, scan_cache, suggestions
    from blocker.backends import (
        apparmor_lost,
        autostart_intel,
        bwrap,
        dbus_services,
        enforce_advisor,
        gsettings,
        media_intel,
        net_intel,
        package_files,
        sync_bundle,
        unused_apps,
        userns,
    )

    home = tmp_path / "home"
    monkeypatch.setattr(apparmor_lost, "NOTE_PATH", home / ".local/share/blocker/apparmor_on.json")
    monkeypatch.setattr(app_updates, "VERSIONS_PATH", home / ".local/share/blocker/app_versions.json")
    monkeypatch.setattr(app_updates, "WORKED_DIR", home / ".local/share/blocker/worked")
    monkeypatch.setattr(bwrap, "CONFIG_DIR", home / ".config/blocker/bwrap")
    monkeypatch.setattr(bwrap, "SANDBOX_HOMES_DIR", home / ".local/share/blocker/homes")
    monkeypatch.setattr(bwrap, "USER_APPS_DIR", home / ".local/share/applications")
    monkeypatch.setattr(autostart_intel, "USER_AUTOSTART_DIR", home / ".config/autostart")
    monkeypatch.setattr(dbus_services, "USER_DIR", home / ".local/share/dbus-1/services")
    monkeypatch.setattr(dbus_services, "_reload", lambda: None)
    monkeypatch.setattr(gsettings, "STORE", home / ".local/share/blocker/gsettings")
    monkeypatch.setattr(gsettings, "SCHEMAS", home / "schemas")
    monkeypatch.setattr(bwrap, "WRAPPER_BIN", home / ".local/bin/blocker-bwrap-exec")
    monkeypatch.setattr(bwrap, "LOG_DIR", home / ".local/state/blocker/logs")
    monkeypatch.setattr(scan_cache, "CACHE_DIR", home / ".cache/blocker")
    monkeypatch.setattr(package_files, "TAGALONG", home / ".config/tagalong/repos.toml")
    monkeypatch.setattr(userns, "RESTRICTED", home / "proc-restrict-userns")  # whatever Ubuntu runs CI
    monkeypatch.setattr(enforce_advisor, "PROFILE_SEEN_PATH", home / ".local/share/blocker/profile_seen.json")
    monkeypatch.setattr(net_intel, "OBSERVED_CACHE_PATH", home / ".local/share/blocker/network_observed.json")
    monkeypatch.setattr(unused_apps, "APP_SEEN_PATH", home / ".local/share/blocker/app_seen.json")
    monkeypatch.setattr(unused_apps, "KAM_DB_PATH", home / ".local/share/kactivitymanagerd/resources/database")
    monkeypatch.setattr(unused_apps, "APPIMAGE_DIRS", ())
    monkeypatch.setattr(unused_apps, "FLATPAK_SYSTEM_DIR", home / "var-lib-flatpak")
    monkeypatch.setattr(unused_apps, "FLATPAK_USER_DIR", home / ".local/share/flatpak")
    monkeypatch.setattr(unused_apps, "MOUNTS_PATH", home / "proc-mounts")
    monkeypatch.setattr(unused_apps, "discover_flatpaks", list)
    monkeypatch.setattr(unused_apps, "scan_active_flatpaks", set)
    monkeypatch.setattr(media_intel, "SEEN_PATH", home / ".local/share/blocker/media_seen.json")
    monkeypatch.setattr(media_intel, "WIREPLUMBER_STREAMS", home / ".local/state/wireplumber/stream-properties")
    monkeypatch.setattr(media_intel, "_pw_dump", list)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)  # nor may it talk to the real desktop
    monkeypatch.setattr(sync_bundle, "SYNC_CONFIG_PATH", home / ".config/blocker/sync.json")
    monkeypatch.setattr(suggestions, "INBOX_DIR", home / ".local/share/blocker/suggestions")
    monkeypatch.setattr(suggestions, "AI_CONFIG_PATH", home / ".config/blocker/ai.json")
    monkeypatch.setenv("BLOCKER_DB_PATH", str(home / ".local/share/blocker/history.db"))
    return home


@pytest.fixture(autouse=True)
def _no_host_audit_log(tmp_path, monkeypatch):
    """Tests never see the machine's auditd or journal: no daemon, no log, nothing cached between tests."""
    from blocker import settings
    from blocker.backends import audit_log, log_digest, rule_shapes

    monkeypatch.setattr(log_digest, "DIGEST_PATH", tmp_path / "home/.local/share/blocker/apparmor_digest.json")
    monkeypatch.setattr(log_digest, "_read_journal", lambda digest, days: [])
    monkeypatch.setattr(log_digest, "background_enabled", lambda: False)
    monkeypatch.setattr(settings, "SETTINGS_PATH", tmp_path / "home/.config/blocker/settings.json")
    log_digest._cache.clear()

    monkeypatch.setattr(audit_log, "AUDIT_DIR", tmp_path / "var-log-audit")
    monkeypatch.setattr(audit_log, "AUDITD_PIDS", (tmp_path / "auditd.pid",))
    monkeypatch.setattr(audit_log, "auditd_running", lambda: False)
    monkeypatch.setattr(audit_log, "AUDITD_CONF", tmp_path / "auditd.conf")
    audit_log._cache.clear()
    # nor the host's network interfaces (trusted networks), unless a test supplies some
    from blocker.backends import networks

    monkeypatch.setattr(networks, "_ip_json", lambda *args: [])
    networks._cache.clear()
    # suggested-rule shaping reads the host's tunables and abstractions: tests get an empty apparmor.d
    monkeypatch.setattr(rule_shapes, "APPARMOR_ROOT", tmp_path / "etc-apparmor.d")
    rule_shapes._defined_variables.cache_clear()
    yield
    audit_log._cache.clear()
    rule_shapes._defined_variables.cache_clear()


@pytest.fixture(autouse=True)
def _no_real_service(tmp_path, monkeypatch):
    """An installed Blocker must not get calls (or show password prompts) from the tests."""
    from blocker import preferences
    from blocker.backends import app_link, missing_files, netmon_client, privileged_client
    from blocker.helper import privileged_apply

    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: None if _for_root(cmd) else _which(cmd, *a, **k))
    monkeypatch.setattr(privileged_client, "SYSTEM_HELPER_BIN", Path("/nonexistent/blocker-apply"))
    monkeypatch.delenv(privileged_client.DEV_HELPER_ENV, raising=False)
    monkeypatch.setattr(privileged_apply, "journal_log", lambda *a, **k: None)
    monkeypatch.setattr(missing_files, "WATCH_PATH", Path("/nonexistent/files"))
    monkeypatch.setattr(missing_files, "folder", lambda: tmp_path / "run" / "missing")
    run = Path(tempfile.mkdtemp(prefix="blocker-run"))  # (socket paths must stay short)
    monkeypatch.setattr(app_link, "socket_path", lambda: run / "app.sock")
    monkeypatch.setattr(preferences, "AUTOSTART", tmp_path / "home/.config/autostart/blocker.desktop")
    monkeypatch.setenv("BLOCKER_NO_SERVICE", "1")
    monkeypatch.setattr(netmon_client, "SOCKET_PATH", Path("/nonexistent/socket"))
    monkeypatch.setattr(netmon_client, "UNIT_FILES", ())
    monkeypatch.setattr(netmon_client, "_cache", (-1000.0, {}))
    yield
    shutil.rmtree(run, ignore_errors=True)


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


@pytest.fixture
def qt(monkeypatch):
    """The Qt application, without a screen."""
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    app = widgets.QApplication.instance() or widgets.QApplication([])
    yield app
    app.setQuitOnLastWindowClosed(True)


_ENTITY = re.compile(r"&(?:#x?[0-9a-fA-F]+|amp|lt|gt|quot|apos|nbsp);")


@pytest.fixture(autouse=True)
def _no_markup_shown_as_text(monkeypatch):
    """A label that shows `&#x27;` got escaped text that Qt doesn't take for markup. Every UI test looks for it."""
    try:
        from PySide6 import QtWidgets as widgets
        from PySide6.QtCore import Qt
        from PySide6.QtGui import Qt as QtText
    except ImportError:
        yield
        return
    wrong: list[str] = []
    set_text = widgets.QLabel.setText

    def checked(label, text: str) -> None:
        set_text(label, text)
        kind = label.textFormat()
        plain = kind == Qt.TextFormat.PlainText or (kind == Qt.TextFormat.AutoText and not QtText.mightBeRichText(text))
        if plain and _ENTITY.search(text):
            wrong.append(text)

    monkeypatch.setattr(widgets.QLabel, "setText", checked)
    yield
    assert not wrong, f"shown with the escapes in it: {wrong}"
