"""Client for Blocker's eBPF network monitor: the always-on service, or one that ends with the app."""

from __future__ import annotations

import json
import shutil
import socket
import sys
from pathlib import Path

from PySide6.QtCore import QObject, QProcess, QSocketNotifier, QThread, QTimer, Signal

from blocker.backends import netmon_client
from blocker.backends.net_intel import record_ebpf_observed_exes
from blocker.models import EbpfExeTraffic

SYSTEM_MONITOR_BIN = Path("/usr/lib/blocker/blocker-ebpf-monitor")
LOCAL_MONITOR_SCRIPT = Path(__file__).resolve().parents[1] / "helper" / "ebpf_monitor.py"


class _SwitchWorker(QThread):
    """Turns the service on or off without blocking the window while Polkit asks for a password."""

    def __init__(self, enabled: bool, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.enabled = enabled
        self.message = ""
        self.ok = False

    def run(self) -> None:
        res = netmon_client.set_always_on(self.enabled)
        self.ok, self.message = res.ok, res.message


class EbpfMonitorClient(QObject):
    """Live traffic from the always-on service when it runs, else from a monitor that pkexec starts
    and that ends with the app."""

    stateChanged = Signal(bool, str)  # (running, status_message)
    trafficUpdated = Signal()  # emitted each 1s eBPF tick

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._proc: QProcess | None = None
        self._sock: socket.socket | None = None
        self._notifier: QSocketNotifier | None = None
        self._switch: _SwitchWorker | None = None
        self._running = False
        self._resting = False
        self._buffer = b""
        self._by_exe: dict[str, EbpfExeTraffic] = {}
        self._newly_seen_exes: set[str] = set()

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def always_on(self) -> bool:
        """Connected to the service, which goes on counting when the app closes."""
        return self._sock is not None or self._resting

    def connect_service(self) -> bool:
        """Listen to the always-on monitor if it runs. Needs no password."""
        if self._sock is not None or self._proc is not None or not netmon_client.running():
            return self._sock is not None
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(0.5)
            sock.connect(str(netmon_client.SOCKET_PATH))
            sock.setblocking(False)
        except OSError:
            sock.close()
            return False
        self._buffer = b""
        self._sock = sock
        self._notifier = QSocketNotifier(sock.fileno(), QSocketNotifier.Type.Read, self)
        self._notifier.activated.connect(self._on_socket)
        return True

    def rest(self) -> None:
        """Nobody sees the numbers: hang up, so that the service looks every ten seconds and not every one."""
        if self._sock is not None:
            running = self._running
            self._disconnect_service()
            self._running, self._resting = running, True

    def resume(self) -> None:
        if not self._resting:
            return
        self._resting = False
        if not self.connect_service():  # it was turned off in the meantime
            self._running = False
            self.stateChanged.emit(False, "Off")

    def _disconnect_service(self) -> None:
        if self._notifier is not None:
            self._notifier.setEnabled(False)
            self._notifier.deleteLater()
            self._notifier = None
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        self._running = False

    def _on_socket(self) -> None:
        if self._sock is None:
            return
        try:
            data = self._sock.recv(1 << 20)
        except BlockingIOError:
            return
        except OSError:
            data = b""
        if data:
            self._read(data)
        else:  # the service stopped
            self._disconnect_service()
            self.stateChanged.emit(False, "Off")

    def set_always_on(self, enabled: bool) -> None:
        """Turn the service on or off (asks for a password), then follow it."""
        if self._switch is not None:
            return
        if enabled:
            self.stop()
        self._switch = _SwitchWorker(enabled, self)
        self._switch.finished.connect(self._on_switched)
        self.stateChanged.emit(self._running, "Authenticating via Polkit…")
        self._switch.start()

    def _on_switched(self) -> None:
        worker, self._switch = self._switch, None
        if worker is None:
            return
        if worker.ok and worker.enabled:
            QTimer.singleShot(1500, self.connect_service)  # its socket opens once the programs are loaded
        elif not worker.ok:
            self.stateChanged.emit(self._running, worker.message)
        worker.deleteLater()

    def wait(self) -> None:
        if self._switch is not None:
            self._switch.wait(5000)

    @property
    def traffic_by_exe(self) -> dict[str, EbpfExeTraffic]:
        return dict(self._by_exe)

    @property
    def total_rates(self) -> tuple[float, float]:
        tx = sum(t.tx_rate_bps for t in self._by_exe.values())
        rx = sum(t.rx_rate_bps for t in self._by_exe.values())
        return tx, rx

    def start(self) -> None:
        if self._proc is not None:
            return
        pkexec = shutil.which("pkexec")
        if not pkexec:
            self.stateChanged.emit(False, "pkexec not found (install polkit)")
            return

        proc = QProcess(self)
        proc.readyReadStandardOutput.connect(self._on_stdout)
        proc.finished.connect(self._on_finished)

        if SYSTEM_MONITOR_BIN.is_file():
            proc.start(pkexec, [str(SYSTEM_MONITOR_BIN)])
        else:
            proc.start(pkexec, [sys.executable, str(LOCAL_MONITOR_SCRIPT)])

        self._proc = proc
        self.stateChanged.emit(False, "Authenticating via Polkit…")

    def stop(self) -> None:
        """End the app's own monitor (its hooks detach at once), or stop listening to the service."""
        self._resting = False
        if self._sock is not None:
            self._disconnect_service()
            return
        if self._proc is None:
            return
        proc = self._proc
        self._proc = None
        self._running = False
        proc.closeWriteChannel()
        if not proc.waitForFinished(800):
            proc.terminate()
            if not proc.waitForFinished(500):
                proc.kill()
        self.stateChanged.emit(False, "Stopped (hooks detached)")

    def _on_stdout(self) -> None:
        if self._proc is None:
            return
        self._read(bytes(self._proc.readAllStandardOutput()))

    def _read(self, data: bytes) -> None:
        self._buffer += data
        while b"\n" in self._buffer:
            line, self._buffer = self._buffer.split(b"\n", 1)
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue

            mtype = msg.get("type")
            if mtype == "ready":
                self._running = True
                how = "Always on" if self.always_on else "Active (runs only while Blocker is open)"
                self.stateChanged.emit(True, how)
            elif mtype == "error":
                self._running = False
                self.stateChanged.emit(False, f"eBPF error: {msg.get('message', 'unknown')}")
            elif mtype == "tick":
                exes_raw = msg.get("exes", {})
                updated: dict[str, EbpfExeTraffic] = {}
                fresh_exes: list[str] = []
                for exe, d in exes_raw.items():
                    tx_b = int(d.get("tx_bytes", 0))
                    rx_b = int(d.get("rx_bytes", 0))
                    updated[exe] = EbpfExeTraffic(
                        tx_bytes=tx_b,
                        rx_bytes=rx_b,
                        tx_pkts=int(d.get("tx_pkts", 0)),
                        rx_pkts=int(d.get("rx_pkts", 0)),
                        tx_rate_bps=float(d.get("tx_rate", 0.0)),
                        rx_rate_bps=float(d.get("rx_rate", 0.0)),
                        unit=str(d.get("unit", "")),
                    )
                    if (tx_b + rx_b) > 0 and exe not in self._newly_seen_exes:
                        self._newly_seen_exes.add(exe)
                        fresh_exes.append(exe)

                if fresh_exes:
                    record_ebpf_observed_exes(fresh_exes)
                self._by_exe = updated
                self.trafficUpdated.emit()

    def _on_finished(self, exit_code: int, _status) -> None:
        was_running = self._running
        self._running = False
        self._proc = None
        if exit_code in (126, 127):
            self.stateChanged.emit(False, "Authentication cancelled")
        elif was_running or exit_code == 0:
            self.stateChanged.emit(False, "Off (runs only while enabled)")
        else:
            self.stateChanged.emit(False, f"Monitor exited ({exit_code})")
