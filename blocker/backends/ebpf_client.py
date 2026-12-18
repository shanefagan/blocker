"""Client controller for Blocker's optional ephemeral eBPF live network monitor."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

from PySide6.QtCore import QObject, QProcess, Signal

from blocker.backends.net_intel import record_ebpf_observed_exes
from blocker.models import EbpfExeTraffic

SYSTEM_MONITOR_BIN = Path("/usr/lib/blocker/blocker-ebpf-monitor")
LOCAL_MONITOR_SCRIPT = Path(__file__).resolve().parents[1] / "helper" / "ebpf_monitor.py"


class EbpfMonitorClient(QObject):
    """Manages the Polkit-launched ephemeral eBPF monitor tied strictly to the GUI session."""

    stateChanged = Signal(bool, str)  # (running, status_message)
    trafficUpdated = Signal()  # emitted each 1s eBPF tick

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._proc: QProcess | None = None
        self._running = False
        self._buffer = ""
        self._by_exe: dict[str, EbpfExeTraffic] = {}
        self._newly_seen_exes: set[str] = set()

    @property
    def is_running(self) -> bool:
        return self._running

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
        """Close stdin pipe so the eBPF helper immediately detaches tracepoints and exits."""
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
        chunk = bytes(self._proc.readAllStandardOutput()).decode("utf-8", errors="replace")
        self._buffer += chunk
        while "\n" in self._buffer:
            line, self._buffer = self._buffer.split("\n", 1)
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
                self.stateChanged.emit(True, "Active (raw_tp/sock_send_length + sock_recv_length)")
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
