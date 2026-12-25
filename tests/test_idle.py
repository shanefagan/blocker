"""What Blocker does while nobody looks at it: next to nothing. (tools/vm measures it, on real desktops.)"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def window(monkeypatch, tmp_path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from blocker.models import DesktopApp
    from blocker.ui import main_window

    monkeypatch.setenv("HOME", str(tmp_path))
    app = QApplication.instance() or QApplication([])
    win = main_window.MainWindow()
    win._init_timer.stop()
    win._cached_apps = [DesktopApp("a", "A", "", "", Path("/a.desktop"), "a", "a")]
    win.looks = []
    monkeypatch.setattr(main_window._NetTickWorker, "start", lambda self: win.looks.append(self))
    win.show()
    app.processEvents()
    yield win
    win._net_worker = None
    win.close()
    win.deleteLater()


def test_only_an_open_page_that_shows_the_network_reads_open_sockets(window):
    for page in range(window.stack.count()):
        window.looks.clear()
        window._net_worker = None
        window.switch_to_page(page)
        looks = window.stack.currentIndex() in (0, 1)  # (some pages aren't there on every system)
        window._on_ebpf_tick()
        assert len(window.looks) == looks, page
        window._net_worker = None
        window._on_ebpf_tick()  # a second later: too soon to look again
        assert len(window.looks) == looks, page


def test_a_page_catches_up_when_it_opens(window, monkeypatch):
    shown = []
    monkeypatch.setattr(window.radar_page, "set_data", lambda *a: shown.append("network"))
    monkeypatch.setattr(window.app_page, "refresh_network", lambda *a: shown.append("apps"))
    window.switch_to_page(0)
    window._apply_net_reports({})
    assert shown == ["apps"]
    window.switch_to_page(3)
    window._apply_net_reports({})
    assert shown == ["apps"]
    window.switch_to_page(1)
    window.switch_to_page(3)
    window.switch_to_page(1)
    assert shown == ["apps", "network"]


def test_new_traffic_leaves_what_you_are_editing_alone(window):
    from PySide6.QtWidgets import QLabel

    from blocker.models import AppNetworkReport, DesktopApp, NetExposure, UfwState

    window.switch_to_page(0)
    page = window.app_page
    apps = [DesktopApp(x, f"{x}.desktop", "", x.upper(), exec_line=x, binary_name=x) for x in "abc"]
    window._cached_apps = apps
    page.set_data(apps, [], UfwState())
    page.app_table.selectRow(1)
    key, choices = next((k, v) for k, v in page._perm_choices.items() if len(v) > 1)
    page._perm_pending[key] = choices[0]
    page.perm_apply_btn.setEnabled(True)
    selected = []
    page._on_app_selected = selected.append  # what reads all of the app again, and drops what isn't saved

    def tick(app_id: str, **report) -> None:
        window._apply_net_reports({app_id: AppNetworkReport(**report)})

    tick("b", exposure=NetExposure.LIVE, uses_network=True, listeners=[("tcp", "0.0.0.0", 8080)], signals=["one"])
    assert page.app_table.item(1, 2).text() == "Online" and page.net_badge.text() == "Online"
    assert "one" in page.net_detail_lbl.text()
    assert "8080/tcp" in page.inbound_layout.itemAt(0).widget().findChild(QLabel).text()
    tick("b", exposure=NetExposure.KNOWN, uses_network=True, signals=["two"])
    assert page.app_table.item(1, 2).text() == "Yes" and "two" in page.net_detail_lbl.text()

    page._sort_col, page._sort_desc = 2, True  # by network use: the order changes while you look
    tick("c", exposure=NetExposure.LIVE, uses_network=True)
    assert [a.app_id for a in page._filtered_apps] == ["c", "b", "a"]
    assert page.app_table.currentRow() == 1 and page._current_app is apps[1]
    page.filter_cb.blockSignals(True)
    page.filter_cb.setCurrentIndex(page.filter_cb.findData("live"))
    page.filter_cb.blockSignals(False)
    tick("c", exposure=NetExposure.LIVE, uses_network=True, signals=["three"])
    assert [a.app_id for a in page._filtered_apps] == ["c"] and page._current_app is apps[1]
    assert page._perm_pending == {key: choices[0]} and page.perm_apply_btn.isEnabled() and not selected


def test_a_window_nobody_sees_lets_the_monitor_rest(window, monkeypatch):
    from blocker.backends import netmon_client

    there, here = socket.socketpair()
    window.ebpf._sock, window.ebpf._running = here, True
    told = []
    window.ebpf.stateChanged.connect(lambda on, text: told.append(on))
    window._rest_if_unseen()
    assert window.ebpf._sock is here  # it is seen
    window.hide()
    window._on_ebpf_tick()
    assert not window.looks and window._rest_timer.isActive()
    window._rest_if_unseen()
    there.settimeout(1)
    assert there.recv(1) == b""  # hung up: the service looks less often with nobody connected
    assert window.ebpf.is_running and window.ebpf.always_on and not told  # nothing to tell: it goes on counting

    monkeypatch.setattr(netmon_client, "running", lambda: False)  # turned off in the meantime
    window.show()
    window._seen_or_not()
    assert not window.ebpf.is_running and told == [False]
    there.close()


def test_a_closed_window_gives_its_memory_back(monkeypatch):
    from blocker.ui import presence

    done = []
    monkeypatch.setattr(presence, "give_back_memory", lambda: done.append(1))
    waiting = type("P", (), {"window": object()})()
    presence.Presence._tidy(waiting)
    assert not done  # it was opened again
    waiting.window = None
    presence.Presence._tidy(waiting)
    assert done == [1]
    monkeypatch.undo()
    presence.give_back_memory()  # nothing to say, whatever the C library


def test_the_measuring_tool(tmp_path):
    if not (ROOT / "tools").is_dir():
        pytest.skip("tools/ isn't in this source tree")
    busy = tmp_path / "blocker-busy"
    busy.write_text("while True: pass\n")
    calm = tmp_path / "blocker-calm"
    calm.write_text("import time; time.sleep(30)\n")
    procs = [subprocess.Popen([sys.executable, str(p)]) for p in (busy, calm)]
    try:
        time.sleep(0.3)

        def idle(*limits: str) -> subprocess.CompletedProcess:
            argv = [sys.executable, str(ROOT / "tools/idle.py"), "0.5", *(f"--most={x}" for x in limits)]
            return subprocess.run(argv, capture_output=True, text=True, check=False)

        fine = idle("blocker-calm=5,100")
        assert fine.returncode == 0 and "blocker-calm" in fine.stdout and "OVER" not in fine.stdout, fine.stdout
        over = idle("blocker-busy=5,100", "blocker-calm=5,100")
        assert over.returncode == 1 and "OVER blocker-busy" in over.stdout, over.stdout
        assert "OVER blocker-calm" in idle("blocker-calm=5,1").stdout
        assert idle("blocker-gone=5,100").returncode == 1
    finally:
        for p in procs:
            p.kill()
            p.wait()
