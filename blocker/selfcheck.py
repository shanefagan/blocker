"""Offscreen install & import verification (`blocker --check-install`), used by CI and smoke tests."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from blocker import __version__


def blocker_version() -> str:
    return __version__


def check_install() -> int:
    """Import every module and instantiate MainWindow offscreen without requiring a display."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication

        from blocker import cli, suggestion_apply, suggestions, xdg_dirs
        from blocker.backends import (
            apparmor,
            autostart_intel,
            bwrap,
            desktop_apps,
            display_intel,
            ebpf_client,
            enforce_advisor,
            firewall,
            firewalld,
            flow_graph,
            history_db,
            landlock,
            log_tuner,
            net_intel,
            polkit,
            portal_intel,
            priv_intel,
            privileged_client,
            profile_cloner,
            sandbox_launch,
            sandbox_probe,
            seccomp_filter,
            sync_bundle,
            system_posture,
            ufw,
        )
        from blocker.helper import ebpf_monitor, privileged_apply
        from blocker.ui.main_window import MainWindow

        _ = (
            cli,
            suggestion_apply,
            suggestions,
            sandbox_probe,
            xdg_dirs,
            firewall,
            firewalld,
            landlock,
            privileged_client,
            sandbox_launch,
            seccomp_filter,
            apparmor,
            autostart_intel,
            bwrap,
            desktop_apps,
            display_intel,
            ebpf_client,
            ebpf_monitor,
            enforce_advisor,
            flow_graph,
            history_db,
            log_tuner,
            net_intel,
            polkit,
            portal_intel,
            priv_intel,
            privileged_apply,
            profile_cloner,
            sync_bundle,
            system_posture,
            ufw,
        )
        icon_path = Path(__file__).resolve().parent / "icons" / "blocker.svg"
        if not icon_path.is_file():
            sys.stderr.write(f"missing icon: {icon_path}\n")
            return 1

        app = QApplication.instance() or QApplication(["blocker", "--check-install"])
        win = MainWindow()
        win._shutdown_workers()
        win.close()
        _ = app
        return 0
    except Exception as exc:  # noqa: BLE001 - report any broken module or Qt plugin on stderr
        sys.stderr.write(f"blocker --check-install failed: {exc}\n")
        return 1
