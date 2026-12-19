"""Install verification (`blockerctl --check-install`, `blocker --check-install`), used by CI and
the package smoke tests.

Blocker ships as two packages: blocker-core (everything Qt-free: blockerctl, the root helper,
the sandbox launcher, policies, plans, the MCP server) and blocker (the Qt app). The core check
imports every module outside `blocker.ui` with PySide6 out of reach; the GUI check runs when the
app is installed and builds the main window offscreen.
"""

from __future__ import annotations

import importlib
import importlib.util
import os
import pkgutil
import sys
from pathlib import Path

import blocker
from blocker import __version__

GUI_MODULES = ("blocker.app", "blocker.ui")  # what the blocker package adds on top of blocker-core
OPTIONAL_DEPS = ("mcp",)  # extras a module may import lazily; their absence isn't a broken install


def blocker_version() -> str:
    return __version__


def core_modules() -> list[str]:
    """Every module that blocker-core installs (all of `blocker` but the GUI). Walks the files
    rather than importing packages, so `blocker.ui` is never imported to find out what's in it."""
    names: list[str] = []

    def walk(paths: list[str], prefix: str) -> None:
        for info in pkgutil.iter_modules(paths, prefix):
            if info.name in GUI_MODULES or info.name.endswith(".__main__"):
                continue
            names.append(info.name)
            if info.ispkg:
                finder_path = getattr(info.module_finder, "path", "")
                walk([str(Path(finder_path) / info.name.rpartition(".")[2])], f"{info.name}.")

    walk(list(blocker.__path__), "blocker.")
    return sorted(names)


def gui_installed() -> bool:
    return importlib.util.find_spec("blocker.ui") is not None


def check_core() -> list[str]:
    """Import every core module; returns the failures (module: error)."""
    failures = []
    for name in core_modules():
        try:
            importlib.import_module(name)
        except ModuleNotFoundError as exc:
            if exc.name not in OPTIONAL_DEPS:
                failures.append(f"{name}: {exc}")
        except Exception as exc:  # noqa: BLE001 - any broken module is a failed install
            failures.append(f"{name}: {exc}")
    return failures


def check_gui() -> list[str]:
    """Build the main window offscreen (needs PySide6 and the blocker package)."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication

        from blocker.ui.main_window import MainWindow

        icon_path = Path(blocker.__file__).resolve().parent / "icons" / "blocker.svg"
        if not icon_path.is_file():
            return [f"missing icon: {icon_path}"]
        app = QApplication.instance() or QApplication(["blocker", "--check-install"])
        win = MainWindow()
        win._shutdown_workers()
        win.close()
        _ = app
    except Exception as exc:  # noqa: BLE001 - report any broken module or Qt plugin
        return [f"GUI: {exc}"]
    return []


def check_install(gui: bool | None = None) -> int:
    """0 when every core module imports, and (when the GUI is installed, or gui=True) the main
    window builds offscreen."""
    failures = check_core()
    want_gui = gui_installed() if gui is None else gui
    if want_gui:
        failures += check_gui()
    for line in failures:
        sys.stderr.write(f"check-install: {line}\n")
    if not failures:
        print(f"blocker {__version__}: core OK" + (", GUI OK" if want_gui else " (GUI not installed)"))
    return 1 if failures else 0
