"""blocker-core (no Qt) and blocker (the Qt app) ship from one source tree: the core must import and
run with PySide6 out of reach, and every package format must split the same files."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from blocker import selfcheck

ROOT = Path(__file__).resolve().parent.parent
PACKAGING = ROOT / "packaging"

# Runs in a fresh interpreter where importing PySide6 or shiboken6 fails, as on a server with
# only blocker-core installed.
NO_QT = """
import importlib.abc, sys

class NoQt(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in ("PySide6", "shiboken6"):
            raise ModuleNotFoundError(f"No module named {name!r}", name=name)
        return None

sys.meta_path.insert(0, NoQt())
from blocker import cli, selfcheck
failures = selfcheck.check_core()
assert not failures, failures
assert cli.main(["--version"]) == 0
assert not [m for m in sys.modules if m.startswith(("PySide6", "shiboken6"))]
print("core OK")
"""


def test_core_modules_leave_out_the_gui() -> None:
    names = selfcheck.core_modules()
    assert not [n for n in names if n == "blocker.app" or n.startswith("blocker.ui")]
    assert {"blocker.cli", "blocker.plan", "blocker.backends.bwrap", "blocker.helper.privileged_apply"} <= set(names)


def test_core_imports_and_runs_without_qt() -> None:
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    out = subprocess.run(
        [sys.executable, "-c", NO_QT], capture_output=True, text=True, env=env, check=False, timeout=120
    )
    assert out.returncode == 0, out.stderr
    assert "core OK" in out.stdout


def _need(path: Path) -> str:
    if not path.is_file():
        pytest.skip(f"{path.relative_to(ROOT)} isn't in this source tree")
    return path.read_text(encoding="utf-8")


def test_arch_package_is_split() -> None:
    pkgbuild = _need(PACKAGING / "arch" / "PKGBUILD")
    assert re.search(r"^pkgname=\(blocker-core blocker\)$", pkgbuild, re.M)
    core = pkgbuild.split("package_blocker-core()")[1].split("package_blocker()")[0]
    gui = pkgbuild.split("package_blocker()")[1]
    assert "pyside6" not in core
    assert '"blocker-core=$pkgver-$pkgrel"' in gui
    assert "pyside6" in gui


def test_debian_package_is_split() -> None:
    control = _need(PACKAGING / "debian" / "control")
    stanzas = {m.group(1): m.group(0) for m in re.finditer(r"^Package: (\S+)\n(?:.+\n?)+", control, re.M)}
    assert set(stanzas) == {"blocker-core", "blocker"}
    assert "pyside6" not in stanzas["blocker-core"]
    assert "blocker-core (= ${binary:Version})" in stanzas["blocker"]


def test_rpm_package_is_split() -> None:
    spec = _need(PACKAGING / "rpm" / "blocker.spec")
    core = spec.split("%package core")[1].split("%description core")[0]
    assert "pyside6" not in core.lower()
    assert "Requires:       %{name}-core = %{version}-%{release}" in spec
    assert "%files core" in spec


def test_every_format_ships_every_page_of_the_docs() -> None:
    files = (
        "arch/make-source.sh",
        "arch/PKGBUILD",
        "rpm/blocker.spec",
        "debian/blocker-core.docs",
        "../pyproject.toml",
    )
    if not all((PACKAGING / f).exists() for f in files):
        pytest.skip("needs the whole source tree")
    for f in files:
        assert "docs/*.md" in (PACKAGING / f).read_text(encoding="utf-8"), f
