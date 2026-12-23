"""The tests' own guard: nobody who runs them may see a password prompt or have their system changed."""

from __future__ import annotations

import shutil
import subprocess

import pytest

from blocker.backends import privileged_client


def _stand_in(folder):
    folder.mkdir(exist_ok=True)
    program = folder / "pkexec"
    program.write_text("#!/bin/sh\necho stand-in\n")
    program.chmod(0o755)
    return program


def test_nothing_is_run_as_root(monkeypatch):
    if not (
        real := next(
            (p for p in ("/usr/bin/pkexec", "/usr/bin/sudo", "/usr/bin/su", "/bin/su") if shutil.os.path.exists(p)), ""
        )
    ):
        pytest.skip("this machine has no program for it")
    with pytest.raises(pytest.fail.Exception, match="as root"):
        subprocess.run([real, "--version"], check=False)
    with pytest.raises(pytest.fail.Exception, match="as root"):
        subprocess.run([real.rsplit("/", 1)[1], "--version"], check=False)
    assert shutil.which(real) is None


def test_an_installed_blocker_is_not_asked():
    with pytest.raises(privileged_client.HelperUnavailableError):
        privileged_client.helper_command()


def test_a_stand_in_still_runs(tmp_path):
    out = subprocess.run([_stand_in(tmp_path / "bin")], capture_output=True, text=True, check=True).stdout
    assert out == "stand-in\n"
