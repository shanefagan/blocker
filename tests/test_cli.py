"""Qt-free CLI: argparse dispatch, dry-run imports, lint, signed bundles."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys

import pytest

from blocker import cli, exits
from blocker.backends import bwrap


def test_blockerctl_without_action_prints_help(capsys) -> None:
    assert cli.main([]) == exits.USAGE
    assert "usage: blockerctl" in capsys.readouterr().out


def test_flags_no_longer_match_by_substring() -> None:
    # Unrelated command flag passed after an argument must fail rather than execute a second command
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["import-rules", "x", "--history"])
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(cli.normalize_argv(["--import-rules", "x", "--history"]))


def test_blocker_command_dispatch_and_legacy_compat(capsys) -> None:
    from blocker import app

    assert app.main(["blocker", "version"]) == 0
    assert "blocker " in capsys.readouterr().out
    assert cli.is_cli_argv(["unused", "20"]) is True
    assert cli.is_cli_argv(["--page", "unused"]) is False
    assert cli.is_cli_argv(["-platform", "offscreen", "--page", "unused"]) is False
    assert cli.normalize_argv(["--unused", "20", "--json"]) == ["unused", "20", "--json"]
    assert cli.normalize_argv(["--unused", "--json"]) == ["unused", "--json"]
    assert cli.normalize_argv(["--revert-last", "--force"]) == ["revert", "last", "--force"]
    assert cli.normalize_argv(["--digest"]) == ["digest"]
    # Running the legacy switch directly still dispatches properly
    assert cli.main(["--version"]) == 0
    assert "blocker " in capsys.readouterr().out
    # Help shows subcommands instead of unrelated switches
    help_txt = cli.build_parser("blockerctl").format_help()
    assert "COMMAND" in help_txt and "unused" in help_txt
    assert "--sign-key" not in help_txt  # lives only on export-rules --help


def test_cli_never_imports_qt() -> None:
    code = "import sys; sys.modules['PySide6'] = None; import blocker.cli, blocker.app; print('ok')"
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert res.stdout.strip() == "ok", res.stderr


def test_import_is_a_dry_run_by_default(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("BLOCKER_DB_PATH", str(tmp_path / "h.db"))
    monkeypatch.setattr(bwrap, "CONFIG_DIR", tmp_path / "bwrap")
    bundle = {
        "schema_version": 1,
        "hostname": "laptop",
        "bwrap_profiles": {
            "evil.app.json": json.dumps({"app_id": "evil.app", "custom_args": ["--bind", "/", "/"]}),
            "good.app.json": json.dumps({"app_id": "good.app", "share_net": False}),
        },
    }
    src = tmp_path / "bundle.json"
    src.write_text(json.dumps(bundle))
    assert cli.main(["import", str(src)]) == 0
    out = capsys.readouterr().out
    assert "Dry run" in out and "[danger] Custom bwrap arguments" in out
    assert not (tmp_path / "bwrap").exists()  # nothing written

    assert cli.main(["import", str(src), "--yes"]) == 0
    out = capsys.readouterr().out
    assert "Skipped Bubblewrap profile evil.app" in out
    assert (tmp_path / "bwrap" / "good.app.json").exists()
    assert not (tmp_path / "bwrap" / "evil.app.json").exists()


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="ssh-keygen not installed")
def test_signed_bundle_round_trip(tmp_path) -> None:
    key = tmp_path / "id"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"blocker {(tmp_path / 'id.pub').read_text()}")
    f = tmp_path / "rules.json"
    f.write_text("{}")
    cli.sign_file(f, key)
    assert cli.verify_file(f, signers, "blocker")
    f.write_text('{"tampered": true}')
    assert not cli.verify_file(f, signers, "blocker")
