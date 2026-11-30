# Contributing to Blocker

Contributions, bug reports, and packaging improvements are welcome.

## Development Setup

Blocker targets Python 3.12+ and uses system **PySide6** with a local `uv` virtualenv for dev tooling (`ruff`, `bandit`, `pytest`):

```bash
just dev          # creates .venv with --system-site-packages + installs dev tools
just run          # launch Blocker from source
```

## Before Opening a Pull Request

Run the full check suite (identical to GitHub Actions CI):

```bash
just fmt          # auto-fix lint and format with ruff
just check        # ruff lint + format check, bandit security scan, pytest, --check-install
```

If you changed packaging files, also verify the Arch package build:

```bash
just arch
just clean
```

## Guidelines

- **Keep the UI responsive**: Run subprocesses (`pkexec`, `pacman`, `journalctl`, full scans) on background `QThread` workers rather than the Qt GUI thread.
- **Keep privileged code minimal and auditable**: Any change to `blocker/helper/privileged_apply.py` or `packaging/com.performativenonsense.blocker.policy` must maintain strict path and argument allowlists and include unit tests in `tests/test_blocker.py`.
- **Respect upstream profile licenses**: When modifying AppArmor profiles, preserve existing upstream copyright and `GPL-2.0-only` headers verbatim.
- **Version synchronization**: Never hand-edit version strings in only one file — use `just bump <version> "<summary>"` (verified by `tests/test_versions.py`).
- **Commit messages**: Write clear, concise commit messages explaining *why* a change was made.
