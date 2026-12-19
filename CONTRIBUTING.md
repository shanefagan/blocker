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

If you changed packaging files, also build the packages for your distribution (`just arch`,
`just deb` or `just rpm`), or install it with `just install`, then `just clean`.

## Translating

Blocker uses gettext. To add a language:

```bash
just pot                        # refresh po/blocker.pot from the code
cp po/blocker.pot po/de.po      # or msgmerge an existing po/<lang>.po with the new template
# fill in the msgstr lines (Lokalize, Poedit or any text editor), then:
just mo                         # compiles to blocker/locale/de/LC_MESSAGES/blocker.mo
LANGUAGE=de just run            # check it
```

Commit both the `.po` and the `.mo` file. Keep `{placeholders}` exactly as they are; you may move
them within the sentence. Messages marked `python-brace-format` are filled with `str.format`.

In code, wrap user-visible text in `tr("...")` (or `trn(singular, plural, n)`) from `blocker.i18n`,
with named placeholders: `tr("Revoked {table} for {app}").format(table=t, app=a)`. Strings stored as
data and translated when shown (permission labels, for example) are marked with `N_("...")`. Machine
output (`--json`, the MCP server's fields) stays in English, and so do a plan's change and reason
lines, which are part of its digest. For English-only counts use `count(n, "change")` from
`blocker.i18n` rather than "change(s)".

## Guidelines

- **Keep the UI responsive**: Run subprocesses (`pkexec`, `pacman`, `journalctl`, full scans) on background `QThread` workers rather than the Qt GUI thread.
- **Keep privileged code minimal and auditable**: Any change to `blocker/helper/privileged_apply.py` or `packaging/com.performativenonsense.blocker.policy` must keep strict path and argument allowlists, with tests in `tests/test_privileged_helper.py`.
- **Respect upstream profile licenses**: When modifying AppArmor profiles, preserve existing upstream copyright and `GPL-2.0-only` headers verbatim.
- **Version synchronization**: Never hand-edit version strings in only one file — use `just bump <version> "<summary>"` (verified by `tests/test_versions.py`).
- **Commit messages**: Write clear, concise commit messages explaining *why* a change was made.
