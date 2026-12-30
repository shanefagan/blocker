"""Login autostart entries of sandboxed apps: started through Blocker's sandbox runner too.

Wrapping an app's menu launcher doesn't cover the copy that starts at login from
~/.config/autostart or /etc/xdg/autostart, so an app set to `sandbox: every-launch` could still
start outside its sandbox every time you log in. Blocker rewrites the entry's Exec to go through
`blocker-bwrap-exec`, keeping the entry's own arguments (`--silent`, `--minimized`):

- a user entry (~/.config/autostart/X.desktop) is changed in place, and the original Exec is kept
  in X-Blocker-Orig-Exec to put back;
- a system entry (/etc/xdg/autostart/X.desktop) gets a user copy of the same name, which XDG
  autostart reads instead, marked X-Blocker-Autostart-Copy=true so unwrapping deletes it.

Only an entry that runs the app's own program is wrapped: the runner starts the app's saved
sandbox command, so a different helper program can't go through it.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from pathlib import Path

from blocker.backends import autostart_intel
from blocker.backends.launcher_exec import (
    ORIG_KEY,
    TRY_KEY,
    WRAP_KEY,
    app_of,
    main_keys,
    own_program_args,
    try_exec,
    wrapped,
)
from blocker.models import BackgroundHelperEntry, DesktopApp

COPY_KEY = "X-Blocker-Autostart-Copy"


@dataclass(frozen=True)
class AutostartChange:
    path: Path
    existed: bool
    before: str
    after: str  # "" when the file was deleted


def wrappable(app: DesktopApp) -> list[BackgroundHelperEntry]:
    """The app's enabled autostart entries that run its own program and aren't wrapped yet."""
    return [
        h
        for h in app.background_helpers
        if h.kind == "autostart"
        and h.enabled
        and not h.bwrap_wrapped
        and own_program_args(app.exec_line, h.exec_line) is not None
    ]


def _entry_lines(text: str, exec_line: str, extra: dict[str, str], drop: tuple[str, ...]) -> str:
    """`text` with the main entry's Exec replaced and `extra` keys set (others in `drop` removed)."""
    out: list[str] = []
    in_main = done = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            if in_main and not done:
                out.extend(f"{k}={v}" for k, v in extra.items())
                done = True
            in_main = s == "[Desktop Entry]"
            out.append(line)
            continue
        if in_main:
            key = s.split("=", 1)[0].strip()
            if key in drop or key in extra:
                continue
            if key == "Exec":
                out.append(f"Exec={exec_line}")
                continue
        out.append(line)
    if in_main and not done:
        out.extend(f"{k}={v}" for k, v in extra.items())
    return "\n".join(out) + "\n"


def wrap(app: DesktopApp, entry: BackgroundHelperEntry, runner: str) -> AutostartChange | None:
    """Write the wrapped entry; None when it doesn't run the app's own program."""
    args = own_program_args(app.exec_line, entry.exec_line)
    if args is None:
        return None
    src = Path(entry.source_path)
    dest = autostart_intel.USER_AUTOSTART_DIR / entry.name
    existed = dest.is_file()
    before = dest.read_text(encoding="utf-8", errors="replace") if existed else ""
    base = before if existed else src.read_text(encoding="utf-8", errors="replace")
    new_exec = wrapped(runner, app.app_id, entry.exec_line, args, files=False)
    extra = {WRAP_KEY: "true", ORIG_KEY: entry.exec_line}
    if not existed:
        extra[COPY_KEY] = "true"  # a user copy of a system entry: unwrapping deletes it
    if "TryExec" not in main_keys(base):
        extra |= try_exec(entry.exec_line)
    after = _entry_lines(base, new_exec, extra, (WRAP_KEY, ORIG_KEY, COPY_KEY))
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".blocker-tmp")
    tmp.write_text(after, encoding="utf-8")
    tmp.replace(dest)
    return AutostartChange(dest, existed, before, after)


def unwrap_file(path: Path) -> AutostartChange | None:
    """Put back a wrapped entry: restore its Exec, or delete Blocker's copy of a system entry."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    keys = main_keys(text)
    if keys.get(WRAP_KEY, "").lower() != "true":
        return None
    if keys.get(COPY_KEY, "").lower() == "true":
        path.unlink()
        return AutostartChange(path, True, text, "")
    orig = keys.get(ORIG_KEY, "")
    if not orig:
        return None  # wrapped by hand, or by something else: leave it
    ours = ("TryExec", TRY_KEY) if TRY_KEY in keys else ()
    after = _entry_lines(text, orig, {}, (WRAP_KEY, ORIG_KEY, COPY_KEY, *ours))
    tmp = path.with_suffix(".blocker-tmp")
    tmp.write_text(after, encoding="utf-8")
    tmp.replace(path)
    return AutostartChange(path, True, text, after)


def wrapped_files(app_id: str) -> list[Path]:
    """User autostart entries Blocker wrapped for this app."""
    out = []
    folder = autostart_intel.USER_AUTOSTART_DIR
    with contextlib.suppress(OSError):
        for p in sorted(folder.glob("*.desktop")):
            with contextlib.suppress(OSError):
                text = p.read_text(encoding="utf-8", errors="replace")
                if f"{WRAP_KEY}=true" in text and app_of(main_keys(text).get("Exec", "")) == app_id:
                    out.append(p)
    return out


def _record(app_id: str, title: str, change: AutostartChange, db) -> None:
    from blocker.backends.bwrap import profile_path_for
    from blocker.backends.history_db import HistoryDB

    prof = profile_path_for(app_id)
    text = prof.read_text(encoding="utf-8", errors="replace") if prof.exists() else ""
    (db or HistoryDB()).record_bwrap_change(
        app_id=app_id,
        title=title,
        profile_file=prof,
        existed_before=prof.exists(),
        before_profile_json=text,
        after_profile_json=text,
        desktop_file=change.path,
        desktop_existed_before=change.existed,
        before_desktop_text=change.before,
        after_desktop_text=change.after,
    )


def wrap_autostart(app: DesktopApp, *, record_history: bool = True, db=None) -> list[AutostartChange]:
    """Wrap every autostart entry that starts this app's own program at login."""
    from blocker.backends.bwrap import _resolve_bwrap_exec_command

    entries = wrappable(app)
    if not entries:
        return []
    runner = _resolve_bwrap_exec_command()
    done = []
    for entry in entries:
        change = wrap(app, entry, runner)
        if change is None:
            continue
        done.append(change)
        if record_history:
            _record(app.app_id, f"Sandboxed {app.name}'s login autostart ({entry.name})", change, db)
    return done


def unwrap_autostart(app_id: str, *, record_history: bool = True, db=None) -> list[AutostartChange]:
    """Put back every autostart entry Blocker wrapped for this app."""
    done = []
    for path in wrapped_files(app_id):
        change = unwrap_file(path)
        if change is None:
            continue
        done.append(change)
        if record_history:
            _record(app_id, f"Login autostart {path.name} starts outside the sandbox again", change, db)
    return done
