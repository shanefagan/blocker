r"""Menu and autostart entries that start an app in its sandbox, and still start it without Blocker.

A wrapped entry starts Blocker's sandbox runner. If it named only the runner, uninstalling Blocker
would leave apps that don't start. So it looks first:

    /bin/sh -c "[ -x /usr/bin/blocker-bwrap-exec ] &&
        exec /usr/bin/blocker-bwrap-exec --app-id org.kde.kate -- \\"\\$@\\"; exec kate -b \\"\\$@\\"" sh %U

(on one line). With the runner there, the shell becomes the runner. Without it, the app starts as it
did before Blocker. Nothing an app does decides which: a sandbox can't remove the runner outside it.

The path is written out, not passed as $0, because not every program that reads these files drops
the backslash before a $ (systemd, which starts the login entries, doesn't). Then the worst that
goes wrong is the file to open, never whether the app gets its sandbox.

The rest of the entry stays as it is, with what was there before in X-Blocker keys beside each
changed line, so unwrapping gives back the same file.

Removing the app leaves this entry behind, and with the runner there it would look as if the app
still started. TryExec names the program: without it, menus and logins pass the entry by. If the app
comes back, so does its entry, and with it the sandbox.
"""

from __future__ import annotations

import contextlib
import re
import shlex
import shutil
from collections.abc import Sequence
from pathlib import Path

RUNNER_NAME = "blocker-bwrap-exec"
ORIG_KEY = "X-Blocker-Orig-Exec"
WRAP_KEY = "X-Blocker-Bwrap"
COPY_KEY = "X-Blocker-Copy"  # Blocker made this file; without it the entry was the user's own
DBUS_KEY = "X-Blocker-Orig-DBusActivatable"
TRY_KEY = "X-Blocker-TryExec"  # the TryExec line is Blocker's
UNSANDBOXED = "BlockerUnsandboxed"
FILE_CODES = ("%U", "%u", "%F", "%f")
FIELD_CODES = frozenset({*FILE_CODES, "%i", "%c", "%k", "%d", "%D", "%n", "%N", "%v", "%m"})

_MAIN = "[Desktop Entry]"
_UNSANDBOXED_GROUP = f"[Desktop Action {UNSANDBOXED}]"
# A program that keeps its place when the app is updated: a command, or a file of the system's
_STAYS_RE = re.compile(r"[\w.+-]+|/(?:usr/(?:local/)?(?:s?bin|games)|bin|opt)/[^\\\s]+")
_EXEC_SAFE = re.compile(r"[A-Za-z0-9_@+=:,./-]+")
# Inside Exec's double quotes: a backslash escape for the shell-like parser, doubled for the key file
_EXEC_ESCAPES = {'"': '\\\\"', "`": "\\\\`", "$": "\\\\$", "\\": "\\\\\\\\"}
_EXEC_TOKEN = re.compile(
    r"""(?P<space>\s+)|"(?P<double>(?:[^"\\]|\\.)*)"|'(?P<single>[^']*)'|\\(?P<escaped>.)|(?P<word>[^\s"'\\]+)""", re.S
)
_KEY_ESCAPES = {"s": " ", "n": "\n", "t": "\t", "r": "\r", "\\": "\\"}

# --- Exec lines ---


def desktop_exec_arg(arg: str) -> str:
    """One argument for a desktop entry's Exec key, quoted the way the Desktop Entry spec says.

    Reserved characters need double quotes, and inside them `"`, `$`, backquote and backslash
    take a backslash, which the key file itself stores doubled. A literal % is written %%.
    """
    arg = arg.replace("%", "%%")
    if _EXEC_SAFE.fullmatch(arg):
        return arg
    return '"' + "".join(_EXEC_ESCAPES.get(c, c) for c in arg) + '"'


def argv_of(exec_line: str) -> list[str]:
    """The arguments of an Exec key as the file has it, field codes included."""
    plain = re.sub(r"\\([sntr\\])", lambda m: _KEY_ESCAPES[m[1]], exec_line)
    argv: list[str] = []
    at, inside = 0, False
    while at < len(plain):
        m = _EXEC_TOKEN.match(plain, at)
        if m is None:
            return exec_line.split()  # an unclosed quote
        at = m.end()
        if m["space"]:
            inside = False
            continue
        if not inside:
            argv.append("")
            inside = True
        if m["double"] is not None:  # shlex would keep the backslash of \\$, which the spec has menus drop
            argv[-1] += re.sub(r'\\(["`$\\])', r"\1", m["double"])
        else:
            argv[-1] += m["single"] or m["escaped"] or m["word"] or ""
    return argv


def program_argv(exec_line: str) -> list[str]:
    """What an Exec line runs when it is given no files: its arguments without the field codes."""
    out = []
    for arg in argv_of(exec_line):
        plain = re.sub(r"%([fFuUickdDnNvm%])", lambda m: "%" if m[1] == "%" else "", arg)
        if plain or not arg:
            out.append(plain)
    return out


def program_of(exec_line: str) -> str:
    """The program an Exec line runs, as it is written there."""
    argv = program_argv(exec_line)
    while argv and (Path(argv[0]).name == "env" or re.match(r"\w+=", argv[0])):
        argv = argv[1:]
    return argv[0] if argv else ""


def try_exec(exec_line: str) -> dict[str, str]:
    """The keys that hide an entry once its program is gone. None where the program has its version in its name:
    after an update, that would hide an app that is there."""
    program = program_of(exec_line)
    if not _STAYS_RE.fullmatch(program) or re.search(r"\d\.\d", program):
        return {}
    return {"TryExec": program, TRY_KEY: "true"}


def own_program_args(app_exec: str, entry_exec: str) -> list[str] | None:
    """The arguments to hand the sandbox runner when another Exec line runs the app's own program
    (its own arguments after the app's), or None when it runs something else."""
    app_argv, argv = program_argv(app_exec), program_argv(entry_exec)
    if not app_argv or not argv or "=" in argv[0] or Path(argv[0]).name == "env":
        return None  # nothing to run, or an environment the runner couldn't carry
    if Path(app_argv[0]).name != Path(argv[0]).name:
        return None
    rest, fixed = argv[1:], app_argv[1:]
    return rest[len(fixed) :] if rest[: len(fixed)] == fixed else rest


def wrapped(runner: str, app_id: str, original: str, args: Sequence[str] = (), *, files: bool = True) -> str:
    """The Exec line that starts an app in its sandbox, or as `original` did when Blocker is gone.

    args = what the runner adds to the app's own command; files = pass on what the menu opens it with.
    """
    code = next((c for c in FILE_CODES if c in original), "") if files else ""
    command, program = [runner, "--app-id", app_id, "--", *args], program_argv(original)
    if not program:  # nothing to fall back to
        return " ".join([desktop_exec_arg(a) for a in command] + ([code] if code else []))
    given = ' "$@"' if code else ""
    sandbox, plain = shlex.join(command) + given, shlex.join(program) + given
    script = f"[ -x {shlex.quote(runner)} ] && exec {sandbox}; exec {plain}"
    return " ".join(["/bin/sh", "-c", desktop_exec_arg(script), *(["sh", code] if code else [])])


def _runner_command(exec_line: str) -> tuple[list[str], bool]:
    """(the runner and its arguments, whether the entry can do without it); [] for any other command."""
    argv, safe = argv_of(exec_line), False
    if argv[:2] == ["/bin/sh", "-c"] and len(argv) > 2:
        argv, safe = _sh_words(argv[2])[6:], True  # [ -x RUNNER ] && exec RUNNER --app-id …
    if len(argv) > 2 and Path(argv[0]).name == RUNNER_NAME and argv[1] == "--app-id":
        return [a.replace("%%", "%") for a in argv], safe
    return [], False


def _sh_words(script: str) -> list[str]:
    try:
        return shlex.split(script)
    except ValueError:
        return []


def app_of(exec_line: str) -> str:
    """The app a wrapped entry starts in its sandbox; '' for any other command."""
    command, _ = _runner_command(exec_line)
    return command[2] if command else ""


def runner_of(exec_line: str) -> str:
    """The sandbox runner a wrapped entry names; '' for any other command."""
    command, _ = _runner_command(exec_line)
    return command[0] if command else ""


# --- whole entries ---


def _groups(text: str) -> list[tuple[str, list[str]]]:
    """(header, lines below it) for each group; what comes before the first has the header ''."""
    groups: list[tuple[str, list[str]]] = [("", [])]
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            groups.append((s, []))
        else:
            groups[-1][1].append(line)
    return groups


def _joined(groups: list[tuple[str, list[str]]]) -> str:
    lines = [line for header, body in groups for line in ([header] if header else []) + body]
    return "\n".join(lines).rstrip("\n") + "\n"


def _key(line: str) -> str:
    return "" if line.lstrip().startswith("#") or "=" not in line else line.split("=", 1)[0].strip()


def _keys(lines: list[str]) -> dict[str, str]:
    keys: dict[str, str] = {}
    for line in lines:
        if key := _key(line):
            keys.setdefault(key, line.split("=", 1)[1].strip())
    return keys


def main_keys(text: str) -> dict[str, str]:
    """The keys of a desktop file's main group, as written."""
    return next((_keys(body) for header, body in _groups(text) if header == _MAIN), {})


def is_wrapped(text: str) -> bool:
    return main_keys(text).get(WRAP_KEY, "").lower() == "true"


def wrap_entry(text: str, runner: str, app_id: str, exec_line: str, *, copy: bool) -> str:
    """A menu entry that starts the app in its sandbox, its extra actions ("New Window") too, with one
    more action to start it without. copy = Blocker made the file, so unwrapping deletes it."""
    out = []
    hides = {} if "TryExec" in main_keys(text) else try_exec(exec_line)
    for header, body in _groups(text):
        lines: list[str] = []
        actions = False
        for line in body:
            key, value = _key(line), line.split("=", 1)[-1].strip()
            if key == "Exec" and header == _MAIN:
                lines += [f"Exec={wrapped(runner, app_id, exec_line)}", f"{WRAP_KEY}=true", f"{ORIG_KEY}={exec_line}"]
                lines += [f"{COPY_KEY}=true"] if copy else []
                lines += [f"{k}={v}" for k, v in hides.items()]
            elif key == "Exec" and header.startswith("[Desktop Action "):
                args = own_program_args(exec_line, value)
                if args is None:  # another program: not this sandbox's
                    lines.append(line)
                else:
                    lines += [f"Exec={wrapped(runner, app_id, value, args)}", f"{ORIG_KEY}={value}"]
            elif key == "DBusActivatable" and header == _MAIN:  # D-Bus would start it unwrapped
                lines += ["DBusActivatable=false", f"{DBUS_KEY}={value}"]
            elif key == "Actions" and header == _MAIN:
                actions = True
                lines.append(f"Actions={';'.join([*filter(None, value.split(';')), UNSANDBOXED])};")
            else:
                lines.append(line)
        if header == _MAIN and not actions:
            at = next((i for i, line in enumerate(lines) if _key(line) == ORIG_KEY), len(lines) - 1)
            lines.insert(at + 1, f"Actions={UNSANDBOXED};")
        out.append((header, lines))
    out.append(("", [""]))
    out.append((_UNSANDBOXED_GROUP, ["Name=Launch Without Blocker Sandbox", f"Exec={exec_line}"]))
    return _joined(out)


def unwrapped(text: str) -> str:
    """A menu entry as it was before Blocker wrapped it."""
    out = []
    for header, body in _groups(text):
        if header == _UNSANDBOXED_GROUP:
            continue
        keys = _keys(body)
        lines = []
        for line in body:
            key = _key(line)
            if key in (WRAP_KEY, ORIG_KEY, COPY_KEY, DBUS_KEY, TRY_KEY) or (key == "TryExec" and TRY_KEY in keys):
                continue
            if key == "Exec" and keys.get(ORIG_KEY):
                line = f"Exec={keys[ORIG_KEY]}"
            elif key == "DBusActivatable" and DBUS_KEY in keys:
                line = f"DBusActivatable={keys[DBUS_KEY]}"
            elif key == "Actions" and UNSANDBOXED in line:
                rest = [a for a in line.split("=", 1)[1].strip().split(";") if a and a != UNSANDBOXED]
                if not rest:
                    continue
                line = f"Actions={';'.join(rest)};"
            lines.append(line)
        out.append((header, lines))
    return _joined(out)


# --- entries on disk ---


def write(path: Path, text: str) -> None:
    tmp = path.with_suffix(".blocker-tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def _from_before(text: str) -> bool:
    """Whether a wrapped entry was written before 0.33: it names only the runner."""
    keys = main_keys(text)
    command, safe = _runner_command(keys.get("Exec", ""))
    return keys.get(WRAP_KEY, "").lower() == "true" and bool(keys.get(ORIG_KEY)) and bool(command) and not safe


def made_by_blocker(text: str, *, system_entry: bool) -> bool:
    """Whether a menu entry in the user's folder is a copy Blocker made, not the user's own.

    Before 0.33 the file didn't say. With a system entry of the same name underneath it counts as
    a copy, as it always did; without one it is the app's only entry, so it was there first.
    """
    return system_entry if _from_before(text) else main_keys(text).get(COPY_KEY, "").lower() == "true"


def _hiding(text: str, *, system_entry: bool) -> str:
    """A wrapped entry that menus leave out while its program is gone.

    If the system still has an entry for the app, the program only went somewhere else with an update.
    Then the entry has to stay, until you accept the new command.
    """
    keys = main_keys(text)
    wanted = try_exec(keys.get(ORIG_KEY, "")) if keys.get(ORIG_KEY) else {}
    if wanted and system_entry and shutil.which(wanted["TryExec"]) is None:
        wanted = {}
    if ("TryExec" in keys and TRY_KEY not in keys) or {k: keys[k] for k in ("TryExec", TRY_KEY) if k in keys} == wanted:
        return text
    out = []
    for header, body in _groups(text):
        lines = [line for line in body if header != _MAIN or _key(line) not in ("TryExec", TRY_KEY)]
        if header == _MAIN and wanted:
            at = next(i for i, line in enumerate(lines) if _key(line) == ORIG_KEY)
            lines[at + 1 : at + 1] = [f"{k}={v}" for k, v in wanted.items()]
        out.append((header, lines))
    return _joined(out)


def upgraded(text: str, *, autostart: bool, system_entry: bool = False) -> str:
    """A wrapped entry as Blocker writes it today: with the way back (since 0.33), and left out once its
    program is gone (since 0.45)."""
    if not is_wrapped(text):
        return text
    if _from_before(text):
        keys = main_keys(text)
        original = keys[ORIG_KEY]
        command = [a for a in _runner_command(keys["Exec"])[0] if a not in FIELD_CODES]
        if autostart:
            new = wrapped(command[0], command[2], original, command[4:], files=False)
            text = re.sub(r"(?m)^Exec[ \t]*=.*$", lambda _m: f"Exec={new}", text, count=1)
        else:
            text = wrap_entry(unwrapped(text), command[0], command[2], original, copy=system_entry)
    return _hiding(text, system_entry=system_entry)


def upgrade_entries() -> list[Path]:
    """Give every wrapped entry of this user its way back. Cheap when there is nothing to do."""
    from blocker.backends import autostart_intel, bwrap, dbus_services
    from blocker.backends.desktop_apps import system_desktop_file

    done = []
    for folder, autostart in ((bwrap.USER_APPS_DIR, False), (autostart_intel.USER_AUTOSTART_DIR, True)):
        with contextlib.suppress(OSError):
            for path in sorted(folder.glob("*.desktop")):
                with contextlib.suppress(OSError, UnicodeDecodeError):
                    text = path.read_text(encoding="utf-8")
                    if f"{WRAP_KEY}=true" not in text:
                        continue
                    below = system_desktop_file(path.name) is not None
                    if (new := upgraded(text, autostart=autostart, system_entry=below)) != text:
                        write(path, new)
                        done.append(path)
    dbus_services.sync()
    return done
