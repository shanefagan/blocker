"""Files a sandbox hides: noticing them, saying so, and letting an app have them."""

from __future__ import annotations

import errno
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import pytest

from blocker import cli, preferences, review, settings
from blocker.backends import app_link, apparmor, bwrap, drives, missing_files, netmon_client, userns
from blocker.backends import sandbox_launch as sl
from blocker.backends.log_tuner import AppArmorLogSuggestion
from blocker.backends.missing_files import Grant
from blocker.helper import btf, filewatch
from blocker.helper import ebpf_monitor as em
from blocker.helper import netmon as nm
from blocker.models import AppArmorManagedOverrides, AppArmorMode, AppArmorProfile, BwrapProfile, PrivilegedAction

GONE, DENIED, READ_ONLY = errno.ENOENT, errno.EACCES, errno.EROFS


# --- the kernel's side ------------------------------------------------------------------------------
def test_the_programs_jump_where_they_should():
    """Every jump lands inside, on the start of an instruction; the stack stays within its 512 bytes."""
    for pointer in (True, False):
        code, count = filewatch.build_program(
            3, 4, path_arg=1, args=3, returns_pointer=pointer, offsets=(3576, 24, 88)
        )  # fmt: skip
        assert len(code) == 8 * count
        ops = [struct.unpack_from("<BBhi", code, 8 * i) for i in range(count)]
        halves = {i + 1 for i, op in enumerate(ops) if op[0] == 0x18}
        for i, (op, regs, off, _imm) in enumerate(ops):
            if op & 7 in (5, 6) and op not in (0x85, 0x95):
                assert 0 <= i + 1 + off < count and i + 1 + off not in halves
            if op & 7 in (2, 3) and regs & 0xF == 10:
                assert -512 <= off < 0
        assert ops[-1][0] == 0x95


def test_btf_finds_functions_and_nested_members(tmp_path):
    names = b"\0open\0dfd\0name\0task\0ns\0inner\0int\0"

    def name(text: str) -> int:
        return names.index(b"\0" + text.encode() + b"\0") + 1

    def head(what: int, kind: int, count: int, other: int, bitfields: bool = False) -> bytes:
        return struct.pack("<III", what, bitfields << 31 | kind << 24 | count, other)

    types = head(name("int"), 1, 0, 4) + b"\0" * 4  # 1
    types += head(0, 5, 1, 8) + struct.pack("<III", name("ns"), 1, 0)  # 2: an unnamed union
    types += head(name("task"), 4, 2, 16) + struct.pack("<IIIIII", name("inner"), 1, 0, 0, 2, 64)  # 3
    types += head(0, 13, 2, 1) + struct.pack("<IIII", name("dfd"), 1, name("name"), 1)  # 4
    types += head(name("open"), 12, 0, 4)  # 5
    file = tmp_path / "btf"
    file.write_bytes(struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(types), len(types), len(names)) + types + names)
    found = btf.Btf(file)
    assert found.function("newer_name", "open") == (5, ["dfd", "name"])
    assert found.offset("task", "ns") == 8 and found.offset("task", "inner") == 0
    for ask in (lambda: found.function("close"), lambda: found.offset("task", "x"), lambda: found.offset("x", "y")):
        with pytest.raises(ValueError, match="this kernel"):
            ask()
    file.write_bytes(b"nope" * 20)
    with pytest.raises(ValueError, match="BTF"):
        btf.Btf(file)
    assert em.resolve_skc_family_offset(tmp_path / "none") == 16


def test_only_your_own_sandbox_can_be_watched(monkeypatch):
    spaces = {1: 100, 50: 100, 60: 200, 70: 300, 80: 200}
    users = {60: 1000, 70: 1001, 50: 1000, 80: 1000}
    monkeypatch.setattr(filewatch, "namespace_of", spaces.__getitem__)
    monkeypatch.setattr(filewatch, "user_of", users.__getitem__)
    assert filewatch.sandbox_to_watch(60, 1000, 50) == 200
    for pid, asker in ((70, 50), (50, 50), (80, 60)):  # another user's, the system itself, where it is itself
        with pytest.raises(ValueError, match="not"):
            filewatch.sandbox_to_watch(pid, 1000, asker)


# --- the service's side -------------------------------------------------------------------------------
class FakeFiles:
    def __init__(self):
        self.watched, self.missed, self.closed, self.fail = {}, {}, 0, ""

    def watch(self, namespace, uid):
        if self.fail:
            raise RuntimeError(self.fail)
        self.watched[namespace] = uid

    def unwatch(self, namespace):
        self.watched.pop(namespace, None)

    def take(self):
        out, self.missed = self.missed, {}
        return out

    def close(self):
        self.closed += 1


@pytest.fixture
def service(tmp_path, monkeypatch):
    files = FakeFiles()
    monkeypatch.setattr(nm, "IDLE_TICK_S", 0.5)
    monkeypatch.setattr(nm, "UNHOOK_S", 0.3)
    monkeypatch.setattr(filewatch, "sandbox_to_watch", lambda pid, uid, asker: 1000 + pid if pid != 13 else 1 / 0)
    srv = nm.Server(dict, lambda pid: None, history=nm.History(tmp_path / "h.json"), files=files)
    folder = Path(tempfile.mkdtemp(prefix="nm", dir="/tmp"))
    srv.listen(folder / "s", folder / "f")
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    monkeypatch.setattr(missing_files, "WATCH_PATH", folder / "f")
    yield srv, files, folder / "f"
    srv.stopping = True
    thread.join(15)
    shutil.rmtree(folder, ignore_errors=True)


def _ask(path, line: bytes):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(5)
    sock.connect(str(path))
    sock.sendall(line)
    return sock, sock.makefile("rb")


def _until(true, seconds=5.0):
    deadline = time.monotonic() + seconds
    while not true() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert true()


def test_a_launcher_hears_about_its_own_sandbox_until_it_leaves(service):
    srv, files, path = service
    (one, lines), (two, others) = _ask(path, b'{"pid": 2}\n'), _ask(path, b'{"pid": 3}\n')
    assert json.loads(lines.readline()) == json.loads(others.readline()) == {"type": "watching"}
    assert files.watched == {1002: os.getuid(), 1003: os.getuid()}
    files.missed = {1002: {"/media/film": 2}, 1003: {"/media/song": 30}}
    assert json.loads(lines.readline())["files"] == [["/media/film", 2]]
    assert json.loads(others.readline())["files"] == [["/media/song", 30]]
    one.close(), lines.close()
    _until(lambda: files.watched == {1003: os.getuid()})
    closed = files.closed
    two.close(), others.close()
    _until(lambda: not srv.watchers and files.closed > closed)  # nothing stays hooked


@pytest.mark.parametrize(
    "line", [b"nonsense\n", b"[]\n", b'{"pid": "2"}\n', b'{"pid": true}\n', b'{"pid": 1}\n', b'{"pid": -4}\n', b"{}\n"]
)
def test_nonsense_gets_an_answer_and_goodbye(service, line):
    srv, files, path = service
    sock, lines = _ask(path, line)
    assert json.loads(lines.readline())["type"] == "error" and lines.readline() == b""
    sock.close()
    assert not files.watched and not srv.stopping


def test_a_long_story_a_second_watcher_and_an_old_kernel(service):
    _srv, files, path = service
    assert _ask(path, b"x" * 600)[1].readline() == b""
    _sock, lines = _ask(path, b'{"pid": 2}\n')
    assert b"watching" in lines.readline()
    assert b"already" in _ask(path, b'{"pid": 2}\n')[1].readline()
    files.fail = "the kernel refused the program"
    assert b"refused" in _ask(path, b'{"pid": 5}\n')[1].readline()


# --- what a path means --------------------------------------------------------------------------------
@pytest.fixture
def home(tmp_path, monkeypatch):
    home, media = tmp_path / "me", tmp_path / "media"
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    for d in ("Videos", "Films/old", ".ssh", ".config/mpv", ".config/yt", ".config/BraveSoftware", ".config/autostart"):
        (home / d).mkdir(parents=True)
        (home / d / "file").write_text("x")
    for d in ("movies", "SteamLibrary/common"):
        (media / d).mkdir(parents=True)
        (media / d / "film.mkv").write_text("x")
    (home / "notes.txt").write_text("x")
    monkeypatch.setattr("blocker.backends.desktop_apps.SYSTEM_APPS_DIRS", ())  # no real app's name
    monkeypatch.setattr("blocker.backends.desktop_apps.USER_APPS_DIR", tmp_path / "applications")
    monkeypatch.setattr(drives, "find", lambda: [media])
    monkeypatch.setattr(drives, "mounted_below", lambda top: [top])
    return home


def _mpv(**kw) -> BwrapProfile:
    kw.setdefault("home_mode", "sandbox")
    return BwrapProfile(app_id="mpv", app_name="mpv", exec_cmd="mpv %U", hide_private=True, hide_others=True, **kw)


def test_the_smallest_thing_that_helps(home, tmp_path):
    strict, media = _mpv(), tmp_path / "media"

    def grant(path, error=GONE, profile=strict):
        g = missing_files.grant_for(str(path), error, profile)
        return g and (g.path, g.write, g.folder, g.quiet)

    assert grant(media / "movies/film.mkv") == (str(media / "movies"), False, "", False)
    assert grant(home / "Videos/file") == (str(home / "Videos"), False, "Videos", False)
    assert grant(home / "Films/old/file") == (str(home / "Films"), False, "", False)
    assert grant(home / "notes.txt") == (str(home / "notes.txt"), False, "", False)
    assert grant(media / "SteamLibrary/common/film.mkv")[3] and grant(home / ".config/yt/file")[3]  # not announced
    nothing = [
        media / "movies/other.mkv", home / "Films/nope", "/usr/lib/nope.so",  # never existed
        media, home, home.parent,  # only looking around
        home / ".ssh/file", home / ".config/BraveSoftware/file", home / ".config/autostart/file",  # never offered
        home / ".config/mpv/file",  # its own: it has a copy
    ]  # fmt: skip
    assert [grant(p) for p in nothing] == [None] * len(nothing)


def test_saving_where_it_may_only_read(home, tmp_path):
    reads = _mpv(home_mode="real_ro", drives="ro", xdg_folders={"Videos": "ro", "Music": "rw"})
    media = tmp_path / "media"
    grant = missing_files.grant_for(str(home / "Videos/shot.png"), READ_ONLY, reads)
    assert grant == Grant(str(home / "Videos"), write=True, folder="Videos")
    after = missing_files.allow(reads, [grant, missing_files.grant_for(str(media / "movies/x"), READ_ONLY, reads)])
    assert after.xdg_folders["Videos"] == "rw" and after.xdg_folders["Music"] == "rw"
    assert [(e.host_path, e.mode) for e in after.extra_binds] == [(str(media / "movies"), "rw")]
    (media / "movies").chmod(0o500)
    try:
        if not os.access(media / "movies", os.W_OK):  # (root may write anywhere)
            assert missing_files.grant_for(str(media / "movies/x"), DENIED, reads) is None  # nor could you
    finally:
        (media / "movies").chmod(0o700)
    # What the sandbox lets it have already isn't the sandbox's doing
    assert missing_files.grant_for(str(home / "Films/x"), READ_ONLY, _mpv(home_mode="real_rw")) is None
    assert missing_files.grant_for(str(media / "movies/x"), DENIED, _mpv(drives="rw")) is None


def test_a_link_to_what_is_hidden(home, tmp_path):
    (home / "Films/link.mkv").symlink_to(tmp_path / "media/movies/film.mkv")
    relaxed = _mpv(home_mode="real_ro")
    assert missing_files.grant_for(str(home / "Films/link.mkv"), GONE, relaxed).path == str(tmp_path / "media/movies")
    assert missing_files.grant_for(str(home / "Films/link.mkv"), GONE, _mpv(home_mode="real_ro", drives="ro")) is None


def test_what_was_missed_adds_up(home, tmp_path, monkeypatch):
    films = tmp_path / "media/movies"
    told = []
    monkeypatch.setattr(missing_files.Listener, "WAIT_S", 60)
    listener = missing_files.Listener(_mpv(), 1, lambda: told.append(1))
    listener.heard([[str(films / "film.mkv"), GONE], [str(home / ".config/yt/file"), GONE], ["/usr/x", GONE]])
    listener.heard([[str(films / "film.mkv"), GONE]])
    assert not told  # it may look for more
    listener.stop()
    assert told == [1]  # the app closed: say it now
    listener.heard([[str(films / "film.mkv"), GONE]])
    listener.stop()
    assert told == [1]  # once is enough
    first, second = missing_files.load("mpv")
    assert (first.path, first.count, first.names, first.quiet) == (str(films), 3, ["film.mkv"], False) and second.quiet
    listener.heard([[str(films / "new.srt"), DENIED]])
    listener.stop()
    assert missing_files.load("mpv")[0].write and told == [1, 1]  # now it wants to change them
    assert missing_files.apps() == ["mpv"] and missing_files.waiting() == [("mpv", "mpv")]
    settings.put(review.NEVER_KEY, ["fix:mpv"])
    assert missing_files.waiting() == []
    missing_files.forget("mpv")
    assert missing_files.load("mpv") == [] and missing_files.apps() == []


def test_damaged_records_are_ignored(home):
    missing_files.folder().mkdir(parents=True)
    for text in ("{", "[]", '{"app": "mpv"}', '{"app": "mpv", "grants": [{"nope": 1}]}'):
        (missing_files.folder() / "mpv.json").write_text(text)
        assert missing_files.load("mpv") == []


def test_words(home):
    one = Grant(str(home / "Films"), names=["film.mkv"])
    title, text = missing_files.announcement("mpv", [one])
    assert title == "mpv can't open ~/Films" and "film.mkv" in text and "let it in" in text
    assert "can't save in ~/Films" in missing_files.announcement("mpv", [Grant(one.path, write=True)])[0]
    title, text = missing_files.announcement("mpv", [one, Grant("/media/movies")])
    assert "some of your files" in title and "~/Films, /media/movies" in text


# --- asking and answering ------------------------------------------------------------------------------
def test_the_offer_opens_its_card_only_when_asked(home, monkeypatch):
    asked, shown, answers = [], [], [None, "token"]
    monkeypatch.setattr(app_link, "ask", lambda *a: asked.append(a) or answers.pop(0))
    monkeypatch.setattr(app_link, "show", lambda *a: shown.append(a))
    missing_files.offer("mpv")
    assert not asked  # nothing was missed
    missing_files.remember("mpv", [(Grant("/media/movies"), "/media/movies/film.mkv")])
    missing_files.offer("mpv")
    assert len(asked) == 1 and not shown
    missing_files.offer("mpv")
    assert shown == [("review", "fix:mpv", "token")]
    settings.put(review.LATER_KEY, {"fix:mpv": time.time()})
    missing_files.offer("mpv")
    assert len(asked) == 2


def test_a_notification_and_its_button(session_bus):
    from jeepney import DBusAddress, HeaderFields, MessageType, new_method_return, new_signal
    from jeepney.bus_messages import message_bus
    from jeepney.io.blocking import open_dbus_connection

    ready = threading.Event()

    def daemon():
        with open_dbus_connection(bus="SESSION") as conn:
            conn.send_and_get_reply(message_bus.RequestName("org.freedesktop.Notifications"))
            ready.set()
            where = DBusAddress("/org/freedesktop/Notifications", interface="org.freedesktop.Notifications")
            for ending in ("ActionInvoked", "NotificationClosed"):
                while True:
                    msg = conn.receive(timeout=10)
                    if msg.header.fields.get(HeaderFields.member) == "Notify":
                        break
                assert msg.header.message_type is MessageType.method_call and msg.body[3] == "mpv can't see it"
                conn.send(new_method_return(msg, "u", (7,)))
                conn.send(new_signal(where, "ActionInvoked", "us", (6, "show")))  # somebody else's
                conn.send(new_signal(where, "ActivationToken", "us", (7, "abc")))
                conn.send(new_signal(where, ending, *(("us", (7, "show")) if ending[0] == "A" else ("uu", (7, 2)))))

    thread = threading.Thread(target=daemon, daemon=True)
    thread.start()
    assert ready.wait(5)
    assert app_link.ask("mpv can't see it", "text", "Show", wait=10) == "abc"
    assert app_link.ask("mpv can't see it", "text", "Show", wait=10) is None
    thread.join(5)


def test_the_card(home, tmp_path, monkeypatch):
    from tests_review_facts import app_and_facts

    from blocker.backends import desktop_apps
    from blocker.backends.history_db import HistoryDB
    from blocker.backends.polkit import ChangeQueue

    app, facts = app_and_facts("mpv", tmp_path)
    monkeypatch.setattr(desktop_apps, "SYSTEM_APPS_DIRS", (tmp_path / "system",))
    bwrap.save_bwrap_profile(_mpv(), record_history=False)
    films = str(tmp_path / "media/movies")
    missing_files.remember(
        "mpv", [(Grant(films), f"{films}/film.mkv"), (Grant(str(home / ".config/yt"), quiet=True), "")]
    )
    card = review.cards(facts)[0]
    assert (card.kind, card.key) == ("fix", "fix:mpv") and "film.mkv" in card.items[0].detail
    assert [i.on for i in card.items] == [True, False, False] and "All other drives" in card.items[2].title
    everything = missing_files.allow(_mpv(), [card.items[2].data])
    assert everything.drives == "ro" and not everything.extra_binds
    assert card.summary == f"Let Mpv have {films}"
    out = review.apply([card], facts, ChangeQueue(HistoryDB()))
    assert out.ok and out.changes and missing_files.load("mpv") == []
    assert [(e.host_path, e.mode) for e in bwrap.load_bwrap_profile(app).extra_binds] == [(films, "ro")]
    # What it has by now isn't asked again
    missing_files.remember("mpv", [(Grant(films), f"{films}/film.mkv")])
    assert "fix" not in [c.kind for c in review.cards(facts)]


# --- AppArmor ----------------------------------------------------------------------------------------------
def _denial(target: str, rule: str = "", when: float | None = None, **kw) -> AppArmorLogSuggestion:
    rule = rule or f"owner {target} r,"
    return AppArmorLogSuggestion(
        "mpv", kw.pop("verdict", "DENIED"), "open", target, rule, last_ts=when or time.time(), **kw
    )


def _profile(tmp_path, **kw) -> AppArmorProfile:
    file = tmp_path / "mpv"
    file.write_text("profile mpv {}")
    os.utime(file, (1, 1))
    return AppArmorProfile("mpv", str(file), "mpv", "/usr/bin/mpv", **kw)


def test_what_apparmor_denied(home, tmp_path):
    media = tmp_path / "media"
    (home / "Films/a [b] {c}.mkv").write_text("x")
    (home / "Desk").mkdir()
    prof = _profile(tmp_path, managed_overrides=AppArmorManagedOverrides(xdg_access={"Music": "deny"}))

    def found(*denials):
        return [(g.path, g.write, g.folder, g.kernel) for g, _ in missing_files.from_apparmor(prof, list(denials))]

    films, folder = (str(home / "Films"), False, "", True), (str(media / "movies"), False, "", True)
    assert found(_denial("@{HOME}/Films/a \\[b\\] \\{c\\}.mkv")) == [films]
    assert found(_denial(f"{media}/movies/*"), _denial(f"{media}/movies/film.mkv")) == [folder, folder]
    videos = _denial("@{HOME}/Videos/file", "owner @{HOME}/Videos/file rw,")
    assert found(videos) == [(str(home / "Videos"), True, "Videos", True)]
    assert found(
        _denial("@{HOME}/Films/gone.mkv"),  # not there
        _denial("@{HOME}/.config/yt/file"),  # another app's
        _denial("@{HOME}/Films/old/file", verdict="ALLOWED"),  # only logged
        _denial("@{HOME}/Films/old/file", sensitive_warning="keys"),
        _denial("@{HOME}/Films/old/file", when=0.5),  # the profile was changed since
        _denial("@{PROC}/@{pid}/maps"), _denial(f"{media}/"), _denial(f"{media}/SteamLibrary/common/film.mkv"),
        _denial("/usr/share/x"), _denial("capability:sys_admin"),
    ) == []  # fmt: skip


def test_letting_it_through_apparmor(home, tmp_path, monkeypatch):
    media = tmp_path / "media"
    (home / "Odd [1]").mkdir()
    ov = AppArmorManagedOverrides(xdg_access={"Videos": "allow_rw"})
    grants = [Grant(str(media / "movies"), kernel=True), Grant(str(home / "Odd [1]"), True, kernel=True)]
    grants += [Grant(str(home / "Videos"), folder="Videos", kernel=True), Grant(str(home / "notes.txt"), kernel=True)]
    after = missing_files.allow_in_apparmor(ov, grants)
    rules = apparmor.serialize_local_override("", after)
    assert f"  owner {media}/movies/ r,\n  owner {media}/movies/** r," in rules
    assert '  owner "@{HOME}/Odd \\[1\\]/**" rw,' in rules and "  owner @{HOME}/notes.txt r," in rules
    assert after.xdg_access["Videos"] == "allow_rw" and ov.custom_paths == []
    again = missing_files.allow_in_apparmor(after, grants)
    assert again.custom_paths == after.custom_paths
    monkeypatch.setattr(os, "getuid", lambda: 4242)  # on a drive another system writes
    theirs = missing_files.allow_in_apparmor(ov, grants[:1])
    assert not theirs.custom_paths and theirs.extra_raw_rules == f'"{media}/movies/" r,\n"{media}/movies/**" r,'


def test_the_card_for_a_profile_goes_to_the_kernel(home, tmp_path, monkeypatch):
    from tests_review_facts import app_and_facts

    from blocker.backends.history_db import HistoryDB
    from blocker.backends.polkit import ChangeQueue

    app, facts = app_and_facts("mpv", tmp_path)
    prof = _profile(tmp_path)
    app.matched_apparmor = [prof.filename]
    facts.profiles = {prof.filename: prof}
    facts.denials = {"mpv": [_denial(f"{tmp_path}/media/movies/film.mkv")]}
    changed, sent = [], []
    action = PrivilegedAction("reload_apparmor", "load mpv", "/etc/apparmor.d/mpv")
    monkeypatch.setattr(review.suggestion_apply, "profile_actions", lambda *a: changed.append(a) or [action])
    monkeypatch.setattr(
        ChangeQueue, "execute_pkexec_actions", lambda self, acts: sent.append(acts) or (True, "", [], [])
    )
    card = review.cards(facts)[0]
    assert card.key == "fix:mpv" and card.needs_password and "AppArmor" in card.items[0].detail
    assert len(review.cards(facts)[0].items) == 1  # looking twice adds nothing
    assert missing_files.note_denials([app], lambda a: prof, facts.denials) == []
    assert review.apply([card], facts, ChangeQueue(HistoryDB())).ok and sent == [[action]]
    assert changed[0][1].custom_paths[1].path.endswith("media/movies/**") and changed[0][2] == AppArmorMode.ENFORCE
    assert not bwrap.profile_path_for("mpv").exists()  # its sandbox has nothing to do with it


# --- in a real sandbox ---------------------------------------------------------------------------------
def _sandbox_works() -> bool:
    if shutil.which("bwrap") is None or userns.blocked():
        return False
    return subprocess.run(["bwrap", "--unshare-user", "--ro-bind", "/", "/", "true"], check=False).returncode == 0


@pytest.mark.skipif(not _sandbox_works(), reason="this system stops sandboxes")
def test_the_launcher_finds_its_sandbox(service, home, tmp_path, monkeypatch):
    _srv, files, _path = service
    settings.put(missing_files.SETTING, True)
    told = []
    monkeypatch.setattr(missing_files, "announce", lambda app_id, command: told.append((app_id, command)))
    films = tmp_path / "media/movies/film.mkv"
    result = []
    prof = BwrapProfile(app_id="mpv", exec_cmd="/bin/sleep", dbus_session=False, wayland=False, home_mode="tmpfs")
    thread = threading.Thread(target=lambda: result.append(sl.run_sandboxed(prof, ["3"], runner=["run"])))
    thread.start()
    _until(lambda: files.watched)
    (namespace,) = files.watched
    pid = namespace - 1000
    assert Path(f"/proc/{pid}/ns/mnt").readlink() != Path("/proc/self/ns/mnt").readlink()
    files.missed = {namespace: {str(films): GONE}}
    _until(lambda: told == [("mpv", ["run"])])
    thread.join(10)
    assert result == [0]
    _until(lambda: not files.watched)  # it left with the app


# --- settings ------------------------------------------------------------------------------------------
def test_settings_on_the_command_line(capsys, monkeypatch):
    assert cli.main(["settings"]) == 0
    listed = capsys.readouterr().out
    assert all(p.key in listed for p in preferences.PREFERENCES) and "not available" in listed  # (no monitor here)
    assert cli.main(["settings", "background", "on"]) == 0 and preferences.AUTOSTART.is_file()
    assert "--background" in preferences.AUTOSTART.read_text()
    assert cli.main(["settings", "background"]) == 0 and capsys.readouterr().out.endswith("on\n")
    assert cli.main(["settings", "background", "off"]) == 0 and not preferences.AUTOSTART.exists()
    assert cli.main(["settings", "nope"]) == 64 and cli.main(["settings", "monitor", "on"]) == 1
    assert cli.main(["settings", "mcp", "on"]) == 1  # an assistant could run this
    assert "yourself" in capsys.readouterr().err and not preferences.find("mcp").get()


def test_turning_on_file_watching_checks_that_it_works(monkeypatch):
    turned = []
    monkeypatch.setattr(netmon_client, "set_always_on", lambda on: turned.append(on) or _Result())
    monkeypatch.setattr(missing_files, "supported", lambda: bool(turned))
    monkeypatch.setattr(missing_files, "check", lambda: "this kernel has no do_filp_open")
    pref = preferences.find("missing-files")
    assert pref.set(True) == (False, "this kernel has no do_filp_open") and turned == [True] and not pref.get()
    monkeypatch.setattr(missing_files, "check", lambda: "")
    assert pref.set(True) == (True, "") and pref.get()
    assert pref.set(False) == (True, "") and not pref.get()


class _Result:
    ok, message = True, ""


# --- one Blocker, in the tray ---------------------------------------------------------------------------
@pytest.fixture
def qt(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    app = widgets.QApplication.instance() or widgets.QApplication([])
    yield app
    app.setQuitOnLastWindowClosed(True)


def test_a_second_blocker_brings_up_the_first(qt, tmp_path):
    from blocker.ui.presence import Doorbell

    assert app_link.show_in_open_app("review", "fix:mpv") is False
    app_link.socket_path().parent.mkdir(parents=True, exist_ok=True)
    bell, rang, answers = Doorbell(), [], []
    bell.rang.connect(lambda *a: rang.append(a))

    def ask(*a, **kw):
        thread = threading.Thread(target=lambda: answers.append(app_link.show_in_open_app(*a, **kw)))
        thread.start()
        while thread.is_alive():
            qt.processEvents()

    ask("review", "fix:mpv", "token")
    ask("../nonsense")
    ask(quiet=True)
    assert answers == [True, True, True] and rang == [("review", "fix:mpv", "token"), ("", "", "")]
    bell.close()
    assert not app_link.socket_path().exists()


def test_it_stays_in_the_tray_and_says_what_is_wrong(qt, monkeypatch):
    from blocker.ui import main_window
    from blocker.ui import presence as presence_mod
    from blocker.ui.presence import Presence

    monkeypatch.setattr(presence_mod, "tray_available", lambda: True)
    monkeypatch.setattr(main_window.MainWindow, "reload_system_state", lambda self: None)
    monkeypatch.setattr(qt, "quit", lambda: quits.append(1))
    quits: list[int] = []
    missing_files.remember("mpv", [(Grant("/media/movies"), "/media/movies/film.mkv")])
    presence = Presence(qt, stay=True)
    assert presence.window is None and presence._news.isVisible() and "mpv" in presence.tray.toolTip()
    presence.show("settings")
    window = presence.window
    assert window.stack.currentIndex() == 8
    window.close()
    assert presence.window is None and not quits
    missing_files.forget("mpv")
    presence.update_tray()
    assert not presence._news.isVisible() and presence.tray.toolTip() == "Blocker"
    presence.show()
    presence.window.settings_page.boxes["background"].click()  # was off on disk: on
    presence.window.settings_page.boxes["background"].click()
    assert presence.tray is None
    presence.window.close()
    assert quits == [1]
    presence.bell.close()
