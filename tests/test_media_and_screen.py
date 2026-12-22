"""Who records or may capture the screen, and sandboxes the compositor recognises as such."""

import os
import socket
import struct
import tempfile
import threading
from pathlib import Path

import pytest

from blocker.backends import media_intel as mi
from blocker.backends import screen_grants, system_posture
from blocker.backends import wayland_context as wc
from blocker.backends.bwrap import build_bwrap_argv
from blocker.backends.portal_intel import PortalGrant
from blocker.backends.sandbox_launch import prepare_launch
from blocker.models import BwrapProfile, DesktopApp, PortalGrantEntry
from blocker.permissions import LAUNCH_NONE, LAUNCH_WRAPPED, permission_rows

# --- PipeWire ---------------------------------------------------------------------------------------


def _node(i, media, client=0, state="running", **props):
    return {
        "id": i,
        "type": "PipeWire:Interface:Node",
        "info": {"state": state, "props": {"media.class": media, "client.id": client, **props}},
    }


def _client(i, sec_pid, binary, pid):
    props = {"pipewire.sec.pid": sec_pid, "application.process.binary": binary, "application.process.id": pid}
    return {"id": i, "type": "PipeWire:Interface:Client", "info": {"props": props}}


def _link(source, sink):
    return {
        "id": 900 + sink,
        "type": "PipeWire:Interface:Link",
        "info": {"output-node-id": source, "input-node-id": sink},
    }


EXES = {10: "/usr/bin/pipewire", 20: "/usr/bin/obs", 30: "/opt/Discord/Discord", 2: "/usr/bin/kthreadd"}
SOURCES = [
    _node(1, "Audio/Source"),
    _node(2, "Audio/Sink"),
    _node(3, "Video/Source", **{"media.role": "Camera"}),
    _node(4, "Stream/Output/Video", **{"node.name": "kwin-screencast-DP-1"}),
]


def _now(*objects):
    return mi.recording_now([*SOURCES, *objects], lambda pid: EXES.get(pid, ""))


def test_running_streams_say_who_records_what():
    got = _now(
        _client(50, 20, "obs", 20),  # talks to PipeWire itself: PipeWire knows the process
        _node(60, "Stream/Input/Video", 50),
        _link(4, 60),
        _node(61, "Stream/Input/Video", 50),
        _link(3, 61),
        _node(62, "Stream/Input/Audio", 50),
        _link(2, 62),
        _client(51, 10, "Discord", 30),  # comes through the PulseAudio server
        _node(63, "Stream/Input/Audio", 51),
        _link(1, 63),
    )
    assert got == {"/usr/bin/obs": {mi.SCREEN, mi.CAMERA, mi.SYSTEM_SOUND}, "/opt/Discord/Discord": {mi.MIC}}


def test_paused_unlinked_and_playing_streams_do_not_record():
    assert (
        _now(
            _client(50, 20, "obs", 20),
            _node(60, "Stream/Input/Audio", 50, state="suspended"),
            _link(1, 60),
            _node(61, "Stream/Input/Audio", 50),
            _node(62, "Stream/Output/Audio", 50),
            _link(62, 2),
        )
        == {}
    )


def test_a_sandboxed_program_is_known_by_name():
    """Its process ID is the sandbox's own, which is some other process out here."""
    got = _now(_client(50, 10, "haruna", 2), _node(60, "Stream/Input/Audio", 50), _link(1, 60))
    assert got == {"haruna": {mi.MIC}}


def test_devices_opened_directly_count_but_the_sound_server_does_not():
    got = mi.devices_in_use(
        [
            (1, "/usr/bin/cheese", ["/dev/video0"]),
            (2, "/usr/bin/arecord", ["/dev/snd/pcmC0D0c", "/dev/snd/controlC0"]),
            (3, "/usr/bin/aplay", ["/dev/snd/pcmC0D0p"]),
            (4, "/usr/bin/wireplumber", ["/dev/video0"]),
        ]
    )
    assert got == {"/usr/bin/cheese": {mi.CAMERA}, "/usr/bin/arecord": {mi.MIC}}


def test_wireplumber_remembers_who_recorded():
    text = "\n".join(
        [
            "[stream-properties]",
            r'Input/Audio:application.name:Brave\sinput={"mute":false}',
            r'Input/Audio:application.name:PipeWire\sALSA\s\oaudacity\c={"volume":1.0}',
            r"Input/Video:media.name:OBS\sPipeWire\sCamera={}",
            r'Output/Audio:application.name:Blender={"mute":false}',
        ]
    )
    assert mi.recorded_before(text) == {
        "brave": {mi.MIC},
        "audacity": {mi.MIC},
        "obs pipewire camera": {mi.CAMERA},
    }


def _app(app_id="org.example.App", **kw):
    return DesktopApp(app_id=app_id, desktop_filename=f"{app_id}.desktop", desktop_path="", name="App", **kw)


def test_apps_get_what_they_record_and_when_they_last_did(monkeypatch):
    app = _app(binary_name="recorder")
    monkeypatch.setattr(mi, "devices_in_use", lambda: {"recorder": {mi.MIC}})
    mi.attach([app], now=1000.0)
    assert app.records == [mi.MIC]
    monkeypatch.setattr(mi, "devices_in_use", dict)
    mi.WIREPLUMBER_STREAMS.parent.mkdir(parents=True)
    mi.WIREPLUMBER_STREAMS.write_text("Input/Audio:application.name:recorder={}\nInput/Video:application.name:App={}\n")
    mi.attach([app], now=2000.0)
    assert app.records == []
    assert app.recorded == {mi.MIC: 1000.0, mi.SCREEN: 0.0}  # a known time beats "at some time"


# --- saved screen-sharing grants --------------------------------------------------------------------

KDE_SCREEN = bytes.fromhex(
    "000000030000000e006f0075007400700075007400730000000900000000010000000a000000001000310034003400300078003400310031"
    "0000000c0072006500670069006f006e00000013000000000000000000ffffffffffffffff0000000e00770069006e0064006f0077007300"
    "0100000000000019514c6973743c57696e646f77526573746f7265496e666f3e0000000000"
)


def _qt(text):
    raw = text.encode("utf-16-be")
    return struct.pack(">I", len(raw)) + raw


def _kde(blob):
    return ("(suv)", ("KDE", 1, ("ay", blob)))


def test_kde_grants_say_what_they_cover():
    assert screen_grants.scope(_kde(KDE_SCREEN)) == [("screen", "")]  # as written by Plasma 6.8
    kind = b"QList<WindowRestoreInfo>\0"
    windows = (
        struct.pack(">IBI", 0x10000, 0, len(kind)) + kind + struct.pack(">I", 1) + _qt("org.kde.kate") + _qt("notes")
    )
    blob = struct.pack(">I", 1) + _qt("windows") + windows
    assert screen_grants.scope(_kde(blob)) == [("window", "notes")]
    assert screen_grants.describe([("screen", ""), ("window", "notes")]) == "the whole screen, the window “notes”"


@pytest.mark.parametrize("n", range(0, len(KDE_SCREEN), 7))
def test_a_cut_off_grant_is_unknown_not_a_crash(n):
    assert screen_grants.scope(_kde(KDE_SCREEN[:n])) == []


def test_gnome_grants_and_unknown_desktops():
    streams = [(0, 1, ("s", "DEL:U2720Q")), (1, 2, ("(ss)", ("org.gnome.Nautilus", "Home")))]
    data = ("(suv)", ("GNOME", 1, ("(xxa(uuv))", (0, 0, streams))))
    assert screen_grants.scope(data) == [("screen", ""), ("window", "Home")]
    assert screen_grants.scope(("(suv)", ("hyprland", 3, ("a{sv}", {})))) == []
    assert screen_grants.scope(("y", 0)) == []


# --- the compositor ---------------------------------------------------------------------------------


class FakeCompositor(threading.Thread):
    """Offers `interfaces`, and records the security context a client asks for."""

    def __init__(self, path, interfaces, refuse=""):
        super().__init__(daemon=True)
        self.interfaces, self.refuse = interfaces, refuse
        self.context, self.fds, self.committed = {}, [], False
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(path))
        self.server.listen()

    def run(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            with conn:
                self.serve(conn)

    def serve(self, conn):
        bound, buffer = {}, b""
        while True:
            chunk, fds, _flags, _addr = socket.recv_fds(conn, 65536, 4)
            self.fds += fds
            if not chunk:
                return
            buffer += chunk
            while len(buffer) >= 8:
                obj, word = struct.unpack_from("=II", buffer)
                size, op = word >> 16, word & 0xFFFF
                body, buffer = buffer[8:size], buffer[size:]
                if (obj, op) == (1, 1):
                    for name, interface in enumerate(self.interfaces, 1):
                        event = struct.pack("=I", name) + wc._string(interface) + struct.pack("=I", 1)
                        conn.sendall(struct.pack("=II", 2, (8 + len(event)) << 16) + event)
                elif (obj, op) == (1, 0):
                    if self.committed and self.refuse:
                        error = struct.pack("=II", 1, 0) + wc._string(self.refuse)
                        conn.sendall(struct.pack("=II", 1, (8 + len(error)) << 16) + error)
                    else:
                        conn.sendall(struct.pack("=III", struct.unpack("=I", body)[0], 12 << 16, 0))
                elif obj == 2:
                    interface, at = wc._read_string(body, 4)
                    bound[struct.unpack_from("=I", body, at + 4)[0]] = interface
                elif bound.get(obj) == wc.MANAGER and op == 1:
                    bound[struct.unpack("=I", body)[0]] = "context"
                elif bound.get(obj) == "context" and op in (1, 2, 3):
                    self.context[op] = wc._read_string(body, 0)[0]
                elif bound.get(obj) == "context" and op == 4:
                    self.committed = True


@pytest.fixture
def runtime():
    """A runtime folder with a short path, as sockets need."""
    with tempfile.TemporaryDirectory(prefix="bl-", dir="/tmp") as folder:
        yield Path(folder)


@pytest.fixture
def desktop(runtime, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-7")
    started = []

    def start(*interfaces, refuse=""):
        fake = FakeCompositor(runtime / "wayland-7", ["wl_compositor", *interfaces], refuse)
        fake.start()
        started.append(fake)
        return fake

    yield start
    for fake in started:
        fake.server.close()


def test_what_the_desktop_offers_everyone(desktop, monkeypatch):
    desktop("zkde_screencast_unstable_v1", "org_kde_kwin_fake_input", wc.MANAGER)
    assert wc.look() == wc.Desktop(frozenset({wc.CAPTURE, wc.INPUT}), can_tag=True)
    monkeypatch.delenv("WAYLAND_DISPLAY")
    assert wc.look() is None


def test_a_sandbox_gets_a_socket_of_its_own_that_ends_with_it(desktop):
    fake = desktop("zwlr_screencopy_manager_v1", wc.MANAGER)
    context = wc.SecurityContext("org.kde.kate")
    assert fake.committed
    assert (fake.context[1], fake.context[2]) == (wc.ENGINE, "org.kde.kate")
    listener, ends = fake.fds
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect(context.socket_path)
    client.close()
    assert socket.socket(fileno=listener).accept()  # the compositor can take its clients
    context.close()
    assert os.read(ends, 1) == b""  # and is told when the sandbox ended
    os.close(ends)
    assert not os.path.exists(context.socket_path)


def test_sockets_of_killed_launchers_are_swept(runtime):
    listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    for name in ("dead", "starting", "alive"):
        sock = listening if name == "alive" else socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(str(runtime / name))
        if name != "alive":
            sock.close()
        if name != "starting":
            os.utime(runtime / name, (1, 1))
    listening.listen()
    wc.sweep_sockets(runtime)
    assert {p.name for p in runtime.iterdir()} == {"starting", "alive"}
    listening.close()


def test_desktops_that_cannot_or_need_not_tag(desktop):
    desktop("zwlr_screencopy_manager_v1")
    with pytest.raises(wc.WaylandError):
        wc.SecurityContext("x")


def test_a_desktop_with_nothing_to_hold_back(desktop):
    desktop()
    with pytest.raises(LookupError):
        wc.SecurityContext("x")


def test_a_refusal_leaves_nothing_behind(desktop, runtime):
    desktop("zwlr_screencopy_manager_v1", wc.MANAGER, refuse="no")
    with pytest.raises(wc.WaylandError, match="no"):
        wc.SecurityContext("x")
    assert list((runtime / "blocker/wayland").iterdir()) == []


def test_launches_use_the_tagged_socket_unless_allowed_control(desktop, runtime):
    desktop("zkde_screencast_unstable_v1", wc.MANAGER)
    profile = BwrapProfile(app_id="org.kde.kate", exec_cmd="kate", dbus_session=False, landlock_scope=False)
    with prepare_launch(profile) as launch:
        i = launch.argv.index(str(runtime / "wayland-7"))
        own = launch.argv[i - 1]
        assert own.startswith(str(runtime / "blocker/wayland/org.kde.kate-"))
        assert not launch.warnings
    assert not os.path.exists(own)
    profile.wayland_control = True
    with prepare_launch(profile) as launch:
        i = launch.argv.index(str(runtime / "wayland-7"))
        assert launch.argv[i - 1] == "--bind-try"


def test_a_desktop_that_cannot_tag_is_said_out_loud(desktop):
    desktop("zwlr_screencopy_manager_v1")
    with prepare_launch(BwrapProfile(app_id="x", exec_cmd="x", dbus_session=False, seccomp=False)) as launch:
        assert any("without asking" in w for w in launch.warnings)


def test_preview_binds_the_normal_socket(monkeypatch):
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    argv = build_bwrap_argv(BwrapProfile(app_id="x", exec_cmd="x"))
    assert any(a.endswith("/wayland-0") for a in argv)


# --- what the permission list says ------------------------------------------------------------------


def _row(rows, key):
    return next(r for r in rows if r.key == key)


def test_the_screen_row_is_honest_about_the_desktop():
    bw = BwrapProfile(app_id="x")
    open_desktop = _app(desktop_powers=frozenset({wc.CAPTURE}))
    row = _row(permission_rows(bw, LAUNCH_NONE, app=open_desktop), "screen")
    assert (row.access, row.restricted) == ("Allowed", False)
    assert "only asks for apps in a sandbox" in row.note
    row = _row(permission_rows(bw, LAUNCH_WRAPPED, app=open_desktop), "screen")
    assert (row.access, row.restricted, row.note) == ("Asks first", True, "")
    assert _row(permission_rows(bw, LAUNCH_NONE, app=_app()), "screen").access == "Asks first"  # GNOME
    bw.wayland_control = True
    assert _row(permission_rows(bw, LAUNCH_WRAPPED, app=open_desktop), "screen").access == "Allowed"


def test_rows_mention_use_and_saved_grants():
    grant = PortalGrantEntry("screencast", "Screen", "id", "x", ["yes"], True, scope=[("screen", "")])
    app = _app(records=["microphone"], recorded={"microphone": 5.0, "camera": 0.0}, portal_grants=[grant])
    rows = permission_rows(BwrapProfile(app_id="x"), LAUNCH_WRAPPED, app=app)
    assert _row(rows, "audio").note == "recording now"
    assert _row(rows, "camera").note == "has recorded"
    assert _row(rows, "screen").note == "may capture the whole screen again without asking"


def test_posture_names_who_does_not_have_to_ask(tmp_path, monkeypatch):
    grants = [PortalGrant("screencast", "Screen", "tok", a, ["yes"], True, [("screen", "")]) for a in ("obs", "")]
    monkeypatch.setattr("blocker.backends.portal_intel.scan_all_portal_grants", lambda: grants)
    monkeypatch.setattr(wc, "look", lambda: wc.Desktop(frozenset({wc.CAPTURE}), can_tag=True))
    kwinrc = tmp_path / "kwinrc"
    kwinrc.write_text("[Xwayland]\nScale=1\nXwaylandEisNoPromptApps=steam\n")
    (check,) = system_posture._check_screen_access(kwinrc)
    assert check.variant == "amber"
    assert "asking: obs." in check.summary and "asking: steam." in check.summary
    assert "screencast tok" in check.guidance
    monkeypatch.setattr(wc, "look", lambda: wc.Desktop())
    assert system_posture._check_screen_access(kwinrc)[0].variant == "green"
    monkeypatch.setattr(wc, "look", lambda: None)
    monkeypatch.setenv("XDG_SESSION_TYPE", "tty")
    assert system_posture._check_screen_access(kwinrc) == []
