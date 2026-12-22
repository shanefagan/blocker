"""Which apps record: the microphone, a camera or the screen, now and before.

Now comes from PipeWire (`pw-dump`: streams that are running and what they are linked to) and from
programs holding a camera or microphone device open themselves. Before comes from Blocker's own
short record, and from WirePlumber, which keeps the volume of every program that ever recorded.
Playing sound isn't recorded here. Only names and times are read, never sound or pictures.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import time
from collections.abc import Callable, Iterable
from pathlib import Path

from blocker.backends.net_intel import match_exe_keys, resolve_wrapper_targets
from blocker.backends.proc_sockets import process_devices
from blocker.i18n import N_
from blocker.models import DesktopApp

MIC, CAMERA, SCREEN, SYSTEM_SOUND = "microphone", "camera", "screen", "system-sound"
USE_LABELS = {
    MIC: N_("the microphone"),
    CAMERA: N_("a camera"),
    SCREEN: N_("the screen"),
    SYSTEM_SOUND: N_("what other apps play"),
}
SEEN_PATH = Path.home() / ".local" / "share" / "blocker" / "media_seen.json"
WIREPLUMBER_STREAMS = (
    Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state") / "wireplumber" / "stream-properties"
)
# The sound server and its helpers hold devices open for everybody else
_PLUMBING = frozenset({"pipewire", "pipewire-pulse", "wireplumber", "pulseaudio", "pw-dump"})


def _process_exe(pid: int) -> str:
    try:
        return str(Path(f"/proc/{pid}/exe").readlink()).removesuffix(" (deleted)")
    except OSError:
        return ""


def _client_program(props: dict, exe_of: Callable[[int], str]) -> str:
    """The program behind a PipeWire client: its path, else its name.

    PipeWire knows the real process of a direct client. One that comes through the PulseAudio server
    only says who it is; inside a sandbox its process ID means nothing here, so the name must fit.
    """
    real = exe_of(int(props.get("pipewire.sec.pid") or 0))
    if real and Path(real).name not in _PLUMBING:
        return real
    name = str(props.get("application.process.binary") or "").removesuffix(" (deleted)")
    claimed = exe_of(int(props.get("application.process.id") or 0))
    return claimed if claimed and Path(claimed).name == name else name


def recording_now(objects: list[dict], exe_of: Callable[[int], str] = _process_exe) -> dict[str, set[str]]:
    """{program: what it records} from `pw-dump`'s objects."""
    props: dict[int, dict] = {}
    running: set[int] = set()
    clients: dict[int, dict] = {}
    links: list[dict] = []
    for obj in objects:
        kind = str(obj.get("type", "")).rsplit(":", 1)[-1]
        info = obj.get("info") or {}
        if kind == "Node":
            props[obj["id"]] = info.get("props") or {}
            if info.get("state") == "running":
                running.add(obj["id"])
        elif kind == "Client":
            clients[obj["id"]] = info.get("props") or {}
        elif kind == "Link":
            links.append(info)
    out: dict[str, set[str]] = {}
    for link in links:
        sink, source = link.get("input-node-id"), link.get("output-node-id")
        node = props.get(sink, {})
        media = str(node.get("media.class", ""))
        if sink not in running or media not in ("Stream/Input/Audio", "Stream/Input/Video"):
            continue
        origin = props.get(source, {})
        origin_class = str(origin.get("media.class", ""))
        if media == "Stream/Input/Video":
            use = CAMERA if origin.get("media.role") == "Camera" else SCREEN
        else:
            use = SYSTEM_SOUND if origin_class.startswith(("Audio/Sink", "Stream/Output")) else MIC
        program = _client_program(clients.get(node.get("client.id"), node), exe_of)
        if program and Path(program).name not in _PLUMBING:
            out.setdefault(program, set()).add(use)
    return out


def _pw_dump() -> list[dict]:
    exe = shutil.which("pw-dump")
    if not exe:
        return []
    with contextlib.suppress(OSError, subprocess.SubprocessError, ValueError):
        res = subprocess.run([exe], capture_output=True, text=True, timeout=3, check=False)
        data = json.loads(res.stdout) if res.returncode == 0 else []
        return [o for o in data if isinstance(o, dict) and "id" in o] if isinstance(data, list) else []
    return []


def devices_in_use(devices: Iterable[tuple[int, str, list[str]]] | None = None) -> dict[str, set[str]]:
    """{program: what it records} for programs that opened the camera or microphone device directly."""
    out: dict[str, set[str]] = {}
    for _pid, exe, paths in process_devices() if devices is None else devices:
        if Path(exe).name in _PLUMBING:
            continue
        for path in paths:
            if path.startswith("/dev/video"):
                out.setdefault(exe, set()).add(CAMERA)
            elif re.fullmatch(r"/dev/snd/pcmC\d+D\d+c", path):
                out.setdefault(exe, set()).add(MIC)
    return out


def recorded_before(text: str) -> dict[str, set[str]]:
    """{program name, lower case: what it recorded at some time} from WirePlumber's stream settings."""
    out: dict[str, set[str]] = {}
    for line in text.splitlines():
        m = re.match(r"Input/(Audio|Video):(?:application\.name|application\.id|media\.name):(.+?)=\{", line)
        if not m:
            continue
        name = m[2].replace(r"\s", " ").replace(r"\o", "[").replace(r"\c", "]")
        if inner := re.fullmatch(r"(?:PipeWire ALSA|ALSA plug-in) \[(.+)\]", name):
            name = inner[1]
        name = name.lower().removesuffix(" input")
        # WirePlumber doesn't say what was recorded: sound is nearly always the microphone
        video = CAMERA if "camera" in name else SCREEN
        out.setdefault(name, set()).add(MIC if m[1] == "Audio" else video)
    return out


def _load_seen() -> dict[str, dict[str, float]]:
    with contextlib.suppress(OSError, ValueError):
        data = json.loads(SEEN_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {a: v for a, v in data.items() if isinstance(v, dict)}
    return {}


def attach(apps: list[DesktopApp], now: float | None = None) -> None:
    """Fill in each app's `records` (now) and `recorded` ({use: when, 0 if unknown})."""
    ts = time.time() if now is None else now
    current = recording_now(_pw_dump())
    for exe, uses in devices_in_use().items():
        current.setdefault(exe, set()).update(uses)
    before: dict[str, set[str]] = {}
    with contextlib.suppress(OSError):
        before = recorded_before(WIREPLUMBER_STREAMS.read_text(encoding="utf-8", errors="replace"))
    by_name: dict[str, set[str]] = {}  # programs known only by name: those in a sandbox
    for program, uses in current.items():
        if "/" not in program:
            by_name.setdefault(program.lower(), set()).update(uses)
    seen = _load_seen()
    changed = False
    for app in apps:
        uses: set[str] = set()
        if app.binary_path and current:
            targets = resolve_wrapper_targets(app.binary_path)
            for key in match_exe_keys(app.binary_path, app.binary_name, current, wrapper_targets=targets):
                uses |= current[key]
        names = {n.lower() for n in (app.name, app.binary_name, app.app_id) if n}
        for name in names:
            uses |= by_name.get(name, set())
        app.records = sorted(uses)
        if uses:
            seen.setdefault(app.app_id, {}).update(dict.fromkeys(uses, ts))
            changed = True
        old = {use: 0.0 for name in names for use in before.get(name, ())}
        app.recorded = old | {k: float(v) for k, v in seen.get(app.app_id, {}).items() if k in USE_LABELS}
    if changed:
        with contextlib.suppress(OSError):
            SEEN_PATH.parent.mkdir(parents=True, exist_ok=True)
            tmp = SEEN_PATH.with_suffix(".tmp")
            tmp.write_text(json.dumps(seen, indent=1), encoding="utf-8")
            tmp.replace(SEEN_PATH)
