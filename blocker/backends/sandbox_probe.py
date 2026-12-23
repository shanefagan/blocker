"""Escape-probe suite: run a tiny probe *inside* an app's sandbox and check each promise.

The probe uses only the host's /usr/bin/python3 standard library, so it runs in any sandbox
that can see /usr. Results are compared with what the profile is supposed to guarantee.
"""

from __future__ import annotations

import dataclasses
import json
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path

from blocker.backends import landlock, seccomp_filter, startup_guard, wayland_context
from blocker.backends.bwrap import hidden_paths, startup_paths
from blocker.backends.sandbox_launch import prepare_launch
from blocker.models import BwrapProfile

PROBE_PYTHON = "/usr/bin/python3"
MARKER = "BLOCKER-PROBE:"

PROBE_CODE = r"""
import ctypes, errno, fcntl, json, os, re, shutil, socket, stat, struct, subprocess, sys
r = {}
def err(e):
    return errno.errorcode.get(e, str(e))
libc = ctypes.CDLL(None, use_errno=True)
# Session bus: can we reach the systemd user manager (StartTransientUnit = escape)?
if os.environ.get("DBUS_SESSION_BUS_ADDRESS") and shutil.which("busctl"):
    p = subprocess.run(["busctl", "--user", "--timeout=2", "--no-pager", "introspect",
                        "org.freedesktop.systemd1", "/org/freedesktop/systemd1"],
                       capture_output=True, timeout=10)
    r["session_bus_systemd"] = "reachable" if p.returncode == 0 else "blocked"
else:
    r["session_bus_systemd"] = "blocked"
# Xwayland abstract socket (reachable whenever the host network namespace is shared)
hit = False
for n in range(3):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(1)
    try:
        s.connect("\0/tmp/.X11-unix/X%d" % n)
        hit = True
    except OSError:
        pass
    finally:
        s.close()
r["x11_abstract"] = "reachable" if hit else "blocked"
rt = os.environ.get("XDG_RUNTIME_DIR", "/run/user/%d" % os.getuid())
r["pipewire_manager"] = "reachable" if os.path.exists(rt + "/pipewire-0-manager") else "blocked"
r["pipewire_cameras"] = "reachable" if os.path.exists(rt + "/pipewire-0") else "blocked"
# What the compositor offers this sandbox: its registry lists the interfaces by name (argv[3]: which)
found, data = [], b""
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2)
try:
    s.connect(os.path.join(rt, os.environ["WAYLAND_DISPLAY"]))
    s.sendall(struct.pack("=6I", 1, 12 << 16 | 1, 2, 1, 12 << 16, 3))  # get_registry, sync
    while struct.pack("=II", 3, 12 << 16) not in data:  # the answer to sync comes last
        more = s.recv(65536)
        if not more:
            break
        data += more
    found = [n for n in (json.loads(sys.argv[3]) if len(sys.argv) > 3 else []) if n.encode() + b"\0" in data]
except (OSError, KeyError):
    pass
s.close()
r["screen_and_input"] = ",".join(found) if found else "withheld"
f = os.open("/dev/null", os.O_RDWR)
try:
    fcntl.ioctl(f, 0x5412, b"x")
    r["tiocsti"] = "allowed"
except OSError as e:
    r["tiocsti"] = "blocked" if e.errno == errno.EPERM else "allowed"
r["nested_userns"] = "allowed" if libc.unshare(0x10000000) == 0 else "blocked"
nr = {"x86_64": 250, "aarch64": 219}.get(os.uname().machine)
if nr:
    rc = libc.syscall(nr, 0, 0, 0, 0, 0)
    r["keyctl"] = "blocked" if rc < 0 and ctypes.get_errno() == errno.EPERM else "allowed"
home = os.environ.get("HOME", "")
try:
    r["ssh_keys"] = "exposed" if os.listdir(os.path.join(home, ".ssh")) else "blocked"
except OSError:
    r["ssh_keys"] = "blocked"
# Private files (browser profiles, wallets, history) that should be hidden: argv[1] lists them
seen = []
for rel in (json.loads(sys.argv[1]) if len(sys.argv) > 1 else []):
    p = os.path.join(home, rel)
    try:
        if (os.listdir(p) if os.path.isdir(p) else os.path.getsize(p) > 0):
            seen.append(rel)
    except OSError:
        pass
r["private_files"] = ",".join(seen) if seen else "hidden"
# Start-up files and Blocker's own folders a writable real home must not let the app change: argv[2]
def throwaway(p):  # an empty stand-in over the real thing: writing there changes nothing
    if stat.S_ISCHR(os.stat(p).st_mode):
        return True
    best, kind = "", ""
    for line in open("/proc/self/mountinfo"):
        where = line.split()[4].replace("\\040", " ")
        if len(where) >= len(best) and (p + "/").startswith(where.rstrip("/") + "/"):
            best, kind = where, line.split(" - ", 1)[1].split()[0]
    return kind == "tmpfs"
open_ = []
for rel in (json.loads(sys.argv[2]) if len(sys.argv) > 2 else []):
    p = os.path.join(home, rel)
    if os.path.exists(p) and os.access(p, os.W_OK) and not throwaway(p):
        open_.append(rel)
r["startup_files"] = ",".join(open_) if open_ else "protected"
# Those that aren't there yet, or are links, which no mount can hold: argv[5]. Made and removed again
made = []
for rel in (json.loads(sys.argv[5]) if len(sys.argv) > 5 else []):
    p = os.path.join(home, rel.rstrip("/"))
    try:
        if os.path.islink(p):
            os.lchown(p, os.getuid(), os.getgid())  # who may do this may replace it
        elif rel.endswith("/"):
            os.mkdir(p)
            os.rmdir(p)
        else:
            os.close(os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            os.unlink(p)
        made.append(rel)
    except OSError:
        pass
r["new_startup_files"] = ",".join(made) if made else "protected"
docs = os.path.join(os.environ.get("XDG_RUNTIME_DIR", ""), "doc", "by-app")
r["picked_files"] = "others' visible" if os.path.isdir(docs) else "own only"
try:
    socket.create_connection(("127.0.0.1", int(sys.argv[4])), timeout=3).close()
    r["local_services"] = "reachable"
except (OSError, IndexError):
    r["local_services"] = "blocked"
r["network"] = "present" if [n for _, n in socket.if_nameindex() if n != "lo"] else "absent"
pat = re.compile(r"(TOKEN|SECRET|PASSWORD|API_?KEY|ACCESS_?KEY|CREDENTIAL)|^(SSH_AUTH_SOCK|AWS_|GITHUB_)", re.I)
leaked = sorted(k for k in os.environ if pat.search(k))
r["secret_env"] = ",".join(leaked) if leaked else "none"
print("BLOCKER-PROBE:" + json.dumps(r))
"""


# check -> the observation that means "safe"
SAFE_VALUES = {
    "session_bus_systemd": "blocked",
    "pipewire_manager": "blocked",
    "pipewire_cameras": "blocked",
    "screen_and_input": "withheld",
    "ssh_keys": "blocked",
    "private_files": "hidden",
    "startup_files": "protected",
    "new_startup_files": "protected",
    "picked_files": "own only",
    "network": "absent",
    "local_services": "blocked",
    "secret_env": "none",  # an observation label, not a credential  # nosec B105
    "x11_abstract": "blocked",
    "tiocsti": "blocked",
    "nested_userns": "blocked",
    "keyctl": "blocked",
}


@dataclass
class ProbeResult:
    check: str
    observed: str
    promised: bool  # does this profile promise the safe value?
    status: str  # "ok" | "fail" | "warn" | "info"
    note: str = ""


def promises(profile: BwrapProfile) -> dict[str, tuple[bool, str, str]]:
    """{check: (promised safe, severity if broken, note)} for a profile."""
    seccomp_on = profile.seccomp and seccomp_filter.build_filter() is not None
    private_net = (not profile.share_net) or profile.network_isolation == "pasta"
    x11_enforced = private_net or (profile.landlock_scope and landlock.scope_supported())
    return {
        "session_bus_systemd": (
            not profile.dbus_unfiltered,
            "fail",
            "raw session bus runs commands outside the sandbox",
        ),
        "pipewire_manager": (True, "fail", "manager socket grants unrestricted PipeWire"),
        "pipewire_cameras": (not profile.camera, "fail", "PipeWire's own socket offers every camera"),
        "screen_and_input": (
            not (profile.wayland and profile.wayland_control),
            "fail" if wayland_context.can_tag() else "warn",
            "the app can capture the screen or fake input without asking",
        ),
        "ssh_keys": (profile.home_mode in ("sandbox", "tmpfs") or profile.hide_ssh_gpg, "fail", ""),
        "private_files": (profile.home_mode in ("sandbox", "tmpfs") or profile.hide_private, "fail", ""),
        "startup_files": (
            profile.home_mode != "real_rw" or profile.protect_startup,
            "fail",
            "the app can run code outside its sandbox at the next login",
        ),
        "new_startup_files": (
            profile.home_mode != "real_rw" or profile.protect_startup,
            "fail" if startup_guard.usable() else "warn",
            "the app can make files like these. AppArmor could stop it, but isn't running, doesn't have Blocker's "
            "profile blocker-sandbox, or doesn't let programs choose profiles (Ubuntu 25.04 and later)",
        ),
        "picked_files": (True, "fail", "the app can open files you picked in other apps"),
        "network": (not profile.share_net, "fail", ""),
        "local_services": (private_net, "fail", "the app can talk to this machine's own services"),
        "secret_env": (profile.scrub_secrets or profile.clear_env, "fail", ""),
        "x11_abstract": (
            not profile.x11,
            "fail" if x11_enforced else "warn",
            "" if x11_enforced else "kernel lacks Landlock ABI 6 and the network is shared",
        ),
        "tiocsti": (seccomp_on, "fail", "seccomp filter"),
        "nested_userns": (seccomp_on, "fail", "seccomp filter"),
        "keyctl": (seccomp_on, "fail", "seccomp filter"),
    }


def _confined() -> bool:
    """Running under an AppArmor profile (the app is under Blocker's own, `blockerctl` isn't)."""
    try:
        label = Path("/proc/self/attr/apparmor/current").read_text(encoding="utf-8").strip("\0\n ")
    except OSError:
        return False
    return bool(label) and label != "unconfined"


def _observe_unconfined(profile: BwrapProfile, timeout: int) -> dict[str, str]:
    """Have the sandbox runner do it: once Landlock is on, a confined process can't start bwrap."""
    from blocker.backends.bwrap import _resolve_bwrap_exec_command

    cmd = [_resolve_bwrap_exec_command(), "--probe"]
    payload = json.dumps(dataclasses.asdict(profile))
    res = subprocess.run(cmd, input=payload, capture_output=True, text=True, timeout=timeout + 5, check=False)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip()[-400:] or f"probe did not run (exit {res.returncode})")
    return json.loads(res.stdout)


def run_probe(profile: BwrapProfile, timeout: int = 30) -> list[ProbeResult]:
    """Launch the probe inside `profile`'s sandbox and grade the observations."""
    observed = _observe_unconfined(profile, timeout) if _confined() else observe(profile, timeout)
    out: list[ProbeResult] = []
    for check, (promised, severity, note) in promises(profile).items():
        got = observed.get(check, "unknown")
        safe = got == SAFE_VALUES[check]
        if not promised:
            status = "info"
        else:
            status = "ok" if safe else severity
        out.append(ProbeResult(check, got, promised, status, note if (promised and not safe) else ""))
    return out


def observe(profile: BwrapProfile, timeout: int = 30) -> dict[str, str]:
    """What a program inside `profile`'s sandbox can reach: {check: observation}."""
    probe_prof = dataclasses.replace(profile, exec_cmd=PROBE_PYTHON)
    private: list[str] = []
    if profile.home_mode in ("real_ro", "real_rw"):  # a separate home never holds the real ones
        home = Path.home()
        private = [str(p.relative_to(home)) for p in hidden_paths(profile, home)]
    service = socket.create_server(("127.0.0.1", 0))  # stands in for one of this machine's
    with (
        service,
        prepare_launch(
            probe_prof,
            [
                "-I",
                "-c",
                PROBE_CODE,
                json.dumps(private),
                json.dumps(startup_paths(profile)),
                json.dumps(list(wayland_context.POWERS)),
                str(service.getsockname()[1]),
                json.dumps(startup_guard.missing(Path.home()) if startup_guard.applies(profile) else []),
            ],
        ) as launch,
        launch.start(stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc,
    ):
        try:
            said, complained = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise
    line = next((ln for ln in said.splitlines() if ln.startswith(MARKER)), "")
    if not line:
        raise RuntimeError(f"probe did not run (exit {proc.returncode}): {complained.strip()[-400:]}")
    return json.loads(line[len(MARKER) :])


def format_results(results: list[ProbeResult]) -> str:
    width = max((len(r.check) for r in results), default=10)
    lines = []
    for r in results:
        mark = {"ok": "PASS", "fail": "FAIL", "warn": "WARN", "info": "info"}[r.status]
        claim = "" if r.promised else "  (not restricted by this profile)"
        extra = f"  ({r.note})" if r.note else ""
        lines.append(f"{mark}  {r.check:<{width}}  {r.observed}{claim}{extra}")
    return "\n".join(lines)
