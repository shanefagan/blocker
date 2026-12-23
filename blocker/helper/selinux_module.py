"""One SELinux domain per app, holding the limits you chose. Rendered and loaded by the root helper.

Desktop apps normally run in `unconfined_t`, which SELinux lets do nearly anything. Blocker gives an
app a domain of its own that may do the same, minus explicit denials: the same idea as its AppArmor
rules, and as unlikely to break the app. The domain comes from the program file's label, so it holds
however the app is started, in or outside a sandbox.

What an app is limited to is a small file in STORE, which anyone can read and only root can write.
The loaded policy follows from it (`sync`), so putting the file back undoes a change. Callers only
name a program, limits from a fixed list and a mode; the policy text is written here.

Needs CIL's `deny` rules (SELinux userspace 3.6: Fedora 40, RHEL 9.4, openSUSE Tumbleweed).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
STORE = Path("/var/lib/blocker/selinux")
PROGRAM_ROOTS = ("/usr/", "/opt/")
MAX_PROGRAMS = 8
ENFORCE, LOG, OFF = "enforce", "log", "off"
PRIORITY = "400"  # semodule's default for local modules: above the distribution's own (100, 200)
NAME_RE = re.compile(r"^blocker_[a-z0-9_]{1,40}_[0-9a-f]{8}\Z")
_PATH_RE = re.compile(r"^/[A-Za-z0-9_./+@-]+\Z")

# Limit -> what the app's domain may not do
_SOCKETS = ("tcp_socket", "udp_socket", "rawip_socket", "icmp_socket", "sctp_socket", "dccp_socket", "packet_socket")
_READ = "(read write append open)"
LIMITS: dict[str, tuple[str, ...]] = {
    "network": tuple(f"self ({cls} (create))" for cls in _SOCKETS),
    "camera": (f"v4l_device_t (chr_file {_READ})",),
    "usb": (f"usb_device_t (chr_file {_READ})",),
    "keys": tuple(
        rule
        for secret in ("ssh_home_t", "gpg_secret_t")
        for rule in (f"{secret} (file {_READ})", f"{secret} (dir (read open search))", f"{secret} (sock_file (write))")
    ),
}
# Always: the app may not step out of its domain or take over other programs
_ALWAYS = ("unconfined_t (process (transition dyntransition ptrace))",)

# What makes unconfined_t unconfined, except what only administration needs (loading policy, kernel
# modules). Each is optional: distributions differ slightly.
_DOMAIN_ATTRIBUTES = (
    "application_domain_type",
    "corenet_unconfined_type",
    "corenet_unlabeled_type",
    "dbusd_unconfined",
    "devices_unconfined_type",
    "domain",
    "files_unconfined_type",
    "filesystem_unconfined_type",
    "kern_unconfined",
    "kernel_system_state_reader",
    "login_userdomain",
    "named_filetrans_domain",  # ~/.ssh and the like get their label whoever creates them
    "netlabel_peer_type",
    "nsswitch_domain",
    "process_uncond_exempt",
    "process_user_target",
    "syslog_client_type",
    "unconfined_domain_type",
    "unconfined_usertype",
    "userdom_filetrans_type",
    "userdom_home_reader_type",
    "userdomain",
    "x_domain",
    "xserver_unconfined_type",
)
# What unconfined_t has in its own name rather than through an attribute, as far as desktop apps use it
# (`sesearch -A -s unconfined_t -ds` on Fedora 45). {d} is the app's domain.
_DOMAIN_RULES = (
    "(booleanif (not deny_execmem) (true (allow {d} self (process (execmem)))))",  # JavaScript engines
    "(booleanif selinuxuser_execstack (true (allow {d} self (process (execstack)))))",
    "(allow {d} self (user_namespace (create)))",  # browsers' own sandboxes, and the rights inside one:
    "(allow {d} self (cap_userns (not (sys_module))))",
    "(allow {d} self (cap2_userns (all)))",
    "(allow {d} self (io_uring (sqpoll)))",
    "(allow {d} self (perf_event (open cpu)))",
    "(allow {d} self (dir (write add_name remove_name)))",
    "(allow {d} self (fifo_file (create link rename setattr unlink)))",
    "(allow {d} self (x_drawable (all)))",
    "(allow {d} self (x_colormap (all)))",
    "(allow {d} nscd_t (nscd (getserv getnetgrp getstat shmempwd shmemgrp shmemhost shmemserv shmemnetgrp)))",
    *(
        f"(typetransition {{d}} tmp_t {cls} user_tmp_t)"
        for cls in ("file", "dir", "lnk_file", "sock_file", "fifo_file")
    ),
    *(f"(typetransition {{d}} tmpfs_t {cls} user_tmpfs_t)" for cls in ("file", "dir", "lnk_file")),
    # And what others may do to it
    "(allow domain {d} (fd (use)))",
    "(allow domain {d} (process (sigchld)))",
    "(allow daemon {d} (process (signull)))",
    "(allow pulseaudio_client {d} (process (signull)))",
    "(allow rtkit_daemon_t {d} (process (getattr setsched)))",  # real-time priority for sound
    "(allow bluetooth_t {d} (unix_stream_socket (read write)))",
    "(allow systemd_logind_t {d} (shm (destroy)))",
    "(allow systemd_logind_t {d} (msgq (destroy)))",
)
_FILE_ATTRIBUTES = (
    "base_file_type",
    "base_ro_file_type",
    "entry_type",
    "exec_type",
    "file_type",
    "non_auth_file_type",
    "non_security_file_type",
)
# The relabelled program stays an ordinary program to everyone but you: system services may run it,
# and one that systemd starts gets the domain it had before. {x} is its label.
_FILE_RULES = (
    "(allow domain {x} (file (getattr open read map ioctl lock execute execute_no_trans)))",
    "(typetransition init_t {x} process unconfined_service_t)",
    "(allow unconfined_service_t {x} (file (entrypoint)))",
)
# Labels many programs share. Anything else is a label of the program's own, which stays.
SHARED_LABELS = frozenset({"bin_t", "lib_t", "usr_t", "textrel_shlib_t", "application_exec_t", "unlabeled_t"})
# Programs that run other programs: a limit on one would hit everything started through it
_SHELL_LIKE = re.compile(
    r"^(?:(?:ba|da|k|mk|z|c|tc|fi)?sh|env|busybox|sudo|su|doas|pkexec|run0|runuser|setpriv|nohup|timeout|xargs|"
    r"python[\d.]*|perl[\d.]*|ruby[\d.]*|lua[\d.]*|node|nodejs|deno|bun|gjs|php[\d.]*|java|mono|dotnet|electron[\d]*|"
    r"wine(?:64)?|qemu-.*|bwrap|flatpak|snap|podman|docker|toolbox|distrobox|xdg-open|xdg-dbus-proxy|"
    r"systemd.*|systemctl|login|sshd|gdm.*|sddm.*|dbus-.*|Xorg|Xwayland|gnome-shell|gnome-session.*|kwin.*|"
    r"plasmashell|startplasma.*|sway|Hyprland|rpm|dnf[\d]*|zypper|blocker.*)$"
)


def program_problem(path: str) -> str:
    """Why this program can't have a domain of its own; '' when it can. Needs no privileges."""
    p = Path(path)
    if not _PATH_RE.match(path) or not path.startswith(PROGRAM_ROOTS) or str(p) != path or ".." in p.parts:
        return "only programs in /usr and /opt can have SELinux limits"
    if _SHELL_LIKE.match(p.name):
        return f"{p.name} runs other programs, which would get the same limits"
    try:
        if p.resolve(strict=True) != p:
            return "it is a link to another program"
        st = p.stat()
        if not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o111:
            return "it isn't a program"
        if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
            return "it runs with extra privileges (setuid)"
        for part in (p, *p.parents):
            st = part.stat()
            if st.st_uid != 0 or st.st_mode & 0o022:
                return f"{part} can be changed by others than root"
    except OSError as exc:
        return exc.strerror or str(exc)
    return ""


def module_name(path: str) -> str:
    """The module, and with `_t` the domain, of the app whose main program this is."""
    slug = re.sub(r"[^a-z0-9]+", "_", Path(path).name.lower()).strip("_")[:40].strip("_") or "app"
    return f"blocker_{slug}_{hashlib.sha256(path.encode()).hexdigest()[:8]}"


def parse(target: object, argv: object) -> dict | None:
    """The state a `selinux_confine` action asks for: {programs, limits, mode}, or None for off.

    target = the app's main program; argv = [enforce | log | off, limits and further programs...].
    """
    if not isinstance(target, str) or not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
        raise ValueError("selinux_confine needs a program and a list of words")
    if not argv or argv[0] not in (ENFORCE, LOG, OFF):
        raise ValueError(f"SELinux mode must be {ENFORCE}, {LOG} or {OFF}")
    programs = [target, *(a for a in argv[1:] if a.startswith("/"))]
    limits = [a for a in argv[1:] if not a.startswith("/")]
    if argv[0] == OFF:
        if len(argv) > 1 or not _PATH_RE.match(target):
            raise ValueError("off takes nothing else")
        return None
    if unknown := sorted(set(limits) - set(LIMITS)):
        raise ValueError(f"Unknown SELinux limit: {', '.join(unknown)}")
    if not limits:
        raise ValueError("No SELinux limit given")
    if len(set(programs)) != len(programs) or len(programs) > MAX_PROGRAMS:
        raise ValueError(f"At most {MAX_PROGRAMS} different programs")
    for path in programs:
        if problem := program_problem(path):
            raise ValueError(f"{path}: {problem}")
    return {"programs": programs, "limits": sorted(set(limits)), "mode": argv[0]}


def state_file(target: str) -> Path:
    return STORE / f"{module_name(target)}.json"


def read_state(path: Path) -> dict | None:
    """A state file's content, checked; None when missing or not one of ours."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        programs = [(str(p["path"]), str(p["label"])) for p in data["programs"]]
        ok = (
            NAME_RE.match(path.stem)
            and programs
            and module_name(programs[0][0]) == path.stem
            and all(_PATH_RE.match(p) and re.fullmatch(r"\w*", label) for p, label in programs)
            and data["limits"]
            and set(data["limits"]) <= set(LIMITS)
            and data["mode"] in (ENFORCE, LOG)
        )
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return data if ok else None


def _tool(name: str) -> str:
    found = shutil.which(name, path=SAFE_PATH)
    if not found:
        raise FileNotFoundError(f"{name} not found (it comes with SELinux's policycoreutils)")
    return found


def _run(argv: list[str], timeout: int = 60) -> tuple[bool, str]:
    res = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, env={"PATH": SAFE_PATH})
    return res.returncode == 0, "\n".join(x for x in (res.stdout.strip(), res.stderr.strip()) if x)


def own_label(path: str, known: dict[str, str]) -> str:
    """The program's own label (say mozilla_exec_t) if it has one, '' for a shared one such as bin_t."""
    if path in known:
        return known[path]  # Blocker relabelled it before: what it was then
    try:
        label = os.getxattr(path, "security.selinux").decode().rstrip("\0").split(":")[2]
    except (OSError, IndexError, ValueError):
        return ""
    return "" if label in SHARED_LABELS or label.startswith("blocker_") else label


def render(name: str, state: dict) -> str:
    """The policy module, in SELinux's CIL language."""
    domain, exec_type = f"{name}_t", f"{name}_exec_t"
    out = [f"; Written by Blocker from {STORE / name}.json. Changes here are lost."]
    out += [f"(type {domain})", f"(roletype unconfined_r {domain})"]
    out += [f"(optional {name}_{a} (typeattributeset {a} ({domain})))" for a in _DOMAIN_ATTRIBUTES]
    out += [f"(optional {name}_rule{i} {rule.format(d=domain)})" for i, rule in enumerate(_DOMAIN_RULES)]
    relabelled = [p["path"] for p in state["programs"] if not p["label"]]
    if relabelled:
        out += [f"(type {exec_type})", f"(roletype object_r {exec_type})"]
        out += [f"(optional {name}_exec_{a} (typeattributeset {a} ({exec_type})))" for a in _FILE_ATTRIBUTES]
        out += [f"(optional {name}_exec_rule{i} {rule.format(x=exec_type)})" for i, rule in enumerate(_FILE_RULES)]
        for path in relabelled:
            pattern = re.sub(r"([.+])", r"\\\1", path)
            out.append(f'(filecon "{pattern}" file (system_u object_r {exec_type} ((s0)(s0))))')
    labels = dict.fromkeys([exec_type] if relabelled else [])
    labels |= dict.fromkeys(p["label"] for p in state["programs"] if p["label"])
    for label in labels:
        out.append(f"(allow {domain} {label} (file (entrypoint)))")
        out.append(f"(typetransition unconfined_t {label} process {domain})")
    out.append(f"(allow unconfined_t {domain} (process (transition noatsecure siginh rlimitinh)))")
    out.append(f"(allow unconfined_t {domain} (process2 (nnp_transition nosuid_transition)))")
    out += [f"(deny {domain} {rule})" for rule in (*_ALWAYS, *(r for x in state["limits"] for r in LIMITS[x]))]
    if state["mode"] == LOG:
        out.append(f"(typepermissive {domain})")
    return "\n".join(out) + "\n"


def sync(name: str) -> tuple[bool, str]:
    """Make the loaded policy and the programs' labels match the app's state file (or its absence)."""
    if not NAME_RE.match(name):
        raise ValueError(f"Not a Blocker module: {name}")
    semodule, state = _tool("semodule"), read_state(STORE / f"{name}.json")
    if state is None:
        ok, msg = _run([semodule, "-X", PRIORITY, "-r", name], timeout=300)
        return (True, "") if ok or "No such file" in msg else (False, msg)
    with tempfile.TemporaryDirectory(prefix="blocker-selinux-") as tmp:
        module = Path(tmp) / f"{name}.cil"
        module.write_text(render(name, state), encoding="utf-8")
        return _run([semodule, "-X", PRIORITY, "-i", str(module)], timeout=300)


def relabel(programs: list[str]) -> tuple[bool, str]:
    """Give program files the label the loaded policy says."""
    here = [p for p in programs if Path(p).is_file()]
    return _run([_tool("restorecon"), "-F", *here]) if here else (True, "")


def confine(target: str, argv: list[str]) -> tuple[bool, str]:
    """Carry out a `selinux_confine` action."""
    wanted, path = parse(target, argv), state_file(target)
    old = read_state(path)
    known = {p["path"]: p["label"] for p in (old or {}).get("programs", [])}
    if wanted is None:
        path.unlink(missing_ok=True)
        programs = list(known) or [target]
    else:
        programs = list(dict.fromkeys([*wanted["programs"], *known]))
        entries = [{"path": p, "label": own_label(p, known)} for p in wanted["programs"]]
        STORE.mkdir(mode=0o755, parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({**wanted, "programs": entries}, indent=2) + "\n", encoding="utf-8")
        tmp.chmod(0o644)
        tmp.replace(path)
    ok, msg = sync(path.stem)
    if ok:
        ok, msg = relabel(programs)
    if not ok:
        return False, explain(msg)
    if wanted is None:
        return True, f"SELinux no longer limits {Path(target).name}"
    verb = "holds" if wanted["mode"] == ENFORCE else "logs"
    return True, f"SELinux {verb} these limits for {Path(target).name}: {', '.join(wanted['limits'])}"


def remove_all() -> list[str]:
    """Take every limit away, for when the package is removed: its programs go back to their own
    labels, and nothing is left in the policy. Returns what failed."""
    errors, programs, names = [], set(), []
    for path in sorted(STORE.glob("*.json")) if STORE.is_dir() else []:
        programs |= {p["path"] for p in (read_state(path) or {}).get("programs", [])}
        names.append(path.stem)
        path.unlink()
    for name in names:
        ok, msg = sync(name)
        if not ok:
            errors.append(f"SELinux module {name}: {msg}")
    if programs:
        ok, msg = relabel(sorted(programs))
        if not ok:
            errors.append(f"restorecon: {msg}")
    return errors


def restore(paths: list[Path], before: list[dict]) -> list[str]:
    """After a rollback put state files back: load what they say. `before`: the states it replaced."""
    errors = []
    programs = {p["path"] for s in before for p in s["programs"]}
    for path in paths:
        ok, msg = sync(path.stem)
        if not ok:
            errors.append(f"SELinux module {path.stem}: {msg}")
        programs |= {p["path"] for p in (read_state(path) or {}).get("programs", [])}
    with contextlib.suppress(FileNotFoundError):
        ok, msg = relabel(sorted(programs))
        if not ok:
            errors.append(f"restorecon: {msg}")
    return errors


def explain(msg: str) -> str:
    """What semodule meant, for the failures that have a simple cause."""
    if "Unknown keyword deny" in msg or ("deny" in msg and "Unknown" in msg):
        return f"This system's SELinux tools are too old for Blocker's rules (3.6 or newer is needed).\n{msg}"
    if "onflicting" in msg or "Multiple different specifications" in msg:
        return f"The distribution's SELinux policy already has its own rules for this program.\n{msg}"
    return msg


if __name__ == "__main__":  # python3 -m blocker.helper.selinux_module remove-all: run by the packages
    if sys.argv[1:] != ["remove-all"] or os.geteuid():
        sys.exit("usage (as root): python3 -m blocker.helper.selinux_module remove-all")
    try:
        failed = remove_all()
    except OSError as exc:
        failed = [str(exc)]
    sys.exit("\n".join(failed))
