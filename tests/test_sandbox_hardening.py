"""Sandbox hardening: filtered D-Bus, seccomp, Landlock scope, PipeWire, secrets, DNS, XDG dirs."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from blocker.backends import landlock, sandbox_launch, seccomp_filter
from blocker.backends.apparmor import serialize_local_override
from blocker.backends.bwrap import build_bwrap_argv, bwrap_profile_from_dict, default_bwrap_profile
from blocker.models import AppArmorManagedOverrides, BwrapExtraBind, BwrapProfile, DesktopApp


def _profile(**kw) -> BwrapProfile:
    base = {"app_id": "org.example.App", "app_name": "Example", "exec_cmd": "/usr/bin/true"}
    base.update(kw)
    return BwrapProfile(**base)


def _pairs(argv: list[str], flag: str) -> list[tuple[str, str]]:
    return [(argv[i + 1], argv[i + 2]) for i, tok in enumerate(argv[:-2]) if tok == flag]


def test_session_bus_is_never_bound_raw_unless_explicitly_unfiltered(monkeypatch) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/4242")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/4242/bus")
    # Filtered with a proxy: the proxy socket is mounted where apps expect the bus
    argv = build_bwrap_argv(_profile(), dbus_proxy_socket="/run/user/4242/blocker/dbus-proxy/x")
    assert ("/run/user/4242/blocker/dbus-proxy/x", "/run/user/4242/bus") in _pairs(argv, "--bind")
    assert all(src != "/run/user/4242/bus" for src, _ in _pairs(argv, "--bind-try"))
    # Filtered but no proxy available: no bus at all
    argv = build_bwrap_argv(_profile())
    assert "/run/user/4242/bus" not in argv
    assert argv[argv.index("DBUS_SESSION_BUS_ADDRESS") - 1 :][:2] == ["--unsetenv", "DBUS_SESSION_BUS_ADDRESS"]
    # Explicit opt-in to the raw bus
    argv = build_bwrap_argv(_profile(dbus_unfiltered=True))
    assert ("/run/user/4242/bus", "/run/user/4242/bus") in _pairs(argv, "--bind-try")


def test_dbus_proxy_policy_talks_to_portals_and_owns_only_its_names() -> None:
    args = sandbox_launch.dbus_proxy_args(_profile(dbus_talk=["org.freedesktop.portal.*", "bad name", "x"]))
    assert args[0] == "--filter"
    assert "--talk=org.freedesktop.portal.*" in args
    assert not any("bad name" in a or a == "--talk=x" for a in args)
    assert "--own=org.example.App" in args and "--own=org.example.App.*" in args
    # Desktop IDs that are not bus names never become --own
    assert not any(a.startswith("--own=") for a in sandbox_launch.dbus_proxy_args(_profile(app_id="brave-browser")))


def test_dbus_proxy_sync_fd_lifecycle(tmp_path, monkeypatch) -> None:
    fake = tmp_path / "xdg-dbus-proxy"
    fake.write_text(
        textwrap.dedent(
            f"""\
            #!{sys.executable}
            import os, select, sys
            fd = int(next(a for a in sys.argv if a.startswith("--fd=")).split("=")[1])
            os.write(fd, b"x")
            p = select.poll(); p.register(fd, select.POLLERR | select.POLLHUP)
            p.poll(10000)
            sys.exit(0)
            """
        )
    )
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    proxy = sandbox_launch.start_dbus_proxy(_profile())
    assert proxy.proc.poll() is None
    proxy.close()
    assert proxy.proc.returncode == 0  # exited because we closed our end, not killed


def test_pipewire_manager_socket_is_never_bound(monkeypatch) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/4242")
    argv = build_bwrap_argv(_profile(audio_pipewire=True))
    assert not any("pipewire-0-manager" in tok for tok in argv)
    # PipeWire's normal socket offers every camera, so it takes the camera permission
    assert "/run/user/4242/pulse" in argv
    assert "/run/user/4242/pipewire-0" not in argv
    assert "/run/user/4242/pipewire-0" in build_bwrap_argv(_profile(audio_pipewire=True, camera=True))


def test_secrets_are_scrubbed_from_the_environment(monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    monkeypatch.setenv("MY_API_KEY", "x")
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/agent")
    monkeypatch.setenv("LANG", "en_IE.UTF-8")
    argv = build_bwrap_argv(_profile())
    unset = [argv[i + 1] for i, tok in enumerate(argv[:-1]) if tok == "--unsetenv"]
    assert {"GITHUB_TOKEN", "MY_API_KEY", "SSH_AUTH_SOCK"} <= set(unset)
    assert "LANG" not in unset
    off = build_bwrap_argv(_profile(scrub_secrets=False))
    assert "GITHUB_TOKEN" not in off


def test_seccomp_filter_program_shape() -> None:
    for machine in ("x86_64", "aarch64"):
        prog = seccomp_filter.build_filter(machine)
        assert prog is not None and len(prog) % 8 == 0
    assert seccomp_filter.build_filter("riscv64") is None
    argv = build_bwrap_argv(_profile(), seccomp_fd=7)
    assert argv[argv.index("--seccomp") + 1] == "7"
    assert argv.index("--seccomp") < argv.index("--")


@pytest.mark.skipif(not shutil.which("bwrap") or seccomp_filter.build_filter() is None, reason="needs bwrap")
def test_seccomp_blocks_tiocsti_nested_userns_and_keyctl_live() -> None:
    fd = seccomp_filter.filter_memfd()
    snippet = textwrap.dedent(
        """
        import ctypes, errno, fcntl, os
        out = []
        try:
            os.unshare(os.CLONE_NEWUSER); out.append("unshare=ok")
        except OSError as e:
            out.append("unshare=" + errno.errorcode[e.errno])
        f = os.open("/dev/null", os.O_RDWR)
        try:
            fcntl.ioctl(f, 0x5412, b"x"); out.append("tiocsti=ok")
        except OSError as e:
            out.append("tiocsti=" + errno.errorcode[e.errno])
        libc = ctypes.CDLL(None, use_errno=True)
        out.append("keyctl=" + ("ok" if libc.syscall(250 if os.uname().machine == "x86_64" else 219, 0, 0, 0, 0, 0) >= 0
                                 else errno.errorcode[ctypes.get_errno()]))
        print(",".join(out))
        """
    )
    py = os.path.realpath(sys.executable)
    argv = [
        "bwrap",
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--unshare-user",
        "--seccomp",
        str(fd),
        "--",
        py,
        "-I",
        "-c",
        snippet,
    ]
    try:
        res = subprocess.run(argv, pass_fds=(fd,), capture_output=True, text=True, timeout=15, check=False)
    finally:
        os.close(fd)
    if res.returncode != 0 and ("namespace" in res.stderr or "Operation not permitted" in res.stderr):
        pytest.skip("unprivileged user namespaces unavailable")
    assert res.stdout.strip() == "unshare=EPERM,tiocsti=EPERM,keyctl=EPERM", res.stderr


def test_landlock_scope_detection_is_safe() -> None:
    assert isinstance(landlock.abi_version(), int)
    pre = landlock.scope_preexec()
    assert (pre is None) == (landlock.abi_version() < landlock.SCOPE_ABI)


def _pasta(tmp_path, body: str) -> str:
    fake = tmp_path / "pasta"
    fake.write_text(f"#!/bin/sh\n{body}\n")
    fake.chmod(0o755)
    return str(fake)


def test_only_the_internet_means_not_this_machine(monkeypatch):
    monkeypatch.setattr(sandbox_launch.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(sandbox_launch, "_pasta_help", lambda: "--no-map-gw")
    argv = sandbox_launch.pasta_command()
    assert argv[argv.index("--tcp-ns") + 1] == argv[argv.index("--udp-ns") + 1] == "none" and "--no-map-gw" in argv


def test_dns_on_this_machines_own_localhost_goes_through_pasta(tmp_path):
    """systemd-resolved is on 127.0.0.53, which such a sandbox can't reach."""
    conf = tmp_path / "resolv.conf"
    conf.write_text("# made by somebody\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch lan\n")
    assert sandbox_launch.dns_through_pasta(conf) == "nameserver 169.254.1.1\noptions edns0 trust-ad\nsearch lan\n"
    conf.write_text("nameserver 192.168.1.1\n")
    assert sandbox_launch.dns_through_pasta(conf) is None
    assert sandbox_launch.dns_through_pasta(tmp_path / "none") is None


@pytest.mark.parametrize(("ending", "works"), [("exit 0", True), ("echo no tun device >&2; exit 1", False)])
def test_the_app_waits_for_its_internet(sandbox, tmp_path, monkeypatch, ending, works):
    """pasta is told where the sandbox is before the app runs. When it can't connect it, as on a computer
    that is offline, the app runs without any network and it is said."""
    ran, order, dns = tmp_path / "ran", tmp_path / "order", tmp_path / "dns"
    fake = _pasta(
        tmp_path,
        f'for last; do :; done; readlink "$last" > {order}; test -e {ran} && echo late >> {order}; {ending}',
    )
    monkeypatch.setattr(sandbox_launch, "pasta_command", lambda: [fake])
    ours = "nameserver 169.254.1.1\n" if Path("/etc/resolv.conf").exists() else None
    monkeypatch.setattr(sandbox_launch, "dns_through_pasta", lambda: ours)
    monkeypatch.setattr(sandbox_launch, "SELINUX", tmp_path / "none")
    prof = BwrapProfile(
        app_id="x", exec_cmd="/bin/sh", network_isolation="pasta", dbus_session=False, wayland=False,
        extra_binds=[BwrapExtraBind(host_path=str(tmp_path), mode="rw")],
    )  # fmt: skip
    with sandbox_launch.prepare_launch(
        prof, ["-c", f"readlink /proc/self/ns/net > {ran}; cat /etc/resolv.conf > {dns} || :"]
    ) as launch:
        assert launch.internet[1:] == (["--dns-forward", "169.254.1.1"] if ours else [])
        assert launch.start().wait(20) == 0
        assert ours is None or dns.read_text() == ours
        assert ran.read_text() == order.read_text() and "net:[" in ran.read_text()
        assert any("no tun device" in w for w in launch.warnings) is not works


def test_it_says_what_keeps_it_from_the_sandbox(tmp_path, monkeypatch):
    """Started from a program whose AppArmor profile says "deny ptrace"."""
    fake = tmp_path / "bwrap"
    fake.write_text(f"#!{sys.executable}\nimport os, sys\nos.write(int(sys.argv[2]), b'{{\"child-pid\": 1}}')\n")
    fake.chmod(0o755)

    def refused(_self, _pid):
        raise PermissionError(13, "Permission denied", "/proc/1/ns/net")

    monkeypatch.setattr(sandbox_launch.PreparedLaunch, "_connect", refused)
    launch = sandbox_launch.PreparedLaunch(argv=[str(fake), "--", "true"], internet=["pasta"])
    assert launch.start().wait(10) == 0
    (warning,) = launch.warnings
    assert "AppArmor" in warning and "/proc" not in warning and "pasta" not in warning


def test_with_selinux_blocker_ends_pasta_itself(tmp_path, monkeypatch):
    """There it can't see that its sandbox is gone. Those of killed launchers end with the next one."""
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    fake = tmp_path / "pasta"  # (a copy: the process is called what its file is called)
    shutil.copy(shutil.which("sleep"), fake)
    here = os.stat("/proc/self/ns/net").st_ino
    folder = sandbox_launch._pasta_pid_file(os.getpid(), here).parent
    running = {
        name: subprocess.Popen([fake, "60"]) for name in ("999999999-5", f"{os.getpid()}-5", f"{os.getpid()}-{here}")
    }
    other = subprocess.Popen(["sleep", "60"])
    try:
        for name, proc in running.items():
            (folder / name).write_text(f"{proc.pid}\n")
        (folder / "999999999-6").write_text(f"{other.pid}\n")  # an ID that is somebody else's now
        (folder / "999999999-7").write_text("nonsense")
        mine = sandbox_launch._pasta_pid_file(os.getpid(), here)
        assert [p.name for p in folder.iterdir()] == [mine.name]
        *gone, kept = running.values()
        assert all(p.wait(5) == -15 for p in gone) and kept.poll() is None and other.poll() is None
        sandbox_launch.PreparedLaunch([], pasta_pid=mine).disconnect()
        assert kept.wait(5) == -15 and not mine.exists()
    finally:
        for proc in (*running.values(), other):
            proc.kill()
            proc.wait()


def test_prepare_launch_wires_seccomp_fd_and_reports_missing_pieces(monkeypatch) -> None:
    monkeypatch.setattr(sandbox_launch, "session_bus_reachable", lambda: True)
    monkeypatch.setattr(sandbox_launch, "dbus_proxy_available", lambda: False)
    monkeypatch.setattr(sandbox_launch, "_IMAGE_LOADERS", ())
    prof = _profile(dbus_session=True, seccomp=True, landlock_scope=True)
    with sandbox_launch.prepare_launch(prof) as launch:
        if seccomp_filter.build_filter() is not None:
            assert len(launch.pass_fds) == 1
            assert launch.argv[launch.argv.index("--seccomp") + 1] == str(launch.pass_fds[0])
        assert any("xdg-dbus-proxy" in w for w in launch.warnings)
        fds = launch.pass_fds
    for fd in fds:  # closed again after the launch
        with pytest.raises(OSError):
            os.fstat(fd)


def test_apparmor_deny_x11_covers_the_abstract_socket() -> None:
    txt = serialize_local_override("", AppArmorManagedOverrides(deny_x11=True))
    assert 'peer=(addr="@/tmp/.X11-unix/X[0-9]*")' in txt
    assert "unix (connect, send)" in txt


def test_localized_xdg_dirs_are_honoured(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    (tmp_path / ".config").mkdir()
    (tmp_path / ".config" / "user-dirs.dirs").write_text('XDG_DOWNLOAD_DIR="$HOME/Téléchargements"\n')
    (tmp_path / "Téléchargements").mkdir()
    argv = build_bwrap_argv(_profile(home_mode="real_ro", xdg_folders={"Downloads": "rw"}))
    target = str(tmp_path / "Téléchargements")
    assert (target, target) in _pairs(argv, "--bind-try")
    aa = serialize_local_override("", AppArmorManagedOverrides(xdg_access={"Downloads": "deny"}))
    assert "@{HOME}/@{XDG_DOWNLOAD_DIR}/" in aa


def test_profile_loader_tolerates_old_and_hostile_json() -> None:
    app = DesktopApp(app_id="org.example.App", desktop_filename="x.desktop", desktop_path="", name="X", terminal=True)
    base = default_bwrap_profile(app)
    assert base.new_session is False  # terminal apps keep their tty; seccomp still blocks TIOCSTI
    old = bwrap_profile_from_dict({"app_id": "org.example.App", "share_net": False, "bogus": 1}, base)
    assert old.share_net is False and old.dbus_unfiltered is False and old.seccomp is True
    weird = bwrap_profile_from_dict({"home_mode": "/etc", "network_isolation": "bridge", "dbus_talk": "x"}, base)
    assert weird.home_mode == base.home_mode
    assert weird.network_isolation == "host"
    assert weird.dbus_talk == base.dbus_talk


def test_ebpf_identity_program_and_scope_attribution() -> None:
    from blocker.helper.ebpf_monitor import VALUE_SIZE_IDENTITY, build_sock_tracepoint_prog
    from blocker.models import unit_matches_app

    _basic, n_basic = build_sock_tracepoint_prog(3, True, 16)
    ident, n_ident = build_sock_tracepoint_prog(3, True, 16, with_identity=True)
    assert len(ident) == n_ident * 8 and n_ident > n_basic
    assert VALUE_SIZE_IDENTITY == 56
    assert ident[-8] == 0x95  # ends with exit
    assert unit_matches_app("app-org.kde.dolphin-1a2b3c.scope", "org.kde.dolphin")
    assert unit_matches_app("app-blocker-firefox-0f0f0f0f.scope", "firefox")
    assert unit_matches_app("app-gnome-firefox@123.service", "firefox")
    assert not unit_matches_app("app-org.kde.dolphin-1a2b3c.scope", "org.kde.kate")
    assert not unit_matches_app("session-2.scope", "firefox")


@pytest.mark.skipif(not shutil.which("bwrap") or not Path("/usr/bin/python3").exists(), reason="needs bwrap")
def test_escape_probe_grades_promises(monkeypatch) -> None:
    from blocker.backends.sandbox_probe import run_probe

    monkeypatch.setenv("GITHUB_TOKEN", "x")
    none = dict.fromkeys(("Downloads", "Documents", "Pictures", "Music", "Videos", "Desktop"), "none")
    strict = _profile(share_net=False, wayland=False, audio_pipewire=False, unshare_user=True, xdg_folders=none)
    try:
        results = {r.check: r for r in run_probe(strict)}
    except RuntimeError as exc:
        reasons = ("namespace", "Operation not permitted", "setting up uid map", "stops sandboxes")
        if any(r in str(exc) for r in reasons):
            pytest.skip("unprivileged user namespaces unavailable")
        raise
    assert all(r.status in ("ok", "warn") for r in results.values()), results
    assert results["secret_env"].observed == "none"
    assert results["network"].observed == "absent"

    loose = _profile(
        share_net=False, scrub_secrets=False, seccomp=False, wayland=False, audio_pipewire=False, xdg_folders=none
    )
    graded = {r.check: r for r in run_probe(loose)}
    assert graded["secret_env"].status == "info" and "GITHUB_TOKEN" in graded["secret_env"].observed
    assert graded["tiocsti"].status == "info"


def test_launch_without_session_bus_fails_closed(monkeypatch, tmp_path) -> None:
    """CI containers, chroots and ssh logins have no bus: launch without D-Bus instead of crashing."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "no-runtime"))
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
    monkeypatch.setattr(sandbox_launch, "dbus_proxy_available", lambda: True)
    monkeypatch.setattr(sandbox_launch, "start_dbus_proxy", lambda _p: pytest.fail("proxy started without a bus"))
    prof = _profile(dbus_session=True, wayland=False, audio_pipewire=False, seccomp=False, landlock_scope=False)
    with sandbox_launch.prepare_launch(prof) as launch:
        assert any("No session bus" in w for w in launch.warnings)
        assert "unix:path=" not in " ".join(launch.argv)
    assert not (tmp_path / "no-runtime").exists()


def test_proxy_start_failure_fails_closed(monkeypatch, tmp_path) -> None:
    bus = tmp_path / "bus"
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(bus))  # a file, so the proxy socket dir cannot be made
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={bus}")
    bus.write_text("")
    monkeypatch.setattr(sandbox_launch, "session_bus_reachable", lambda: True)
    monkeypatch.setattr(sandbox_launch, "dbus_proxy_available", lambda: True)
    prof = _profile(dbus_session=True, wayland=False, audio_pipewire=False, seccomp=False, landlock_scope=False)
    with sandbox_launch.prepare_launch(prof) as launch:
        assert any("D-Bus proxy failed" in w for w in launch.warnings)
        assert "unix:path=" not in " ".join(launch.argv)


def test_session_bus_reachable_requires_a_socket(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={tmp_path / 'missing'}")
    assert not sandbox_launch.session_bus_reachable()
    (tmp_path / "plain").write_text("")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={tmp_path / 'plain'}")
    assert not sandbox_launch.session_bus_reachable()
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:abstract=/tmp/dbus-x")
    assert sandbox_launch.session_bus_reachable()


def _keyfile_unescape(v: str) -> str:
    out, i = [], 0
    while i < len(v):
        if v[i] == "\\" and i + 1 < len(v):
            out.append({"s": " ", "n": "\n", "t": "\t", "r": "\r", "\\": "\\"}.get(v[i + 1], "\\" + v[i + 1]))
            i += 2
        else:
            out.append(v[i])
            i += 1
    return "".join(out)


def _posix_word(v: str) -> str:
    """One shell word as GLib and KDE read Exec: in double quotes a backslash escapes $ ` " and itself."""
    out, i, dq = [], 0, False
    while i < len(v):
        c = v[i]
        if c == '"':
            dq = not dq
        elif c == "\\" and i + 1 < len(v) and (not dq or v[i + 1] in '$`"\\'):
            out.append(v[i + 1])
            i += 1
        else:
            out.append(c)
        i += 1
    return "".join(out)


@pytest.mark.parametrize("arg", ["org.kde.ark", "Baldur's Gate 3", 'a"b$c`d\\e', "/home/me/my bin/x", "50%"])
def test_wrapped_launcher_quotes_exec_arguments_per_the_desktop_spec(arg):
    from blocker.backends.launcher_exec import desktop_exec_arg

    quoted = desktop_exec_arg(arg)
    assert _posix_word(_keyfile_unescape(quoted)).replace("%%", "%") == arg
    assert "'" not in quoted or quoted.startswith('"')  # never shell single quotes, which the spec lacks


def test_home_parent_stays_a_mount_point_when_it_is_one_on_the_host(monkeypatch):
    import os
    from pathlib import Path

    parent = str(Path.home().parent)
    monkeypatch.setattr(os.path, "ismount", lambda p: str(p) == parent)
    argv = build_bwrap_argv(_profile())
    i = argv.index("--tmpfs", argv.index("--proc"))
    while argv[i + 1] != parent:
        i = argv.index("--tmpfs", i + 1)
    home_bind = next(n for n, a in enumerate(argv) if a == str(Path.home()) and argv[n - 2] in ("--bind", "--tmpfs"))
    assert i < home_bind  # the tmpfs on /home comes before the home itself is mounted

    monkeypatch.setattr(os.path, "ismount", lambda p: False)
    assert parent not in build_bwrap_argv(_profile())


def test_private_files_hidden_in_a_real_home_except_the_apps_own(tmp_path, monkeypatch):
    from blocker import policy, policy_render
    from blocker.backends import bwrap
    from blocker.models import BwrapProfile

    home = tmp_path / "me"
    for d in (".mozilla", ".config/BraveSoftware", ".local/share/kwalletd", ".config/gh"):
        (home / d).mkdir(parents=True)
    (home / ".bash_history").write_text("ssh root@prod\n")
    (home / ".local/share/fish").mkdir(parents=True)
    (home / ".local/share/fish/fish_history").write_text("- cmd: ls\n")
    monkeypatch.setattr(bwrap.Path, "home", staticmethod(lambda: home))

    brave = BwrapProfile(app_id="brave-browser", exec_cmd="/usr/bin/brave", home_mode="real_rw", hide_private=True)
    argv = bwrap._home_args(brave, ensure_dirs=False)
    tmpfs = {argv[i + 1] for i, a in enumerate(argv) if a == "--tmpfs"}
    nulled = {argv[i + 2] for i, a in enumerate(argv) if a == "--ro-bind" and argv[i + 1] == "/dev/null"}
    assert {str(home / ".mozilla"), str(home / ".local/share/kwalletd"), str(home / ".config/gh")} <= tmpfs
    assert str(home / ".config/BraveSoftware") not in tmpfs  # Brave keeps its own profile
    assert nulled == {str(home / ".bash_history"), str(home / ".local/share/fish/fish_history")}

    # Off, or with a separate sandbox home, nothing is added
    off = bwrap._home_args(BwrapProfile(app_id="x", home_mode="real_rw"), ensure_dirs=False)
    assert str(home / ".mozilla") not in off
    sandboxed = bwrap._home_args(BwrapProfile(app_id="x", home_mode="tmpfs", hide_private=True), ensure_dirs=False)
    assert str(home / ".mozilla") not in sandboxed

    # Lint warns about a real home that shows them
    assert any(
        "browser profiles" in m for _, m in bwrap.lint_bwrap_profile(BwrapProfile(app_id="x", home_mode="real_ro"))
    )

    # The policy key: hidden (and 0.20's "block") turn it on
    for value in ("hidden", "block"):
        res = policy.Resolved(app_id="x", settings={"files.private": policy.Setting(value=value, origin="test")})
        assert policy_render.apply_to_bwrap(res, BwrapProfile(app_id="x")).hide_private
    assert policy_render.policy_from_bwrap(BwrapProfile(app_id="x", hide_private=True))["files.private"] == "hidden"


def test_private_paths_avoids_substring_false_positives_and_hides_symlinks(tmp_path, monkeypatch):
    from blocker.backends import bwrap
    from blocker.models import BwrapProfile

    home = tmp_path / "me"
    (home / ".config/gh").mkdir(parents=True)
    dots = home / ".dotfiles"
    dots.mkdir()
    (dots / "netrc").write_text("password\n")
    (dots / "rclone").mkdir()
    (dots / "rclone/rclone.conf").write_text("[remote]\n")
    (home / ".netrc").symlink_to(".dotfiles/netrc")
    (home / ".config/rclone").symlink_to(dots / "rclone")
    monkeypatch.setattr(bwrap.Path, "home", staticmethod(lambda: home))

    # "gh" inside "ghostty" or via `env` wrapper must not expose ~/.config/gh, and symlinks resolve inside home
    ghostty = BwrapProfile(
        app_id="com.mitchellh.ghostty",
        exec_cmd="/usr/bin/env FOO=1 /usr/bin/ghostty",
        home_mode="real_rw",
        hide_private=True,
    )
    hidden = set(bwrap.private_paths_for(ghostty, home))
    assert {home / ".config/gh", home / ".dotfiles/netrc", home / ".dotfiles/rclone"} <= hidden

    # Exact owner match keeps gh's own ~/.config/gh
    gh = BwrapProfile(app_id="gh", exec_cmd="/usr/bin/gh", home_mode="real_rw", hide_private=True)
    assert (home / ".config/gh") not in bwrap.private_paths_for(gh, home)


def test_clearenv_preserves_wayland_only_and_dbus_env(monkeypatch):
    from blocker.backends import bwrap

    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/4242")
    monkeypatch.setenv("QT_QPA_PLATFORM", "xcb")
    argv = build_bwrap_argv(_profile(clear_env=True, wayland=True, x11=False), dbus_proxy_socket="/run/user/4242/proxy")
    clear_idx = argv.index("--clearenv")
    # Every WAYLAND_ONLY_ENV and DBUS_SESSION_BUS_ADDRESS setting must come after --clearenv
    seen_after: dict[str, str] = {}
    i = clear_idx + 1
    while i < len(argv):
        if argv[i] == "--setenv" and i + 2 < len(argv):
            seen_after[argv[i + 1]] = argv[i + 2]
            i += 3
        else:
            i += 1
    for name, value in bwrap.WAYLAND_ONLY_ENV:
        assert seen_after.get(name) == value
    assert seen_after.get("DBUS_SESSION_BUS_ADDRESS") == "unix:path=/run/user/4242/bus"


def test_the_first_app_of_a_session_starts_the_document_portal(monkeypatch, tmp_path) -> None:
    """Without its folder the sandbox gets no portal identity, and links and picked files don't work."""
    from blocker.backends import portal_files

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    prof, started = _profile(app_id="org.example.First"), []

    def portal_starts() -> None:
        started.append(1)
        (tmp_path / "doc" / "by-app" / "org.example.First").mkdir(parents=True)

    monkeypatch.setattr(portal_files, "start_documents", portal_starts)
    monkeypatch.setattr(sandbox_launch, "start_dbus_proxy", lambda _profile, identity=None: identity)
    for _ in range(2):
        identity = sandbox_launch._start_identified_proxy(prof, [])
        assert identity is not None
        identity.close()
    assert started == [1]  # only when it isn't there yet

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "none"))
    monkeypatch.setattr(portal_files, "start_documents", lambda: None)  # a desktop without portals
    assert sandbox_launch._start_identified_proxy(prof, []) is None
