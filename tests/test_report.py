"""`blockerctl report`: what a bug report needs is in it, and nobody's names are."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from blocker import cli, exits, plan, redact, report
from blocker.backends import (
    bwrap,
    history_db,
    log_digest,
    mac,
    missing_files,
    sandbox_probe,
    selinux,
    selinux_log,
)
from blocker.models import AppArmorMode, AppArmorProfile, BwrapProfile, DesktopApp, SandboxGap
from blocker.redact import Redactor

HOME = Path("/home/mirabelle")
WHO = {
    "mirabelle": redact.YOU,
    "Mirabelle Quux": redact.YOU,
    "Quux": redact.YOU,
    "Tom": redact.YOU,
    "obsidian-tower": redact.COMPUTER,
}
APP = "org.kde.kate"


@pytest.fixture
def red():
    return Redactor([APP, "kate"], names=WHO, home=HOME)


@pytest.mark.parametrize(
    ("path", "shown"),
    [
        ("/home/mirabelle", "~"),
        ("/home/mirabelle/Documents/Acme Ltd/merger 2026.pdf", "~/Documents/*/*.pdf"),
        ("~/Clients/acme", "~/*/*"),
        ("@{HOME}/Pictures/", "~/Pictures"),
        ("/home/mirabelle/.config/kate/sessions/acme.katesession", "~/.config/kate/*/*"),
        ("/home/mirabelle/.config/katerc", "~/.config/katerc"),
        ("/home/mirabelle/.config/discord/Cookies", "~/.config/*/*"),
        ("/home/mirabelle/.config/gtk-4.0/settings.ini", "~/.config/gtk-4.0/*.ini"),
        ("/home/mirabelle/.acme/x", "~/*/*"),
        ("/home/mirabelle/.ssh/id_acme", "~/.ssh/*"),
        ("/home/bertram/Documents/x.odt", "/home/*/Documents/*.odt"),
        ("/var/home/mirabelle/x", "~/*"),
        ("/root/acme.txt", "/root/*.txt"),
        ("/usr/share/icons/hicolor/index.theme", "/usr/share/icons/hicolor/index.theme"),
        ("/usr/../home/mirabelle/acme", "~/*"),
        ("//home//mirabelle//acme", "~/*"),
        ("/usr/share/applications/com.acme.Secret.desktop", "/usr/share/applications/*.desktop"),
        ("/usr/local/bin/acme", "/usr/local/*/*"),
        ("/etc/ld.so.cache", "/etc/ld.so.cache"),
        ("/etc/NetworkManager/system-connections/Acme.nmconnection", "/etc/NetworkManager/system-connections/*"),
        ("/run/user/1000/pulse/native", "/run/user/1000/pulse/native"),
        ("/run/user/1000/doc/1a2b/merger.pdf", "/run/user/1000/doc/*/*.pdf"),
        ("/var/run/user/1000/doc/1a2b/merger.pdf", "/run/user/1000/doc/*/*.pdf"),
        ("@{run}/user/@{uid}/bus", "/run/user/@{uid}/bus"),
        ("/run/media/mirabelle/Acme USB/a.zip", "/run/media/*/*/*.zip"),
        ("/mnt/Acme/film.mkv", "/mnt/*/*.mkv"),
        ("/acme/data", "/*/*"),
        ("/mnt/a/b/c/d/e.mkv", "/mnt/**/*.mkv"),
        ("/mnt/a/b/c/d/e", "/mnt/**"),
        ("/tmp/acme.pdf", "/tmp/*.pdf"),
        ("/proc/4711/status", "/proc/<pid>/status"),
        ("/proc/4711/root/home/mirabelle/acme", "/proc/<pid>/root/*/*/*"),
        ("@{PROC}/@{pid}/maps", "/proc/<pid>/maps"),
        ("/dev/dri/renderD128", "/dev/dri/renderD128"),
        ("/dev/disk/by-label/Acme", "/dev/disk/*/*"),
        ("acme", "*"),
    ],
)
def test_a_path_keeps_only_what_is_the_same_everywhere(red, path, shown):
    assert red.path(path) == shown


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        (
            "[Errno 13] Permission denied: '/home/mirabelle/Acme Ltd/plan.odt'",
            "[Errno 13] Permission denied: '~/*/*.odt'",
        ),
        ("no folder /home/mirabelle/Acme Ltd/plan here", "no folder ~/* ..."),
        ("/home/mirabelle/Acme/x.yaml:12: a bad word", "~/*/*.yaml:12: a bad word"),
        ("cc -I/home/mirabelle/acme x", "cc -I~/* ..."),
        ("in /home/mirabelle/Invoice (Acme), v2: wedding.pdf", "in ~/* ..."),
        ('in "/home/mirabelle/Bertram\'s Acme.pdf" again', 'in "~/*.pdf" again'),
        ("in /home/mirabelle/Bertram's Acme.pdf again\nand on", "in ~/* ...\nand on"),
        ("/home/mirabelle/x.odt: denied", "~/*.odt: denied"),
        ("(in /usr/bin/kate, /etc/hosts).", "(in /usr/bin/kate, /etc/hosts)."),
        ("allow 6881/tcp from 192.168.1.0/24", "allow 6881/tcp from <address>"),
        ("127.0.0.1:631, ::1 and 0.0.0.0, not fe80::1%eth0", "127.0.0.1:631, ::1 and 0.0.0.0, not <address>"),
        ("at 12:34:56, version 7.3.9-1 and 149.0.7400.55", "at 12:34:56, version 7.3.9-1 and 149.0.7400.55"),
        ("io.github.mirabelleQuux.App by Tom, atom", "io.github.<you>Quux.App by <you>, atom"),
        ("aa:bb:cc:dd:ee:ff, 0123456789abcdef0123456789abcdef", "<address>, <id>"),
        ("ask quux@acme.example or https://acme.example/x?key=1", "ask <e-mail> or <https address>"),
        ("Mirabelle's OBSIDIAN-TOWER, not mirabelles", "<you>'s <computer>, not <you>s"),
    ],
)
def test_a_sentence_keeps_what_it_says(red, text, shown):
    assert red.text(text) == shown


def test_a_name_that_many_have_is_no_name():
    red = Redactor(names={"fedora": redact.COMPUTER, "user": redact.YOU, "x": redact.YOU}, home=HOME)
    assert red.text("Fedora Linux 45, user x") == "Fedora Linux 45, user x"


def test_folders_in_your_language_are_called_by_their_role(tmp_path, monkeypatch):
    (tmp_path / ".config").mkdir()
    (tmp_path / ".config/user-dirs.dirs").write_text('XDG_DOCUMENTS_DIR="$HOME/Dokumente"\n')
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / ".config"))
    assert Redactor(names={}, home=tmp_path).path(f"{tmp_path}/Dokumente/Vertrag.pdf") == "~/Documents/*.pdf"


def test_this_machine_s_own_names_are_known():
    names = redact.people()
    import getpass
    import socket

    assert names[getpass.getuser()] == redact.YOU and names[socket.gethostname()] in (redact.COMPUTER, redact.YOU)


# --- SELinux's log ------------------------------------------------------------
def _avc(domain: str, rest: str, cls: str, perms: str = "open", permissive: int = 0) -> str:
    return (
        f"1766500000.5 host audit[9]: AVC avc:  denied  {{ {perms} }} for  pid=9 comm=\"kate\" {rest} "
        f"scontext=unconfined_u:unconfined_r:{domain}:s0-s0:c0.c1023 tcontext=system_u:object_r:ssh_home_t:s0 "
        f"tclass={cls} permissive={permissive}"
    )  # fmt: skip


AVC = [
    _avc("blocker_kate_t", 'path="/home/mirabelle/.ssh/id_acme" dev="dm-0" ino=1', "file"),
    _avc("blocker_kate_t", 'path="/home/mirabelle/.ssh/id_acme" dev="dm-0" ino=1', "file"),
    _avc("blocker_kate_t", "dest=443", "tcp_socket", "name_connect", 1),
    _avc("blocker_kate_t", f"path={'/home/mirabelle/Acme Ltd/ä'.encode().hex().upper()}", "file", "read"),
    _avc("blocker_other_t", 'path="/x"', "file"),
    "1766500000.5 host kernel: something else",
]


def test_selinux_denials_are_read_for_one_app():
    found = selinux_log.parse(AVC, "blocker_kate_t")
    assert [(d.count, d.permissions, d.kind, d.target, d.only_logged) for d in found] == [
        (2, "open", "file", "/home/mirabelle/.ssh/id_acme", False),
        (1, "name_connect", "tcp_socket", "port 443", True),
        (1, "read", "file", "/home/mirabelle/Acme Ltd/ä", False),
    ]


def test_a_journal_that_shows_nothing_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(selinux_log.shutil, "which", lambda *a: "/usr/bin/journalctl")
    monkeypatch.setattr(selinux_log, "JOURNALS", (tmp_path,))
    with pytest.raises(PermissionError, match="administrator"):
        selinux_log.denials("blocker_kate_t")


# --- the whole report ---------------------------------------------------------
SECRETS = ("mirabelle", "quux", "obsidian", "acme", "merger", "192.168.7", "discord", "bertram", "s3cret", "wedding")


@pytest.fixture
def machine(monkeypatch, tmp_path):
    """A system with a private name in every place that a report reads."""
    monkeypatch.setattr(redact, "people", lambda: WHO)
    monkeypatch.setattr(Path, "home", lambda: HOME)
    from blocker import policy

    folder = policy.user_policy_dir()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{APP}.yaml").write_text(
        f"blocker: 1\napp: {APP}\nsandbox: every-launch\n"
        "permissions:\n  network: block\n  files:\n    home: sandbox\n"
        "    extra:\n      - {path: ~/Clients/Acme, mode: rw}\n      - {path: /mnt/Wedding}\n"
        "  session-bus:\n    mode: filtered\n    talk: [org.freedesktop.Notifications, com.acme.Intranet]\n"
        "  inbound:\n    - {port: 6881, from: 192.168.7.0/24}\n"
        "launcher:\n  args: [--setenv, TOKEN, s3cret, --ro-bind, /home/mirabelle/Acme, /x]\n"
    )
    (folder / "com.acme.broken.yaml").write_text("blocker: 1\napp: com.acme.broken\npermissions:\n  acme: s3cret\n")
    app = DesktopApp(
        app_id=APP, desktop_filename=f"{APP}.desktop", desktop_path=f"/usr/share/applications/{APP}.desktop",
        name="Kate", exec_line="kate -b %U", binary_path="/usr/bin/kate", binary_name="kate",
        is_bwrap_overridden=True, has_saved_bwrap=True, matched_apparmor=["kate"],
        running_pids=[(1, "kate"), (2, "kate")],
        outside_sandbox=[
            SandboxGap(1, "another app (Discord)", "app-discord.scope"), SandboxGap(2, "the acme-sync.service service", ""),
        ],
    )  # fmt: skip
    app.selinux = selinux.SelinuxConfinement(["/usr/bin/kate"], ["keys"], missing=["camera"])
    other = DesktopApp(app_id="com.discord.Acme", desktop_filename="x.desktop", desktop_path="", name="Discord Acme")
    other.outside_sandbox = [SandboxGap(3, "a shell (fish)", "")]
    other.is_bwrap_overridden = True
    prof = AppArmorProfile("kate", "/etc/apparmor.d/kate", "kate", "/usr/bin/kate", missing_includes=["acme"])
    broken = AppArmorProfile("discord", "/etc/apparmor.d/discord", "discord", "", missing_includes=["acme"])
    monkeypatch.setattr(cli, "_discover", lambda: ([app, other], {"kate": prof, "discord": broken}))
    monkeypatch.setattr(mac, "detect_mac_support", lambda: mac.MacSupport(apparmor=True))
    item = plan.PlanItem("launcher", "com.discord.Acme", "Wrap Discord", "policy")
    monkeypatch.setattr(plan, "build_plan", lambda *a, **k: plan.Plan([item], ["Discord Acme: a note"]))

    now = time.time()
    names = ["/home/mirabelle/Documents/merger.pdf", "/home/mirabelle/Documents/acme.pdf", "/usr/share/x",
             "/home/mirabelle/.config/discord/a", "/home/mirabelle/Clients/Acme Ltd/plan.odt"]  # fmt: skip
    lines = [
        f'type=AVC msg=audit({now:.3f}:{i}): apparmor="DENIED" operation="open" class="file" profile="kate" '
        f'name="{name}" pid=1 comm="kate" requested_mask="r" denied_mask="r" fsuid=1000 ouid=1000'
        for i, name in enumerate(names)
    ]
    digest = log_digest.Digest()
    log_digest._ingest(digest, lines)
    monkeypatch.setattr(log_digest, "update", lambda *a, **k: digest)
    monkeypatch.setattr(selinux_log, "denials", lambda domain, days: selinux_log.parse(AVC, "blocker_kate_t"))
    grant = missing_files.Grant("/home/mirabelle/Clients/Acme", names=["wedding.txt"], count=3)
    monkeypatch.setattr(missing_files, "load", lambda app_id: [grant])

    db = history_db.HistoryDB()
    db.record_bwrap_change(
        app_id=APP, title="Let Kate have /home/mirabelle/Clients/Acme", profile_file=tmp_path / "x", existed_before=False,
        before_profile_json="", after_profile_json="{}",
    )  # fmt: skip
    db.record_incident(
        source="bwrap_exit", subject=APP, detail="no such file: '/home/mirabelle/Acme Ltd/x'", mark_problematic=True
    )

    profile = BwrapProfile(app_id=APP, app_name="Kate", home_mode="real_rw")
    monkeypatch.setattr(bwrap, "load_bwrap_profile_by_id", lambda app_id: profile)
    results = [sandbox_probe.ProbeResult("ssh_keys", "blocked", True, "ok"),
               sandbox_probe.ProbeResult("network", "/home/mirabelle/acme", True, "fail", "obsidian-tower")]  # fmt: skip
    monkeypatch.setattr(sandbox_probe, "run_probe", lambda p: results)
    monkeypatch.setattr(report, "package_of", lambda path: "kate 25.12.0-1")
    return app


def test_nobody_s_names_are_in_it(machine, capsys):
    for call in (["report"], ["report", APP]):
        assert cli.main(call) == exits.OK
        text = capsys.readouterr().out
        found = [s for s in SECRETS if s in text.lower()]
        assert not found, f"{found} in\n{text}"


def test_what_a_bug_report_needs_is_in_it(machine, capsys):
    assert cli.main(["report", "kate"]) == exits.OK
    text = " ".join(capsys.readouterr().out.split())
    for part in (
        "AppArmor 2 enforced", "2 miss an include", "Plan 1 change waiting (1 launcher)",
        "Sandboxed apps 2, 2 running outside", "Policy error",
        "App org.kde.kate", "Program /usr/bin/kate", "Package kate 25.12.0-1", "Sandbox every start from the menu",
        "AppArmor kate, enforce", "Running 2 processes", "1 started by another app", "1 started by a service",
        "network block (user)", "files.extra ~/*/* (rw), /mnt/* (ro) (user)",
        "session-bus.talk org.freedesktop.Notifications, * (user)", "inbound 6881/", "from an address",
        "launcher.args --setenv, *, *, --ro-bind, ~/*, /* (user)",
        "2x denied open r ~/Documents/*.pdf (today)", "1x denied open r /usr/share/x (today)",
        "SELinux: holds keys", "out of the log when keys are denied", "chosen, but not held: camera", "2x denied open file ssh_home_t ~/.ssh/*",
        "1x logged only name_connect tcp_socket ssh_home_t port 443",
        "~/*/* (to read, kept by the sandbox)", "bwrap problematic: Let Kate have ~/*/*", "no such file: '~/*/*'",
        "PASS ssh_keys blocked", "FAIL network ~/*",
    ):  # fmt: skip
        assert part in text, f"{part!r} is missing in\n{text}"


def test_a_part_that_fails_does_not_take_the_rest_with_it(machine, monkeypatch, capsys):
    def broken(*_a):
        raise ValueError("no /home/mirabelle/Acme")

    monkeypatch.setattr(log_digest, "update", broken)
    assert cli.main(["report", APP]) == exits.OK
    text = capsys.readouterr().out
    assert "(denied: ValueError: no ~/*)" in text and "PASS  ssh_keys" in text


def test_it_can_be_saved(machine, tmp_path, capsys):
    target = tmp_path / "report.txt"
    assert cli.main(["report", APP, "--out", str(target)]) == exits.OK
    assert target.read_text().startswith("Blocker report") and "Nothing was sent" in capsys.readouterr().err
    assert cli.main(["report", "--out", str(tmp_path / "none/x")]) == exits.FAILED


def test_an_app_can_be_named_as_people_call_it(machine, capsys):
    apps = [machine, DesktopApp("a.Kate2", "", "", "Kate Two", binary_name="kate2")]
    assert report.find_app(apps, "Kate") is report.find_app(apps, "ORG.kde.kate") is machine
    assert report.find_app([machine, machine], "kate") is None  # which one?
    assert cli.main(["report", "kat"]) == exits.FAILED
    assert "Did you mean org.kde.kate?" in capsys.readouterr().err


def test_modes_are_said_as_they_are(machine):
    assert AppArmorProfile("x", "", "x", "").mode == AppArmorMode.ENFORCE


# --- the window ---------------------------------------------------------------
def test_the_window_shows_it_and_sends_nothing(machine, monkeypatch, qt):
    from blocker.ui import report_dialog

    opened = []
    monkeypatch.setattr(report_dialog, "open_in_browser", lambda url: opened.append(url) or False)
    dialog = report_dialog.ReportDialog([machine])
    dialog._make()
    assert "App " not in dialog.text.toPlainText() and dialog.text.toPlainText().startswith("Blocker report")
    dialog.app_cb.setCurrentIndex(dialog.app_cb.findData(APP))
    assert "org.kde.kate" in dialog.text.toPlainText() and not opened
    dialog.text.setPlainText("what I want to share")
    dialog._open()
    assert qt.clipboard().text() == "what I want to share"
    assert opened == [report.NEW_ISSUE] and report.NEW_ISSUE in dialog.said.text()


def test_the_window_survives_what_it_reports(machine, monkeypatch, qt):
    from blocker.ui.report_dialog import ReportDialog

    monkeypatch.setattr(cli, "status_data", lambda: 1 / 0)
    dialog = ReportDialog([machine])
    dialog._make()
    assert "couldn't be made" in dialog.text.toPlainText() and dialog.app_cb.isEnabled()


def test_the_settings_page_leads_to_it(qt):
    from blocker.ui.settings_page import SettingsPage

    page, asked = SettingsPage(), []
    page.reportRequested.connect(lambda: asked.append(True))
    page.report_btn.click()
    assert asked
