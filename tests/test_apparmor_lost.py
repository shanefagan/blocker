"""AppArmor worked and doesn't any more: noticed, explained with the way back, and said once."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from blocker import cli, exits, review, settings
from blocker.backends import app_link, apparmor, apparmor_lost
from blocker.backends.apparmor_lost import NO_TOOLS, OFF, UNLOADED, Note
from blocker.models import AppArmorProfile, DesktopApp

LSM = "lsm=landlock,lockdown,yama,integrity,apparmor,bpf"
BEFORE = [LSM, "apparmor=1", "security=apparmor"]
FAR = time.time() - 3 * 86400


@pytest.fixture
def system(tmp_path, monkeypatch):
    """A computer whose AppArmor, boot options and boot loader a test sets."""
    s = SimpleNamespace(
        on=True, service="active", tools=True, bin={"apparmor_parser"}, running={"/usr/bin/x": [(1, "x")]}
    )
    s.cmdline, s.module, s.lsm = tmp_path / "cmdline", tmp_path / "module", tmp_path / "lsm"
    s.module.mkdir()
    s.lsm.write_text("lockdown,capability,landlock,yama,bpf")
    s.limine, s.grub = tmp_path / "limine", tmp_path / "grub"
    monkeypatch.setattr(apparmor_lost, "CMDLINE", s.cmdline)
    monkeypatch.setattr(apparmor_lost, "MODULE", s.module)
    monkeypatch.setattr(apparmor_lost, "LSM", s.lsm)
    s.grub_d = tmp_path / "grub.d"
    s.grub_d.mkdir()
    files = ((s.limine, ""), (tmp_path / "sdboot", ""), (s.grub, f"{s.grub_d}/*.cfg"))
    boot = tuple((str(f), more, *b[2:]) for (f, more), b in zip(files, apparmor_lost._BOOT, strict=True))
    monkeypatch.setattr(apparmor_lost, "_BOOT", boot)
    monkeypatch.setattr(
        apparmor_lost.shutil, "which", lambda name, path=None: f"/bin/{name}" if name in s.bin else None
    )
    monkeypatch.setattr(apparmor, "APPARMOR_DIR", tmp_path)
    monkeypatch.setattr(apparmor, "is_apparmor_lsm_enabled", lambda: s.on)
    monkeypatch.setattr(apparmor, "is_apparmor_service_active", lambda: (s.service == "active", s.service))
    monkeypatch.setattr(apparmor, "scan_running_processes", lambda: s.running)
    monkeypatch.setattr(os, "uname", lambda: SimpleNamespace(release=s.kernel))
    s.kernel = "7.4.0-2-cachyos"

    def boot_with(*options: str) -> None:
        s.cmdline.write_text(" ".join(["quiet", "root=UUID=secret-id", *options]) + "\n")

    s.boot = boot_with
    s.boot(*BEFORE)
    return s


def _app(app_id: str, name: str, **more) -> DesktopApp:
    return DesktopApp(app_id, f"{app_id}.desktop", "", name, **more)


def _profile(name: str, *flags: str) -> AppArmorProfile:
    return AppArmorProfile(name, f"/etc/apparmor.d/{name}", name, "", flags=list(flags), readable=True)


BRAVE = _app("brave", "Brave", matched_apparmor=["brave"])
DISCORD = _app("discord", "Discord", matched_apparmor=["discord"], is_bwrap_overridden=True)
KATE = _app("kate", "Kate", matched_apparmor=["kate"])
APPS = [BRAVE, DISCORD, KATE, _app("vlc", "VLC")]
PROFILES = {p.filename: p for p in (_profile("brave"), _profile("discord"), _profile("kate", "complain"))}


def _went_off(system, *options: str) -> apparmor_lost.Lost:
    assert apparmor_lost.look(APPS, PROFILES) is None
    note = apparmor_lost.load()
    apparmor_lost._save(Note(**{**vars(note), "seen": FAR}))
    system.on = False
    system.boot(*options)
    lost = apparmor_lost.look(APPS, {})
    assert lost.how == OFF
    return lost


# --- the note -----------------------------------------------------------------
def test_while_it_works_a_note_is_kept(system):
    assert apparmor_lost.look() is None and apparmor_lost.load() is None  # nothing known about the apps yet
    assert apparmor_lost.look(APPS, PROFILES) is None
    note = apparmor_lost.load()
    assert note.apps == {"brave": "Brave", "discord": "Discord"}  # one that only logs, or nothing: not held
    assert (note.enforced, note.kernel, sorted(note.options)) == (2, "7.4.0-2-cachyos", sorted(BEFORE))
    text = apparmor_lost.NOTE_PATH.read_text()
    assert "secret-id" not in text and apparmor_lost.NOTE_PATH.stat().st_mode & 0o777 == 0o600

    system.kernel = "7.5.0-1-cachyos"  # at login, without looking at the apps
    apparmor_lost.look()
    assert (apparmor_lost.load().kernel, apparmor_lost.load().apps) == ("7.5.0-1-cachyos", note.apps)
    before = apparmor_lost.NOTE_PATH.stat().st_mtime_ns
    apparmor_lost.look(APPS, PROFILES)
    assert apparmor_lost.NOTE_PATH.stat().st_mtime_ns == before, "nothing new, so nothing is written"

    apparmor_lost.look(APPS, {"kate": PROFILES["kate"]})  # you set everything to only log
    assert apparmor_lost.load() is None


def test_blockers_own_profile_lets_the_window_take_the_note():
    profile = Path(__file__).parents[1] / "packaging" / "apparmor" / "blocker"
    if not profile.is_file():
        pytest.skip("not in this source tree")
    text = profile.read_text()
    for rule in (
        "@{PROC}/cmdline r,",
        "/sys/module/apparmor/{,**} r,",
        "/sys/kernel/security/{apparmor/**,lockdown,lsm} r,",
    ):
        assert rule in text


def test_where_it_never_ran_nothing_is_said(system):
    system.on = False
    assert apparmor_lost.look(APPS, {}) is None and not apparmor_lost.NOTE_PATH.exists()


def test_a_broken_note_is_no_note(system):
    apparmor_lost.NOTE_PATH.parent.mkdir(parents=True)
    for text in ("", "[]", '{"seen": "x"}', '{"apps": 3}'):
        apparmor_lost.NOTE_PATH.write_text(text)
        assert apparmor_lost.load() is None
    apparmor_lost.NOTE_PATH.write_text('{"seen": 5, "from_a_later_version": 1}')
    assert apparmor_lost.load().seen == 5


# --- why ----------------------------------------------------------------------
def test_the_boot_entry_was_written_without_the_options(system):
    """What an update on CachyOS did: the options are in the file, the boot entry doesn't have them."""
    system.bin |= {"limine-update", "limine-mkinitcpio", "grub-mkconfig"}
    system.limine.write_text(
        f'#KERNEL_CMDLINE[default]+=x\nKERNEL_CMDLINE[default]+="quiet root=UUID=1 {" ".join(BEFORE)}"\n'
    )
    lost = _went_off(system)
    assert lost.reason == "The computer started without the boot options that turn it on."
    assert (lost.command, lost.options) == ("sudo limine-update", "")
    assert "They are still in" in lost.steps[0] and lost.steps[-1] == "Restart the computer."

    system.boot("lsm=landlock,yama", "apparmor=0")  # nor does the file have what the boot entry has instead
    assert apparmor_lost.look().steps == lost.steps
    system.boot()

    system.limine.write_text(f"# {' '.join(BEFORE)}\nKERNEL_CMDLINE[default]+=apparmor=1\n")  # not all of it
    lost = apparmor_lost.look()
    assert set(lost.options.split()) == set(BEFORE)
    assert lost.steps[0].startswith("Add this to ") and "(KERNEL_CMDLINE[default])" in lost.steps[0]
    assert lost.steps[1:] == ["Run: sudo limine-update", "Restart the computer."]


@pytest.mark.parametrize(
    ("line", "there"),
    [(f"KERNEL_CMDLINE[default]+={LSM}", True), (f'X="{LSM}"', True), (f"X='a {LSM} b'", True), (f"#X={LSM}", False),
     ("X=lsm=yama,bpf,apparmor", True), ("X=lsm=yama,bpf", False), (f"X={LSM}\nX=lsm=yama", False),
     (f"X=lsm=yama\nX={LSM}", True), (f"no{LSM}", False), ("X=lsm=yama,apparmor2", False)],
)  # fmt: skip
def test_what_an_option_does_counts_and_not_how_it_is_written(tmp_path, line, there):
    (tmp_path / "f").write_text(f"a\n{line}\n")
    place = apparmor_lost.Place(tmp_path / "f", [], "X", "")
    assert (place.file_with([LSM]) is not None) is there and place.file_with([]) is None
    assert place.file_with([LSM, "apparmor=1"]) is None


def test_two_boot_loaders_are_no_certainty(system):
    system.bin |= {"limine-update", "update-grub"}
    system.limine.write_text("x")
    system.grub.write_text("x")
    steps = _went_off(system).steps
    assert "your boot loader's options" in steps[0] and not any(s.startswith("Run") for s in steps)
    system.limine.unlink()
    steps = apparmor_lost.look().steps
    assert "(GRUB_CMDLINE_LINUX_DEFAULT)" in steps[0] and steps[1] == "Run: sudo update-grub"


def test_an_option_is_taken_out_of_the_file_that_has_it(system):
    system.bin |= {"update-grub"}
    system.grub.write_text('GRUB_CMDLINE_LINUX_DEFAULT="quiet"\n')
    (system.grub_d / "50-other.cfg").write_text("# apparmor=0\n")
    (system.grub_d / "99-mine.cfg").write_text('GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT apparmor=0"\n')
    apparmor_lost._save(Note(FAR, "7.1", [], 1, {}))
    system.on = False
    system.boot("apparmor=0")
    assert apparmor_lost.look().steps[0].startswith(f"Take this out of {system.grub_d}/99-mine.cfg (GRUB_")
    (system.grub_d / "99-mine.cfg").unlink()
    lost = apparmor_lost.look()
    assert lost.steps[0].startswith(f"It isn't in {system.grub}, so only the boot entries have it")
    assert lost.command == "sudo update-grub"


def test_an_option_that_turns_it_off(system):
    lost = _went_off(system, "lsm=landlock,yama", "apparmor=1", "security=apparmor")
    assert lost.options == LSM and lost.steps[0].endswith(": lsm=landlock,yama")
    system.boot("apparmor=1", "apparmor=0")  # the last one counts
    apparmor_lost._save(Note(FAR, "7.1", [], 1, {}))  # it was on by itself, as on Ubuntu
    lost = apparmor_lost.look()
    assert lost.reason == "A boot option turns it off: apparmor=0" and not lost.options
    assert [s.split(" ")[0] for s in lost.steps] == ["Take", "Restart"]
    assert "None of your apps relied on it" in lost.since(0)


def test_another_kernel(system):
    lost = _went_off(system, *BEFORE)
    assert lost.steps[0].endswith("lsm=lockdown,landlock,yama,apparmor,bpf") and "another one" in lost.reason
    system.module.rmdir()
    system.kernel = "7.4.0-custom"
    lost = apparmor_lost.look()
    assert lost.reason == "This kernel was built without AppArmor: 7.4.0-custom."
    assert lost.steps == ["Start the kernel you had before: 7.4.0-2-cachyos."] and not lost.options


def test_profiles_that_nobody_loaded(system):
    apparmor_lost.look(APPS, PROFILES)
    system.service = "inactive"
    assert apparmor_lost.look() is None, "something else loaded them"
    system.running = {"/usr/bin/x": [(1, "unconfined")], "/usr/bin/y": [(2, "")]}
    lost = apparmor_lost.look()
    assert (lost.how, lost.command) == (UNLOADED, "sudo systemctl enable --now apparmor")
    system.service = "unknown"  # no systemd: can't be told
    assert apparmor_lost.look() is None


def test_the_tools_are_gone(system):
    apparmor_lost.look(APPS, PROFILES)
    system.bin = {"pacman"}
    lost = apparmor_lost.look()
    assert (lost.how, lost.command) == (NO_TOOLS, "sudo pacman -S apparmor")
    assert "until the next start" in lost.since(2)


# --- saying so ----------------------------------------------------------------
def test_said_once_for_each_time(system, monkeypatch):
    started = []
    monkeypatch.setattr(apparmor_lost.subprocess, "Popen", lambda argv, **kw: started.append(argv))
    apparmor_lost.announce(["run"])
    assert not started
    lost = _went_off(system)
    apparmor_lost.announce(["run"])
    apparmor_lost.announce(["run"])
    assert started == [["run", "--apparmor-lost"]]
    assert apparmor_lost.look().key == lost.key, "its card is still the same"
    system.on = True
    apparmor_lost.look(APPS, PROFILES)
    _went_off(system)
    apparmor_lost.announce(["run"])
    assert len(started) == 2


def test_the_notification_leads_to_the_card(system, monkeypatch):
    lost = _went_off(system)
    asked, shown = [], []
    monkeypatch.setattr(app_link, "ask", lambda *a: asked.append(a) or "token")
    monkeypatch.setattr(app_link, "show", lambda *a: shown.append(a))
    apparmor_lost.offer()
    ((title, text, _button),) = asked
    assert title == "AppArmor is off" and text.startswith(
        "It still worked 3 days ago. 2 apps have less protection since."
    )
    assert shown == [("review", lost.key, "token")]


def _facts(lost) -> review.Facts:
    from blocker.backends.unused_apps import UnusedReport

    labels = {"brave": "None", "discord": "Sandboxed", "kate": "None", "vlc": "None"}
    return review.Facts(APPS, {}, labels, {}, UnusedReport(groups=[], watched_since=time.time()), lost=lost)


def test_the_first_card_names_the_apps_and_the_way_back(system):
    lost = _went_off(system)
    card = review.cards(_facts(lost))[0]
    assert (card.kind, card.key, card.title) == ("lost", lost.key, "AppArmor is off")
    assert card.changes == [("loosens", "Brave: nothing limits it now"), ("loosens", "Discord: only its sandbox now")]
    assert card.reason == lost.reason and card.steps[-1] == "Restart the computer."
    assert not card.needs_password and review.level(_facts(lost), [card]) == review.level(_facts(lost))
    review.never(card)
    assert not [c for c in review.cards(_facts(lost)) if c.kind == "lost"] and apparmor_lost.news(lost) is None
    system.on = True  # it comes back, and goes again: that is news
    apparmor_lost.look(APPS, PROFILES)
    system.on = False
    assert apparmor_lost.news(apparmor_lost.look()) is not None


def test_the_card_copies_and_stays(system, monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from blocker.backends.history_db import HistoryDB
    from blocker.backends.polkit import ChangeQueue
    from blocker.ui.review_page import ReviewPage

    qt = widgets.QApplication.instance() or widgets.QApplication([])
    lost = _went_off(system)
    page = ReviewPage(ChangeQueue(HistoryDB()))
    page.show_card(lost.key)
    page.set_cards(_facts(lost), review.cards(_facts(lost)))
    assert page.stack.currentIndex() == page.CARD and page.accept_btn.text() == "Copy the Boot Options (A)"
    shown = [x.text() for x in page.view.findChildren(widgets.QLabel)]
    assert lost.reason in shown and any(x.startswith("1.  Add this to") for x in shown)
    page.accept_btn.click()
    assert set(qt.clipboard().text().split()) == set(BEFORE)
    assert page.stack.currentIndex() == page.CARD and page.accept_btn.text() == "Next (A)"
    page.accept_btn.click()
    assert page.stack.currentIndex() == page.INTRO
    page.show_card(lost.key)
    page.set_cards(_facts(lost), review.cards(_facts(lost)))
    page.never_btn.click()
    assert lost.key in settings.get(review.NEVER_KEY, [])
    page.deleteLater()


# --- on the command line --------------------------------------------------------
@pytest.fixture
def commands(system, monkeypatch):
    from blocker import plan
    from blocker.backends import inbound, mac

    monkeypatch.setattr(cli, "_discover", lambda: (APPS, PROFILES if system.on else {}))
    monkeypatch.setattr(mac, "detect_mac_support", lambda: mac.MacSupport(apparmor=system.on))
    monkeypatch.setattr(plan, "build_plan", lambda *a, **k: plan.Plan([], []))
    monkeypatch.setattr(inbound, "load_firewall_view", lambda: inbound.FirewallView(backend="none"))
    return system


def test_status_and_apparmor(commands, capsys):
    assert cli.main(["apparmor"]) == exits.OK
    assert "AppArmor works. 2 profiles enforced, for 2 apps here." in capsys.readouterr().out
    assert cli.main(["apparmor", "--off-is-fine"]) == 1
    _went_off(commands)
    capsys.readouterr()

    assert cli.main(["status"]) == exits.PROBLEMS
    out = capsys.readouterr().out
    assert "⚠ AppArmor is off, and worked 20" in out and "It held 2 apps: brave, discord" in out
    cli.main(["status", "--json"])
    said = json.loads(capsys.readouterr().out)["health"]["apparmor_lost"]
    assert (said["what"], said["apps"]) == ("off", ["brave", "discord"]) and said["steps"][
        -1
    ] == "Restart the computer."
    assert cli.main(["apparmor"]) == exits.PROBLEMS
    out = capsys.readouterr().out
    assert (
        "  Brave (brave)" in out
        and f"  1. Add this to your boot loader's options: {' '.join(sorted(BEFORE))[:9]}" in out
    )

    assert cli.main(["apparmor", "--off-is-fine"]) == exits.OK
    assert cli.main(["apparmor"]) == exits.OK and cli.main(["status"]) == exits.OK
    assert "apparmor_lost" not in capsys.readouterr().out


def test_where_it_isnt_used(commands, capsys):
    commands.on = False
    assert cli.main(["apparmor"]) == exits.OK and capsys.readouterr().out == "AppArmor isn't used here.\n"


# --- in the background ----------------------------------------------------------
def test_the_tray_says_it_until_you_put_it_away(system, monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from blocker.ui import presence as presence_mod

    qt = widgets.QApplication.instance() or widgets.QApplication([])
    monkeypatch.setattr(presence_mod, "tray_available", lambda: True)
    monkeypatch.setattr(presence_mod, "GLANCE_AFTER_MS", 0)
    said = []
    monkeypatch.setattr(apparmor_lost, "announce", said.append)
    lost = _went_off(system)
    presence = presence_mod.Presence(qt, stay=True)
    try:
        for _ in range(200):
            qt.processEvents()
            if presence._lost is not None:
                break
            time.sleep(0.01)
        assert len(said) == 1 and presence.tray.toolTip() == "AppArmor is off…" and presence._news.data() == lost.key
        settings.put(review.NEVER_KEY, [lost.key])
        presence.update_tray()
        assert presence.tray.toolTip() == "Blocker"
    finally:
        presence.set_stay(False)
        presence.bell.close()
