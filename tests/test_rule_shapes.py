"""Suggested AppArmor rules worth keeping: generalised, swapped for abstractions, folded, and the
explicit deny that keeps an access blocked without logging it."""

from __future__ import annotations

import pytest

from blocker.backends import log_digest, rule_shapes
from blocker.backends.log_tuner import AppArmorLogSuggestion
from blocker.backends.rule_shapes import abstraction_for, deny_rule, deny_rules, fold_map, generalise, shape

APPARMOR_D_VARS = frozenset({"sys", "run", "int", "pci", "hex", "hex32", "hex64", "pid", "PROC"})
USB = "/sys/devices/pci0000:00/0000:00:02.1/0000:05:00.0/0000:06:08.0/0000:61:00.0/0000:62:0c.0/0000:69:00.0/usb6"
FLATPAK_HASH = "78f8d867f42641eac322e8eb8adcf0ba0ed169210b85b222e78ab5b7792a312d"


@pytest.fixture
def apparmor_d(tmp_path, monkeypatch):
    """An /etc/apparmor.d with apparmor.d's variables and the stock USB abstraction."""
    root = tmp_path / "apparmor.d"
    (root / "tunables" / "multiarch.d").mkdir(parents=True)
    (root / "tunables" / "multiarch.d" / "system").write_text(
        "@{int}=@{d}{@{d},}\n@{pci}=@{pci_bus}{/@{pci_id},}\n@{hex32}=@{hex16}@{hex16}\n"
        "@{hex64}=@{hex32}@{hex32}\n@{hex}=@{h}{@{h},}\n"
    )
    (root / "tunables" / "global").write_text("@{sys}=/sys/\n@{run}=/run/ /var/run/\n")
    (root / "abstractions").mkdir()
    (root / "abstractions" / "devices-usb-read").write_text("@{sys}/devices/**/usb@{int}/{,**} r,\n")
    monkeypatch.setattr(rule_shapes, "APPARMOR_ROOT", root)
    rule_shapes._defined_variables.cache_clear()
    return root


def test_sysfs_paths_lose_the_machine_specific_parts():
    rule = f"{USB}/6-3/6-3.1/product r,"
    assert generalise(rule, APPARMOR_D_VARS) == "@{sys}/devices/@{pci}/usb@{int}/*/*/product r,"
    # without apparmor.d's variables a read falls back to globs ...
    assert generalise(rule, frozenset()) == "/sys/devices/**/usb[0-9]*/*/*/product r,"
    # ... and anything else stays exactly as logged
    write = f"{USB}/6-3/power/control w,"
    assert generalise(write, frozenset()) == write
    assert generalise(write, APPARMOR_D_VARS) == "@{sys}/devices/@{pci}/usb@{int}/6-3/power/control w,"


def test_udev_numbers_and_hashes_become_variables():
    assert generalise("/run/udev/data/c189:640 r,", APPARMOR_D_VARS) == "@{run}/udev/data/c189:@{int} r,"
    rule = f"/var/lib/flatpak/app/org.pipewire.Helvum/x86_64/stable/{FLATPAK_HASH}/deploy r,"
    assert (
        generalise(rule, APPARMOR_D_VARS) == "/var/lib/flatpak/app/org.pipewire.Helvum/x86_64/stable/@{hex64}/deploy r,"
    )
    assert generalise(rule, frozenset()).endswith("/stable/[0-9a-fA-F]*/deploy r,")
    assert generalise("/run/udev/data/+hid:0003:046D:C54D.000B r,", APPARMOR_D_VARS) == "@{run}/udev/data/+hid:* r,"
    assert generalise("/run/udev/data/+hid:0003:046D:C54D.000B w,", APPARMOR_D_VARS).endswith("C54D.000B w,")
    assert generalise("/dev/input/event10 r,", APPARMOR_D_VARS) == "/dev/input/event@{int} r,"
    assert generalise("/dev/dri/card1 rw,", frozenset()) == "/dev/dri/card1 rw,"
    assert generalise("/dev/video0 r,", frozenset()) == "/dev/video[0-9]* r,"
    assert generalise("owner @{HOME}/notes.txt rw,", APPARMOR_D_VARS) == "owner @{HOME}/notes.txt rw,"
    assert generalise("capability sys_ptrace,", APPARMOR_D_VARS) == "capability sys_ptrace,"
    # generalising twice changes nothing
    once = generalise(f"{USB}/6-3/6-3.1/product r,", APPARMOR_D_VARS)
    assert generalise(once, APPARMOR_D_VARS) == once


def test_usb_reads_become_the_stock_abstraction(apparmor_d):
    assert abstraction_for(f"{USB}/6-4/6-4.2/manufacturer r,") == "include <abstractions/devices-usb-read>"
    assert abstraction_for("@{run}/udev/data/c189:@{int} r,") == "include <abstractions/devices-usb-read>"
    assert abstraction_for("/sys/bus/usb/devices/ r,") == "include <abstractions/devices-usb-read>"
    assert abstraction_for(f"{USB}/6-3/power/control w,") is None  # only reads
    assert abstraction_for("/sys/class/ r,") is None
    (apparmor_d / "abstractions" / "devices-usb-read").unlink()
    assert abstraction_for(f"{USB}/6-4/6-4.2/manufacturer r,") is None  # only when installed


def test_many_files_in_one_folder_fold_but_never_too_wide():
    icons = "owner @{HOME}/.local/share/flatpak/appstream/flathub/x86_64/@{hex64}/icons/64x64"
    rules = [f"{icons}/org.app{i}.png rw," for i in range(5)]
    assert set(fold_map(rules).values()) == {f"{icons}/* rw,"}
    assert fold_map(rules[:4]) == {}  # fewer than FOLD_AT stay one by one
    assert fold_map([f"owner @{{HOME}}/.local/share/f{i} rw," for i in range(9)]) == {}
    assert fold_map([f"owner @{{HOME}}/.config/f{i} r," for i in range(9)]) == {}
    assert fold_map([f"/etc/xdg/f{i} r," for i in range(9)]) == {}
    assert fold_map([f"owner @{{run}}/user/@{{uid}}/f{i} rw," for i in range(9)]) == {}
    assert fold_map([f"owner @{{HOME}}/.ssh/keys/k{i} r," for i in range(9)]) == {}
    mixed = [f"/usr/share/app/f{i} r," for i in range(3)] + [f"/usr/share/app/g{i} rw," for i in range(3)]
    assert fold_map(mixed) == {}  # same folder, different access


MORE_VARS = APPARMOR_D_VARS | {"hex2", "tid", "uuid", "rand4", "rand5", "rand6", "rand8", "rand10"}


@pytest.mark.parametrize(
    ("logged", "shaped", "stock"),
    [
        # temporary folders: mktemp, mkstemp with a prefix, Python, an AppImage, a systemd service, a process, a UUID
        ("owner /tmp/tmp.1bihKOUapz/a r,", "owner /tmp/tmp.@{rand10}/a r,", "owner /tmp/tmp.??????????/a r,"),
        ("owner /tmp/abQHu7se/a rw,", "owner /tmp/ab@{rand6}/a rw,", "owner /tmp/ab??????/a rw,"),
        ("owner /tmp/tmpabcdefgh/a r,", "owner /tmp/tmp????????/a r,", "owner /tmp/tmp????????/a r,"),
        ("owner /tmp/check-2xsq_v8s/a r,", "owner /tmp/check-????????/a r,", "owner /tmp/check-????????/a r,"),
        ("owner /tmp/.mount_ExampXyZ123/x ix,", "owner /tmp/.mount_Examp@{rand6}/x ix,", None),
        ("owner /tmp/run-12345/a r,", "owner /tmp/run-@{int}/a r,", "owner /tmp/run-[0-9]*/a r,"),
        ("owner /tmp/f3b2c1d0-1234-4abc-9def-0123456789ab/a r,", "owner /tmp/@{uuid}/a r,", None),
        ("owner @{run}/user/@{uid}/app/sync-SVAo3/a w,", "owner @{run}/user/@{uid}/app/sync-@{rand5}/a w,", None),
        # written under another name first: mkstemp, and GLib with capitals and digits only
        ("owner @{HOME}/.a/info.cache.S2MC03 rw,", "owner @{HOME}/.a/info.cache.@{rand6} rw,", None),
        ("owner @{HOME}/.a/info.KXQWZP rw,", "owner @{HOME}/.a/info.@{rand6} rw,", "owner @{HOME}/.a/info.?????? rw,"),
        ("owner @{HOME}/a/sync/new-0c7QtF/b w,", "owner @{HOME}/a/sync/new-@{rand6}/b w,", None),
        # no name at all, and a hash as the name
        ("owner @{HOME}/a/b/\\#23163452 r,", "owner @{HOME}/a/b/\\#@{int} r,", "owner @{HOME}/a/b/\\#[0-9]* r,"),
        (
            f"owner @{{HOME}}/a/objects/eb/{FLATPAK_HASH[2:]}.commit r,",
            "owner @{HOME}/a/objects/@{hex2}/*.commit r,",
            "owner @{HOME}/a/objects/??/*.commit r,",
        ),
        ("owner @{HOME}/a/shader_cache/c9/ r,", "owner @{HOME}/a/shader_cache/@{hex2}/ r,", None),
        # what is numbered, and what has another number after the next update
        ("/sys/devices/system/cpu/cpu5/x r,", "@{sys}/devices/system/cpu/cpu@{int}/x r,", None),
        ("owner @{PROC}/@{pid}/task/374/comm w,", "owner @{PROC}/@{pid}/task/@{tid}/comm w,", None),
        ("/usr/lib/libz.so.1.3.1.zlib-ng rm,", "/usr/lib/libz.so.* rm,", "/usr/lib/libz.so.* rm,"),
        ("/usr/lib/python3.14/os.py r,", "/usr/lib/python3.@{int}/os.py r,", None),
    ],
)
def test_names_that_never_come_back(logged, shaped, stock):
    assert generalise(logged, frozenset(MORE_VARS)) == shaped
    assert generalise(shaped, frozenset(MORE_VARS)) == shaped
    if stock is not None:
        assert generalise(logged, frozenset()) == stock
        assert generalise(stock, frozenset()) == stock


@pytest.mark.parametrize(
    "rule",
    [
        "owner @{HOME}/.config/ExampleSoftware/Example-Browser/Default/Preferences rw,",
        "owner @{HOME}/Documents/report.backup r,",
        "owner @{HOME}/Documents/Report-Final r,",
        "owner @{HOME}/Documents/notes.sqlite rw,",
        "owner @{HOME}/a/x-README r,",
        "owner @{run}/user/@{uid}/wayland-0 rw,",
        "owner /tmp/advisory-db/.git/HEAD r,",
        "owner /tmp/runtime-someone/a r,",
        "/tmp/.X11-unix/X0 rw,",
        "/usr/share/locale/de/LC_MESSAGES/a.mo r,",
        "/usr/share/icons/hicolor/64x64/apps/a.png r,",
        "/usr/lib/libz.so.1.3.2 ix,",  # to run something is for exactly that file
        "/srv/a/info.cache.S2MC03 w,",  # somebody else's file
        "/sys/devices/system/cpu/cpu5/online w,",
    ],
)
def test_names_that_somebody_chose_stay(rule):
    assert generalise(rule, frozenset(MORE_VARS)).removeprefix("@{sys}") == rule.removeprefix("/sys")


def test_a_temporary_folder_is_one_rule():
    logged = ["a", "b/c", "b/", "b/d/e.txt", ".git/HEAD", ""]
    rules = [f"owner /tmp/tmp.@{{rand10}}/{name} rw," for name in logged]
    assert set(fold_map(rules).values()) == {"owner /tmp/tmp.@{rand10}/{,**} rw,"}
    assert set(fold_map(rules)) == set(rules)  # the folder itself too
    assert fold_map(rules[:4]) == {}
    assert fold_map([r.replace("owner ", "") for r in rules]) == {}  # what others put there is not its own
    assert fold_map([r.replace(" rw,", " rm,") for r in rules]) == {}  # nor what it would run
    assert fold_map([f"owner /tmp/{i} rw," for i in range(9)]) == {}  # /tmp itself is everybody's


def test_reading_a_whole_tree_is_one_rule():
    rules = [f"/var/lib/example/repo/{i % 6}/{i} r," for i in range(12)]
    assert set(fold_map(rules).values()) == {"/var/lib/example/repo/{,**} r,"}  # not all of /var/lib/example
    assert fold_map(rules[:11]) == {}
    assert fold_map([r.replace(" r,", " rw,") for r in rules]) == {}  # only for reading
    assert fold_map([f"/usr/share/{i}/a r," for i in range(20)]) == {}
    assert fold_map([f"owner @{{HOME}}/.config/{i}/a r," for i in range(20)]) == {}
    assert fold_map([f"@{{sys}}/devices/a/{i}/b r," for i in range(20)]) == {}
    assert fold_map([f"owner @{{HOME}}/a/.ssh/{i}/b r," for i in range(20)]) == {}


def test_a_name_that_looks_like_a_word_by_chance():
    """`Icbqut` could be a word. Next to others of its kind, it isn't."""
    mask = "owner /tmp/ab@{rand6}/x r,"
    assert fold_map([mask, "owner /tmp/abIcbqut/x r,"]) == {"owner /tmp/abIcbqut/x r,": mask}
    for other in ("owner /tmp/abIcbqut/y r,", "owner /tmp/abIcbqut/x w,", "/tmp/abIcbqut/x r,", "owner /tmp/ab/x r,"):
        assert fold_map([mask, other]) == {}
    folder = [f"owner @{{HOME}}/a/b/new-Icbqut/{i} w," for i in range(5)]  # after they became one rule, too
    mask = "owner @{HOME}/a/b/new-@{rand6}/* w,"
    assert fold_map([mask, *folder]) == dict.fromkeys(folder, mask)


def _sug(rule: str, verdict: str = "ALLOWED", n: int = 1) -> AppArmorLogSuggestion:
    return AppArmorLogSuggestion("systemsettings", verdict, "open", rule.split(" ")[0], rule, count=n)


def test_shape_turns_a_page_of_usb_rules_into_one_include(apparmor_d):
    items = [
        _sug(f"{USB}/{port}/{attr} r,", "DENIED" if port == "6-6" else "ALLOWED", 2)
        for port in ("6-3/6-3.1", "6-3/6-3.2", "6-4/6-4.2", "6-6")
        for attr in ("product", "manufacturer", "bcdDevice")
    ]
    items.append(_sug("/run/udev/data/c189:640 r,"))
    items.append(_sug("/etc/plasmalogin.conf r,", "DENIED", 18))
    out = shape(items)
    assert [s.suggested_rule for s in out] == ["include <abstractions/devices-usb-read>", "/etc/plasmalogin.conf r,"]
    usb = out[0]
    assert usb.event_type == "DENIED" and usb.count == 25 and usb.covers == 13
    assert usb.target_display.endswith("(and 12 more)")


def test_reading_and_writing_one_file_is_one_rule(apparmor_d):
    out = shape(
        [_sug("owner @{HOME}/a/b/c r,"), _sug("owner @{HOME}/a/b/c w,", "DENIED"), _sug("owner @{HOME}/a/b/c rwk,")]
    )
    assert [(s.suggested_rule, s.count, s.event_type) for s in out] == [("owner @{HOME}/a/b/c rwk,", 3, "DENIED")]
    assert deny_rules(out[0]) == [f"deny owner @{{HOME}}/a/b/c {p}," for p in ("r", "w", "rwk")]
    # with what it may run, it's for you to say whether it may change that, too
    apart = ["/srv/a/b/c w,", "/srv/a/b/c rm,"]
    assert sorted(s.suggested_rule for s in shape([_sug(r) for r in apart])) == sorted(apart)


def test_keep_blocked_reaches_no_further_than_the_log(apparmor_d):
    names = ["a", "b/c", "b/d", "e", "f"]
    out = shape([_sug(f"owner /tmp/example/{n} w,", "DENIED") for n in names])
    assert [s.suggested_rule for s in out] == ["owner /tmp/example/{,**} w,"]
    assert deny_rules(out[0]) == [f"deny owner /tmp/example/{n} w," for n in names]


def test_keep_blocked_is_an_explicit_deny():
    assert deny_rule("owner @{HOME}/.local/share/Steam/steamapps/ r,") == (
        "deny owner @{HOME}/.local/share/Steam/steamapps/ r,"
    )
    assert deny_rule("/proc/self/exe ix,") == "deny /proc/self/exe x,"
    assert deny_rule('owner "@{HOME}/My Files/a" rw,') == 'deny owner "@{HOME}/My Files/a" rw,'
    assert deny_rule("capability sys_ptrace,") == "deny capability sys_ptrace,"
    assert deny_rule("network inet6 dgram,") == "deny network inet6 dgram,"
    assert deny_rule("include <abstractions/devices-usb-read>") is None
    assert deny_rule("deny /x r,") == "deny /x r,"


def _event(name: str, profile: str = "ghostty", mask: str = "r") -> str:
    return (
        f'operation="open" class="file" profile="{profile}" name="{name}" pid=1 comm="x" '
        f'requested_mask="{mask}" denied_mask="{mask}" fsuid=1000 ouid=0'
    )


def test_a_full_day_folds_instead_of_dropping_new_rules(monkeypatch):
    monkeypatch.setattr(log_digest, "MAX_RULES", 6)
    digest = log_digest.Digest()
    for i in range(12):
        log_digest._add_event(digest, 1_000_000.0 + i, "ALLOWED", _event(f"/var/cache/app/icons/i{i}.png"))
    log_digest._add_event(digest, 1_000_100.0, "DENIED", _event("/etc/plasmalogin.conf"))
    rules = next(iter(digest.days.values()))["ghostty"]["rules"]
    assert "/var/cache/app/icons/* r," in rules
    assert rules["/var/cache/app/icons/* r,"][3] == 12  # every icon counted, after the fold too
    assert "/etc/plasmalogin.conf r," in rules


def test_editor_allows_or_keeps_blocked_the_selected_suggestion(tmp_path):
    from PySide6.QtWidgets import QApplication

    from blocker.backends import apparmor
    from blocker.backends.history_db import HistoryDB
    from blocker.backends.polkit import ChangeQueue
    from blocker.ui import apparmor_editor

    _ = QApplication.instance() or QApplication([])
    (tmp_path / "example-chat").write_text(
        "abi <abi/4.0>,\ninclude <tunables/global>\nprofile example-chat /opt/example/chat {\n"
        "  include if exists <local/example-chat>\n}\n"
    )
    prof = apparmor.parse_profile_file(tmp_path / "example-chat")  # no local/ file on any host
    ed = apparmor_editor.AppArmorProfileEditor(ChangeQueue(db=HistoryDB(tmp_path / "h.db")))
    steam = "owner @{HOME}/.local/share/Steam/steamapps/ r,"
    usb = "include <abstractions/devices-usb-read>"
    ed.set_log_suggestions({"example-chat": [_sug(steam, "DENIED", 58), _sug(usb, "DENIED", 3)]})
    ed.load_profile(prof)

    ed.log_table.selectRow(0)
    assert ed.block_log_btn.isEnabled()
    ed._block_selected_log_suggestion()
    lines = [ln.strip() for ln in ed.extra_raw_edit.toPlainText().splitlines()]
    assert f"deny {steam}" in lines

    ed.log_table.selectRow(1)
    assert not ed.block_log_btn.isEnabled()  # an abstraction can only be allowed
    ed._allow_selected_log_suggestion()
    assert usb in [ln.strip() for ln in ed.extra_raw_edit.toPlainText().splitlines()]


def test_keep_blocked_on_a_folded_suggestion_denies_only_what_was_logged():
    folder = "/var/cache/app/icons"
    out = shape([_sug(f"{folder}/i{i}.png r,", "DENIED") for i in range(6)])
    (folded,) = out
    assert folded.suggested_rule == f"{folder}/* r,"
    assert deny_rules(folded) == [f"deny {folder}/i{i}.png r," for i in range(6)]
    assert deny_rules(_sug("include <abstractions/devices-usb-read>")) == []
