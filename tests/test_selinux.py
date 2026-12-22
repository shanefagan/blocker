"""SELinux as a kernel layer: what root is asked to do, what the kernel answers, and what is shown."""

import json
import os

import pytest

from blocker.backends import mac, selinux
from blocker.backends.polkit import format_actions_diff
from blocker.backends.privileged_client import _beyond_the_service
from blocker.helper import authz
from blocker.helper import privileged_apply as pa
from blocker.helper import selinux_module as sm
from blocker.models import AppArmorManagedOverrides, AppArmorMode, BwrapProfile, DesktopApp
from blocker.permission_edit import choices_for, kernel_holds, kernel_wanted, local_override_actions
from blocker.permissions import LAUNCH_NONE, launch_summary, permission_rows, protection
from blocker.suggestion_apply import target_profile

KATE = "/usr/bin/kate"


@pytest.fixture
def system(tmp_path, monkeypatch):
    """A fake SELinux: records the tools' calls; `loaded` maps module name to its text."""
    monkeypatch.setattr(sm, "STORE", tmp_path / "selinux")
    monkeypatch.setattr(pa, "SELINUX_STORE", tmp_path / "selinux")
    monkeypatch.setattr(sm, "program_problem", lambda path: "" if path.startswith("/usr/bin/") else "not yours")
    monkeypatch.setattr(sm, "_tool", lambda name: name)
    monkeypatch.setattr(sm, "own_label", lambda path, known: known.get(path, "mozilla_exec_t" if "fox" in path else ""))
    loaded, calls, fail = {}, [], []

    def run(argv, timeout=60):
        calls.append(argv)
        if argv[0] == "semodule":
            if fail:
                return False, fail[0]
            if "-i" in argv:
                with open(argv[-1], encoding="utf-8") as fh:
                    loaded[os.path.basename(argv[-1]).removesuffix(".cil")] = fh.read()
            else:
                loaded.pop(argv[-1], None)
        return True, ""

    monkeypatch.setattr(sm, "_run", run)
    system = type("System", (), {"loaded": loaded, "calls": calls, "fail": fail, "tx": tmp_path / "tx"})
    return system


def _act(*argv, target=KATE):
    return {"kind": "selinux_confine", "target_path": target, "argv": list(argv), "description": "x"}


# --- the root side ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["enforce"],
        ["disable", "network"],
        ["enforce", "everything"],
        ["enforce", "network)(allow x y"],
        ["off", "network"],
        ["enforce", "network", "/home/me/x"],
        ["enforce", "network", KATE],
        ["enforce", "network", 5],
        "enforce",
    ],
)
def test_only_known_words_are_accepted(system, argv):
    with pytest.raises(ValueError):
        pa.validate_action({"kind": "selinux_confine", "target_path": KATE, "argv": argv})


@pytest.mark.parametrize(
    "path",
    [
        "/usr/bin/bash",
        "/usr/bin/python3.14",
        "/usr/bin/env",
        "/usr/bin/systemctl",
        "/home/me/app",
        "/usr/bin/../../home/me/app",
        '/usr/bin/a"b',
        "/usr/bin/a b",
        "/usr/bin/a(b",
        "/etc/passwd",
        "/usr/bin/definitely-not-there",
        "/usr/bin",
        "relative",
        "",
    ],
)
def test_programs_that_cannot_have_a_domain(path):
    assert sm.program_problem(path)


def test_limits_become_denials_in_a_domain_of_its_own(system):
    ok, msg = pa.execute_action(_act("enforce", "network", "keys", "/usr/bin/kate-helper"))
    assert ok and msg == "SELinux holds these limits for kate: keys, network"
    name = sm.module_name(KATE)
    text = system.loaded[name]
    assert f"(typetransition unconfined_t {name}_exec_t process {name}_t)" in text
    assert f"(deny {name}_t self (tcp_socket (create)))" in text
    assert f"(deny {name}_t ssh_home_t (file (read write append open)))" in text
    assert f"(deny {name}_t unconfined_t (process (transition dyntransition ptrace)))" in text
    assert text.count("(filecon ") == 2 and '"/usr/bin/kate-helper"' in text
    assert "v4l_device_t" not in text and "typepermissive" not in text
    assert text.count("(") == text.count(")")
    assert system.calls[0][:4] == ["semodule", "-X", "400", "-i"]
    # Only programs that are there get their new label
    there = [p for p in (KATE, "/usr/bin/kate-helper") if os.path.exists(p)]
    assert system.calls[1:] == ([["restorecon", "-F", *there]] if there else [])


def test_a_program_with_a_label_of_its_own_keeps_it(system):
    pa.execute_action(_act("log", "camera", target="/usr/bin/firefox"))
    text = system.loaded[sm.module_name("/usr/bin/firefox")]
    assert "filecon" not in text and "_exec_t)" not in text.replace("mozilla_exec_t", "")
    assert "(typetransition unconfined_t mozilla_exec_t process" in text
    assert "(typepermissive" in text


def test_a_change_rolls_back_to_what_it_replaced(system):
    first = pa.apply_plan([_act("enforce", "network")], "1000", system.tx)
    second = pa.apply_plan([_act("log", "camera")], "1000", system.tx)
    name = sm.module_name(KATE)
    assert "typepermissive" in system.loaded[name]
    assert pa.rollback_transaction(second["txid"], "1000", tx_root=system.tx)["ok"]
    assert "tcp_socket" in system.loaded[name] and "typepermissive" not in system.loaded[name]
    assert pa.rollback_transaction(first["txid"], "1000", tx_root=system.tx)["ok"]
    assert system.loaded == {} and not list(sm.STORE.glob("*.json"))


def test_a_refused_module_changes_nothing(system):
    system.fail.append("Unknown keyword deny")
    out = pa.apply_plan([_act("enforce", "network")], "1000", system.tx)
    assert not out["ok"] and "too old" in out["tool_output"]
    assert not list(sm.STORE.glob("*.json"))


def test_off_removes_the_domain(system):
    pa.execute_action(_act("enforce", "network"))
    assert pa.execute_action(_act("off")) == (True, "SELinux no longer limits kate")
    assert system.loaded == {}


def test_a_planted_state_file_is_ignored(system, tmp_path):
    sm.STORE.mkdir()
    name = sm.module_name(KATE)
    for data in (
        {"programs": [{"path": KATE, "label": "x) (allow a b"}], "limits": ["network"], "mode": "enforce"},
        {"programs": [{"path": "/usr/bin/other", "label": ""}], "limits": ["network"], "mode": "enforce"},
        {"programs": [{"path": KATE, "label": ""}], "limits": ["all"], "mode": "enforce"},
        {"programs": [], "limits": ["network"], "mode": "enforce"},
        [],
    ):
        (sm.STORE / f"{name}.json").write_text(json.dumps(data))
        assert sm.read_state(sm.STORE / f"{name}.json") is None


def test_only_stricter_changes_need_the_lighter_permission(system):
    assert authz.needed([_act("enforce", "network")]) == {authz.TIGHTEN}
    pa.execute_action(_act("enforce", "network", "usb"))
    assert authz.needed([_act("enforce", "network", "usb", "keys")]) == {authz.TIGHTEN}
    for looser in (_act("enforce", "network"), _act("log", "network", "usb"), _act("off")):
        assert authz.needed([looser]) == {authz.RULES}
    assert "SELinux lets kate do" in authz.describe([_act("off")])


def test_these_changes_go_through_pkexec():
    assert _beyond_the_service([_act("off")])
    assert not _beyond_the_service([{"kind": "ufw_cmd"}])


# --- what the kernel says ---------------------------------------------------------------------------


@pytest.fixture
def kernel(system, tmp_path, monkeypatch):
    """The kernel's answers: which (class, permission) the app's domain is denied, and permissive or not."""
    denied, state = set(), {"permissive": False, "loaded": True}
    monkeypatch.setattr(selinux, "_own_context", lambda: ["u", "r", "unconfined_t", "s0"])
    monkeypatch.setattr(selinux, "_domain", lambda name: f"u:r:{name}_t:s0" if state["loaded"] else "")
    monkeypatch.setattr(
        selinux, "allowed", lambda src, dst, cls, perm: ((dst.split(":")[2], cls) not in denied, state["permissive"])
    )
    state["denied"] = denied
    return state


DOMAIN = sm.module_name(KATE) + "_t"


def _app(**kw):
    return DesktopApp(app_id="org.kde.kate", desktop_filename="k.desktop", desktop_path="", name="Kate", **kw)


def test_the_kernel_decides_what_is_shown(kernel):
    assert selinux.confinement([KATE]).limits == []
    pa.execute_action(_act("enforce", "network", "keys"))
    kernel["denied"].add((DOMAIN, "tcp_socket"))
    got = selinux.confinement([KATE])
    assert (got.limits, got.missing, got.mode) == (["network"], ["keys"], AppArmorMode.ENFORCE)
    kernel["permissive"] = True
    assert selinux.confinement([KATE]).mode == AppArmorMode.COMPLAIN
    kernel["loaded"] = False
    got = selinux.confinement([KATE])
    assert (got.limits, got.missing) == ([], ["keys", "network"])


def test_permission_rows_and_protection_follow(kernel):
    app = _app(selinux=selinux.SelinuxConfinement([KATE], limits=["network", "camera"]))
    layer = target_profile([], app)
    rows = {r.key: r for r in permission_rows(BwrapProfile(app_id="x"), LAUNCH_NONE, layer, app)}
    assert rows["network"].access == "Blocked" and rows["network"].enforced_by == ("kernel",)
    assert rows["usb"].access == "Allowed"
    assert "SELinux holds" in launch_summary("Kate", LAUNCH_NONE, layer)
    assert protection(launch=LAUNCH_NONE, aa_mode=layer.mode, selinux=True).label == "Kernel limits"
    layer.log_only = True
    rows = {r.key: r for r in permission_rows(BwrapProfile(app_id="x"), LAUNCH_NONE, layer, app)}
    assert rows["network"].access == "Allowed"  # logging blocks nothing
    assert protection(launch=LAUNCH_NONE, aa_mode=layer.mode, selinux=True).label == "None"


def test_only_rows_selinux_can_hold_offer_the_kernel():
    layer = selinux.SelinuxConfinement([KATE])
    assert [
        k for k in ("network", "camera", "usb", "keys", "wayland", "audio", "private") if kernel_holds(layer, k)
    ] == [
        "network",
        "camera",
        "usb",
        "keys",
    ]
    assert len(choices_for("network", True)) == 4


def test_choices_become_one_reviewable_change(system):
    layer = selinux.SelinuxConfinement([KATE, "/usr/bin/kate-helper"], limits=["usb"])
    assert local_override_actions(layer, layer.managed_overrides, "") == []
    wanted = AppArmorManagedOverrides(deny_usb=True, deny_network_ipv4=True, deny_network_ipv6=True)
    (act,) = local_override_actions(layer, wanted, "(permissions for Kate)")
    assert act.argv == ["enforce", "network", "usb", "/usr/bin/kate-helper"]
    pa.validate_action({"kind": act.kind, "target_path": act.target_path, "argv": act.argv})
    diff = format_actions_diff([act])
    assert "semodule -i" in diff and "(deny" in diff
    (off,) = local_override_actions(layer, AppArmorManagedOverrides(), "")
    assert off.argv == ["off"]


def test_policies_ask_only_for_what_selinux_can_hold(monkeypatch):
    from blocker import policy_render

    asked = AppArmorManagedOverrides(deny_wayland=True, deny_camera=True)
    monkeypatch.setattr(policy_render, "kernel_overrides", lambda res, base: asked)
    got = kernel_wanted(selinux.SelinuxConfinement([KATE]), None, AppArmorManagedOverrides())
    assert got == AppArmorManagedOverrides(deny_camera=True)


def test_selinux_shows_only_where_it_works(monkeypatch):
    monkeypatch.setattr(mac, "apparmor_usable", lambda: False)
    monkeypatch.setattr(selinux, "usable", lambda: True)
    assert mac.detect_mac_support().names == ["SELinux"]
    monkeypatch.setattr(mac, "apparmor_usable", lambda: True)
    assert mac.detect_mac_support().names == ["AppArmor"]


def test_the_permissions_tab_offers_and_stages_selinux(system, tmp_path, monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication, QComboBox

    from blocker.backends.history_db import HistoryDB
    from blocker.backends.polkit import ChangeQueue
    from blocker.models import UfwState
    from blocker.ui import app_page
    from blocker.ui.app_page import ApplicationsPage

    monkeypatch.setattr(app_page, "load_bwrap_profile", lambda app: BwrapProfile(app_id=app.app_id, share_net=False))
    _ = QApplication.instance() or QApplication([])
    db = HistoryDB(tmp_path / "h.db")
    page = ApplicationsPage(queue=ChangeQueue(db=db), db=db, parent=None)
    page.set_apparmor_available(False)
    app = _app(binary_path=KATE, selinux=selinux.SelinuxConfinement([KATE], limits=["network"]))
    page.set_data([app], [], UfwState())
    page.select_app_by_id(app.app_id)

    assert "SELinux holds" in page.perm_summary_lbl.text()
    choices = {}
    for combo in page.perm_tree.findChildren(QComboBox):
        choices[combo.accessibleName()] = [combo.itemText(i) for i in range(combo.count())]
        if combo.accessibleName().startswith("Network access"):
            assert combo.currentText() == "Blocked, also in kernel"
    assert "Blocked, also in kernel" in choices["Camera access"]
    assert "Blocked, also in kernel" not in choices["Wayland access"]

    assert page.perm_selinux_cb.isVisibleTo(page) and not page.perm_selinux_cb.isChecked()
    page.perm_selinux_cb.click()
    (act,) = page.queue.actions
    assert (act.kind, act.argv) == ("selinux_confine", ["log", "network"])
    page.deleteLater()
