"""Desired state: plans from policy files and Blocker's records, applying them, and checking after."""

from __future__ import annotations

import json
import textwrap

import pytest

from blocker import cli, plan, policy_render
from blocker.backends import apparmor, bwrap
from blocker.backends.privileged_client import HelperResult
from blocker.models import AppArmorManagedOverrides, AppArmorMode, DesktopApp

PROFILE = "abi <abi/4.0>,\nprofile btop /usr/bin/btop {\n  include if exists <local/btop>\n}\n"


def _app(app_id="org.example.App", **kw) -> DesktopApp:
    base = {"desktop_filename": f"{app_id}.desktop", "desktop_path": "", "name": "App", "binary_name": "app"}
    base.update(kw)
    return DesktopApp(app_id=app_id, **base)


def _policy(layers_root, app_id: str, body: str) -> None:
    d = layers_root / "user" / "policy.d"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{app_id}.yaml").write_text(textwrap.dedent(body))
    policy_render._cache.update(sig=None, store=None)


@pytest.fixture
def aa_dir(tmp_path, monkeypatch):
    root = tmp_path / "apparmor.d"
    (root / "local").mkdir(parents=True)
    (root / "btop").write_text(PROFILE)
    monkeypatch.setattr(apparmor, "APPARMOR_DIR", root)
    monkeypatch.setattr(apparmor, "DISABLE_DIR", root / "disable")
    monkeypatch.setattr(apparmor, "FORCE_COMPLAIN_DIR", root / "force-complain")
    monkeypatch.setattr(apparmor, "has_aa_install", lambda: False)
    from blocker import permission_edit

    monkeypatch.setattr(permission_edit, "validate_profile_text", lambda *a, **k: (True, ""))
    return root


def _profiles(root):
    return {"btop": apparmor.parse_profile_file(root / "btop", repo_owned={"btop"})}


# --- launchers ------------------------------------------------------------------------------------
def test_launcher_items_follow_the_policy(_isolated_policy_layers):
    root = _isolated_policy_layers
    _policy(root, "org.example.Want", "app: org.example.Want\nsandbox: every-launch\n")
    _policy(root, "org.example.Off", "app: org.example.Off\nsandbox: on-demand\n")
    apps = [
        _app("org.example.Want"),
        _app("org.example.Off", is_bwrap_overridden=True),
        _app("org.example.Old", is_bwrap_overridden=True),
        _app("org.example.Plain"),
    ]
    p = plan.build_plan(apps, {})
    got = {(i.subject, i.op) for i in p.items}
    assert got == {("org.example.Want", "install"), ("org.example.Off", "remove"), ("org.example.Old", "record")}
    assert all(i.layer == "launcher" and not i.needs_root for i in p.items)
    want = next(i for i in p.items if i.op == "install")
    assert "sandbox: every-launch" in want.reason and "org.example.Want.yaml:2" in want.reason

    stale = _app("org.example.Want", is_bwrap_overridden=True, launcher_stale="/usr/bin/app --new")
    assert [i.op for i in plan.build_plan([stale], {}).items] == ["refresh"]
    assert plan.build_plan([_app("org.example.Want", is_bwrap_overridden=True)], {}).items == []


def test_missing_bwrap_is_a_note_not_a_change(_isolated_policy_layers):
    _policy(_isolated_policy_layers, "org.example.Want", "app: org.example.Want\nsandbox: every-launch\n")
    p = plan.build_plan([_app("org.example.Want")], {}, bwrap_ok=False)
    assert p.items == [] and "bwrap is missing" in p.notes[0]


def test_applying_launcher_items(_isolated_policy_layers, tmp_path, monkeypatch):
    monkeypatch.setattr(bwrap, "CONFIG_DIR", tmp_path / "bwrap")
    calls = []
    monkeypatch.setattr(bwrap, "install_desktop_override", lambda app, prof, **k: calls.append(("install", app.app_id)))
    monkeypatch.setattr(bwrap, "remove_desktop_override", lambda name, **k: calls.append(("remove", k["app_id"])))
    items = [
        plan.PlanItem("launcher", "org.example.A", "wrap", "why", op="install"),
        plan.PlanItem("launcher", "org.example.B", "unwrap", "why", op="remove"),
        plan.PlanItem("launcher", "org.example.C", "record", "why", op="record"),
        plan.PlanItem("launcher", "org.example.Gone", "wrap", "why", op="install"),
    ]
    apps = [_app("org.example.A"), _app("org.example.B"), _app("org.example.C")]

    class _Queue:
        last_result = None

        def commit_applied_batch(self, paired):
            pass

    res = plan.finish_apply(items, apps, _Queue(), (True, "", [], []))
    assert calls == [("install", "org.example.A"), ("remove", "org.example.B")]
    assert policy_render.resolve("org.example.C").value("sandbox") == "every-launch"
    assert [i.subject for i, _err in res.failed] == ["org.example.Gone"] and not res.ok


# --- AppArmor: kernel rules, Blocker's section, recorded modes, copies ------------------------------
def test_kernel_rules_from_policy_become_one_root_item(_isolated_policy_layers, aa_dir):
    _policy(
        _isolated_policy_layers,
        "org.example.App",
        "app: org.example.App\npermissions:\n  network: {access: block, enforce: [launcher, kernel]}\n",
    )
    apps = [_app(matched_apparmor=["btop"]), _app("org.example.Other", matched_apparmor=["btop"])]
    p = plan.build_plan(apps, _profiles(aa_dir))
    (item,) = p.items
    assert item.layer == "kernel" and item.subject == "btop" and item.needs_root
    assert "network: block" in item.reason
    write = item.actions[0]
    assert write.target_path == str(aa_dir / "local" / "btop") and "deny network inet" in write.new_content
    assert item.actions[1].kind == "reload_apparmor"

    # once the rules are there the plan is empty
    (aa_dir / "local" / "btop").write_text(write.new_content)
    assert plan.build_plan(apps, _profiles(aa_dir)).items == []


def test_hand_edits_inside_blockers_section_are_drift(aa_dir):
    ov = AppArmorManagedOverrides(deny_camera=True)
    good = apparmor.serialize_local_override("# mine\n/srv/** r,", ov)
    (aa_dir / "local" / "btop").write_text(good)
    assert plan.build_plan([], _profiles(aa_dir)).items == []

    (aa_dir / "local" / "btop").write_text(
        good.replace(apparmor.END_MARKER, "  /etc/shadow r,\n" + apparmor.END_MARKER)
    )
    (item,) = plan.build_plan([], _profiles(aa_dir)).items
    assert item.layer == "kernel" and "edited outside Blocker" in item.reason
    assert "/etc/shadow" not in item.actions[0].new_content and "# mine" in item.actions[0].new_content


def test_recorded_modes_are_restored(aa_dir, tmp_path, monkeypatch):
    flags = tmp_path / "99-blocker.conf"
    flags.write_text(apparmor.update_blocker_flags_conf_text("", "btop", AppArmorMode.ENFORCE))
    monkeypatch.setattr(apparmor, "AA_INSTALL_FLAGS_FILE", flags)
    monkeypatch.setattr(apparmor, "has_aa_install", lambda: True)
    assert plan.build_plan([], _profiles(aa_dir)).items == []  # file says enforce already

    (aa_dir / "btop").write_text(PROFILE.replace("/usr/bin/btop {", "/usr/bin/btop flags=(complain) {"))
    (item,) = plan.build_plan([], _profiles(aa_dir)).items
    assert item.layer == "mode" and "complain mode now" in item.reason
    assert "flags=(complain)" not in item.actions[0].new_content

    # a recorded mode for a profile that isn't installed any more is forgotten, once you apply it
    text = apparmor.update_blocker_flags_conf_text("", "btop", AppArmorMode.COMPLAIN)
    flags.write_text(apparmor.update_blocker_flags_conf_text(text, "gone", AppArmorMode.ENFORCE))
    (item,) = plan.build_plan([], _profiles(aa_dir)).items
    assert item.subject == "99-blocker.conf" and "gone" in item.change and "not installed" not in item.change
    assert "no profile named gone is installed" in item.reason
    assert "gone" not in item.actions[0].new_content and "btop complain" in item.actions[0].new_content
    flags.write_text(item.actions[0].new_content)
    assert plan.build_plan([], _profiles(aa_dir)).items == []


def test_stale_copies_are_refreshed(aa_dir):
    prof = apparmor.parse_profile_file(aa_dir / "btop", repo_owned={"btop"})
    (aa_dir / "blocker.btop").write_text(apparmor.build_profile_copy(prof, AppArmorMode.ENFORCE))
    profiles = {f: apparmor.parse_profile_file(aa_dir / f) for f in ("btop", "blocker.btop")}
    assert plan.build_plan([], profiles).items == []

    (aa_dir / "btop").write_text(PROFILE.replace("{\n", "{\n  /usr/share/btop/** r,\n", 1))
    profiles = {f: apparmor.parse_profile_file(aa_dir / f) for f in ("btop", "blocker.btop")}
    (item,) = plan.build_plan([], profiles).items
    assert item.layer == "copy" and item.subject == "blocker.btop"
    assert "/usr/share/btop/**" in item.actions[0].new_content


def test_digest_tracks_changes_and_file_contents(aa_dir):
    ov = AppArmorManagedOverrides(deny_camera=True)
    good = apparmor.serialize_local_override("", ov)
    (aa_dir / "local" / "btop").write_text(good.replace(apparmor.END_MARKER, "x\n" + apparmor.END_MARKER))
    first = plan.build_plan([], _profiles(aa_dir))
    assert first.digest == plan.build_plan([], _profiles(aa_dir)).digest
    (aa_dir / "local" / "btop").write_text(good.replace(apparmor.END_MARKER, "y\n" + apparmor.END_MARKER))
    assert first.digest != plan.build_plan([], _profiles(aa_dir)).digest
    assert json.loads(json.dumps(first.to_dict()))["digest"] == first.digest


# --- verify ---------------------------------------------------------------------------------------
def test_verify_compares_kernel_modes_with_the_files(aa_dir):
    path = str(aa_dir / "btop")
    ok = HelperResult(True, "", loaded={path: {"btop": "enforce"}})
    assert plan.verify_loaded(ok) == []
    bad = HelperResult(True, "", loaded={path: {"btop": "complain"}})
    assert plan.verify_loaded(bad) == ["btop is loaded in complain mode; btop says enforce"]
    gone = HelperResult(True, "", loaded={path: {"btop": "not loaded"}})
    assert "not loaded" in plan.verify_loaded(gone)[0]
    assert plan.verify_loaded(HelperResult(True, "", apparmor_inactive=True, loaded=bad.loaded)) == []


def test_helper_reports_kernel_modes_of_top_level_profiles(tmp_path, monkeypatch):
    from blocker.helper import privileged_apply as pa

    listing = tmp_path / "profiles"
    listing.write_text("btop (enforce)\n/usr/bin/foo (complain)\nbtop//child (enforce)\n")
    monkeypatch.setattr(pa, "AA_PROFILES_LIST", listing)
    prof = tmp_path / "btop"
    prof.write_text(
        "profile btop @{exec_path} {\n  profile child {\n  }\n}\n/usr/bin/foo flags=(complain) {\n}\n"
        "profile ghost {\n}\n@{bin}/x {\n}\n"
    )
    assert pa.loaded_modes([str(prof)]) == {
        str(prof): {"btop": "enforce", "/usr/bin/foo": "complain", "ghost": "not loaded"}
    }
    listing.unlink()
    assert pa.loaded_modes([str(prof)]) == {}


def test_failed_root_transaction_applies_nothing():
    class _Queue:
        last_result = None

        def commit_applied_batch(self, paired):
            raise AssertionError("nothing to record")

    items = [
        plan.PlanItem("mode", "btop", "x", "y", actions=[object()]),
        plan.PlanItem("launcher", "a", "", "", "install"),
    ]
    res = plan.finish_apply(items, [], _Queue(), (False, "cancelled", [], []))
    assert not res.ok and res.applied == [] and [i.layer for i, _ in res.failed] == ["mode"]


# --- CLI ------------------------------------------------------------------------------------------
def test_cli_plan_and_saved_plan_digest(_isolated_policy_layers, tmp_path, monkeypatch, capsys):
    _policy(_isolated_policy_layers, "org.example.Want", "app: org.example.Want\nsandbox: every-launch\n")
    apps = [_app("org.example.Want")]
    monkeypatch.setattr(cli, "_discover", lambda: (apps, {}))
    monkeypatch.setattr(bwrap, "is_bwrap_available", lambda: True)
    out = tmp_path / "plan.json"
    assert cli.main(["--plan", "--out", str(out)]) == 2
    text = capsys.readouterr().out
    assert "1 change:" in text and "[Launcher] Start App in its sandbox every time" in text
    saved = json.loads(out.read_text())
    assert saved["version"] == 1 and saved["items"][0]["op"] == "install"

    saved["digest"] = "0" * 64
    out.write_text(json.dumps(saved))
    assert cli.main(["--apply", str(out), "--yes"]) == 1
    assert "changed since that plan was made" in capsys.readouterr().err

    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert cli.main(["--apply"]) == 2  # no terminal to confirm in, no --yes
    assert "add --yes" in capsys.readouterr().err


def test_cli_status(_isolated_policy_layers, tmp_path, monkeypatch, capsys):
    from blocker.backends import firewall, mac

    monkeypatch.setenv("BLOCKER_DB_PATH", str(tmp_path / "h.db"))  # never the real history
    monkeypatch.setattr(cli, "_discover", lambda: ([_app(is_bwrap_overridden=True)], {}))
    monkeypatch.setattr(bwrap, "is_bwrap_available", lambda: True)
    monkeypatch.setattr(firewall, "detect_firewall_backend", lambda: "none")
    monkeypatch.setattr(mac, "detect_mac_support", lambda: mac.MacSupport())
    assert cli.main(["--status"]) == 2  # the wrapped launcher is not in a policy yet
    text = capsys.readouterr().out
    assert "Plan:      1 change (1 launcher)" in text
    assert "AppArmor" not in text.splitlines()[1] and "Health" not in text  # no AppArmor here, so none shown
    assert cli.main(["--status", "--json"]) == 2
    data = json.loads(capsys.readouterr().out)
    assert data["plan"]["changes"] == 1 and data["layers"]["apparmor"] is False


def test_wrapping_a_running_app_says_to_restart_it(_isolated_policy_layers, monkeypatch):
    monkeypatch.setattr(bwrap, "install_desktop_override", lambda app, prof, **k: None)

    class _Queue:
        last_result = None

        def commit_applied_batch(self, paired):
            pass

    item = plan.PlanItem("launcher", "org.example.A", "wrap", "why", op="install")
    running = _app("org.example.A", name="Alpha", running_pids=[(42, "unconfined")])
    res = plan.finish_apply([item], [running], _Queue(), (True, "", [], []))
    assert res.notes == ["Alpha is running outside its new sandbox; quit and start it again to use it."]
    assert plan.finish_apply([item], [_app("org.example.A")], _Queue(), (True, "", [], [])).notes == []


def test_cat_policy_lists_built_in_defaults(_isolated_policy_layers, capsys):
    _policy(_isolated_policy_layers, "org.example.App", "app: org.example.App\npermissions: {camera: allow}\n")
    assert cli.main(["--cat-policy", "org.example.App"]) == 0
    out = capsys.readouterr().out
    assert "camera: allow  # " in out and "org.example.App.yaml" in out
    assert "sandbox: on-demand  # built-in default" in out
    assert "camera: block  # built-in default" not in out


def test_flags_entries_use_aa_install_names(aa_dir, tmp_path, monkeypatch):
    """apparmor.d installs brave as brave.apparmor.d; aa-install still reads `brave` in flags.d."""
    flags = tmp_path / "99-blocker.conf"
    monkeypatch.setattr(apparmor, "AA_INSTALL_FLAGS_FILE", flags)
    monkeypatch.setattr(apparmor, "has_aa_install", lambda: True)
    assert apparmor.flags_key("brave.apparmor.d") == "brave"
    text = apparmor.update_blocker_flags_conf_text("", "brave.apparmor.d", AppArmorMode.ENFORCE)
    assert "\nbrave enforce\n" in text and ".apparmor.d" not in text.split("\n\n", 1)[1]

    # brave.apparmor.d is apparmor.d's own profile; brave belongs to another package and is disabled
    (aa_dir / "brave.apparmor.d").write_text(PROFILE.replace("btop", "brave").replace("{", "flags=(complain) {", 1))
    (aa_dir / "brave").write_text(PROFILE.replace("btop", "brave"))
    (aa_dir / "disable").mkdir()
    (aa_dir / "disable" / "brave").symlink_to(aa_dir / "brave")
    profiles = {f: apparmor.parse_profile_file(aa_dir / f) for f in ("brave", "brave.apparmor.d")}

    flags.write_text(
        apparmor.update_blocker_flags_conf_text("", "x", AppArmorMode.ENFORCE) + "brave.apparmor.d enforce\n"
    )
    items = plan.build_plan([], profiles).items
    assert [i.subject for i in items] == ["99-blocker.conf", "brave.apparmor.d"]
    assert "brave enforce" in items[0].actions[0].new_content
    assert "brave.apparmor.d" not in items[0].actions[0].new_content
    assert items[1].actions[0].target_path == str(aa_dir / "brave.apparmor.d")

    flags.write_text(items[0].actions[0].new_content)  # renamed: only the mode remains to fix
    assert [i.subject for i in plan.build_plan([], profiles).items] == ["brave.apparmor.d"]


def test_status_tells_a_root_only_profile_from_a_broken_one():
    from blocker import status
    from blocker.models import AppArmorProfile

    profiles = {
        "ai.example.app": AppArmorProfile("ai.example.app", "/x", "ai.example.app", "", readable=False),
        "btop": AppArmorProfile("btop", "/y", "btop", "", missing_includes=["abstractions/gone"]),
    }
    report = status.status_report([], profiles, plan.Plan(), bwrap_ok=True, apparmor_ok=True, firewall="none")
    assert report["health"]["unreadable_profiles"] == ["ai.example.app"]
    assert report["health"]["broken_profiles"] == ["btop"]
    text = status.format_status(report)
    assert "only root can read" in text and "ai.example.app" in text


def test_a_system_that_stops_bubblewrap_is_fixed_first(monkeypatch, tmp_path):
    from blocker.backends import userns

    boxed = _app(is_bwrap_overridden=True, policy_sandbox="every-launch")
    assert not [i for i in plan.build_plan([boxed], {}).items if i.subject == "bwrap"]
    item = plan.build_plan([boxed], {}, bwrap_blocked=True).items[0]
    assert item.subject == "bwrap" and [a.kind for a in item.actions] == ["write_file", "reload_apparmor"]
    assert item.actions[0].target_path.endswith("/bwrap-userns-restrict")
    plain = _app(policy_sandbox="off")
    assert plan.build_plan([plain], {}, bwrap_blocked=True).items == []  # nothing here needs a sandbox

    sysctl = tmp_path / "restrict"
    monkeypatch.setattr(userns, "RESTRICTED", sysctl)
    assert not userns.blocked()  # not such a kernel
    monkeypatch.setattr(userns.shutil, "which", lambda name: "/bin/false")
    sysctl.write_text("1\n")
    assert userns.blocked()
    monkeypatch.setattr(userns.shutil, "which", lambda name: "/bin/true")
    assert not userns.blocked()  # it has a profile
    sysctl.write_text("0\n")
    monkeypatch.setattr(userns.shutil, "which", lambda name: "/bin/false")
    assert not userns.blocked()
