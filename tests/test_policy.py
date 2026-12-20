"""The YAML policy layer: loading, layering, presets, conditions, locks and the Bubblewrap bridge."""

from __future__ import annotations

import dataclasses
import textwrap

import pytest

from blocker import cli, policy, policy_render
from blocker.backends import bwrap
from blocker.models import AppArmorManagedOverrides, BwrapExtraBind, BwrapProfile, DesktopApp

FACTS = policy.Facts(
    kernel=frozenset({"apparmor", "landlock"}),
    session="wayland",
    distro=frozenset({"cachyos", "arch"}),
    host="desk",
    groups=frozenset({"wheel", "video"}),
    packages={"obs-studio": True, "steam": False},
)


def _write(directory, name, text):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(textwrap.dedent(text).lstrip())
    return path


@pytest.fixture
def layers(_isolated_policy_layers):
    root = _isolated_policy_layers
    return {"admin": root / "etc" / "policy.d", "user": root / "user" / "policy.d", "presets": root / "etc" / "presets"}


def _resolve(app_id="org.example.App", binary=""):
    return policy.load_store().resolve(app_id, binary, facts=dataclasses.replace(FACTS, packages=dict(FACTS.packages)))


# --- loading and validation -----------------------------------------------------------------------
def test_builtin_presets_are_valid():
    store = policy.load_store()
    assert store.errors == []
    assert {"offline-app", "network-app", "media-viewer", "strict-ephemeral"} <= set(store.presets)


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("app: a.b\npermissions:\n  netwrok: block\n", ":3: unknown permission 'netwrok'"),
        ("app: a.b\npermissions:\n  network: maybe\n", "network must be one of block, internet-only, allow"),
        ("app: a.b\napp: c.d\n", "duplicate key"),
        ("app: a.b\nx: &v 1\ny: *v\n", "aliases"),
        ("app: a.b\nwhen:\n  - if: {kernal: apparmor}\n", "unknown condition 'kernal'"),
        ("- just a list\n", "must be a mapping"),
        ("permissions: {network: block}\n", "say which app"),
        ("blocker: 2\napp: a.b\n", "policy version 1"),
        ("app: a.b\nlocked: [colour]\n", "locked takes permission keys"),
        ("app: a.b\nlauncher: {landlock: maybe}\n", "launcher.landlock must be true or false"),
        ("app: a.b\npermissions:\n  files: {extra: [{path: /x, mode: wx}]}\n", "mode must be ro, rw or tmpfs"),
    ],
)
def test_bad_files_are_reported_with_location(tmp_path, body, message):
    path = tmp_path / "bad.yaml"
    path.write_text(body)
    with pytest.raises(policy.PolicyError) as err:
        policy.parse_file(path)
    assert message in str(err.value)
    assert str(path) in str(err.value)


def test_a_bad_file_is_an_error_not_a_crash(layers):
    _write(layers["admin"], "broken.yaml", "app: [\n")
    _write(layers["user"], "org.example.App.yaml", "app: org.example.App\npermissions: {network: block}\n")
    store = policy.load_store()
    assert any("broken.yaml" in e and "not valid YAML" in e for e in store.errors)
    assert store.resolve("org.example.App").value("network") == "block"


# --- layering, presets, conditions, locks ---------------------------------------------------------
def test_layers_apply_vendor_then_admin_then_user(layers):
    _write(layers["admin"], "00-defaults.yaml", 'app: "*"\npermissions: {camera: block, audio: block}\n')
    _write(layers["admin"], "org.example.App.yaml", "app: org.example.App\npermissions: {audio: allow}\n")
    _write(layers["user"], "org.example.App.yaml", "app: org.example.App\npermissions: {camera: allow}\n")
    res = _resolve()
    assert res.value("audio") == "allow"
    assert res.value("camera") == "allow"
    assert res.settings["camera"].origin.endswith("user/policy.d/org.example.App.yaml")
    assert _resolve("other.app").value("camera") == "block"
    assert _resolve("other.app").explicit is False


def test_match_by_binary(layers):
    _write(layers["admin"], "browsers.yaml", "match: {binaries: [firefox, librewolf]}\npermissions: {usb: block}\n")
    assert _resolve("org.mozilla.firefox", "firefox").value("usb") == "block"
    assert _resolve("org.mozilla.firefox", "chromium").value("usb") is None


def test_extends_presets_and_overrides(layers):
    _write(
        layers["user"],
        "org.example.App.yaml",
        "app: org.example.App\nextends: offline-app\npermissions: {audio: allow}\n",
    )
    res = _resolve()
    assert res.value("network") == "block"
    assert res.value("files.documents") == "rw"
    assert res.value("audio") == "allow"


def test_extends_loop_is_a_warning(layers):
    _write(layers["presets"], "a.yaml", "extends: b\npermissions: {gpu: block}\n")
    _write(layers["presets"], "b.yaml", "extends: a\n")
    _write(layers["user"], "org.example.App.yaml", "app: org.example.App\nextends: a\n")
    res = _resolve()
    assert any("loop (a -> b -> a)" in w for w in res.warnings)
    assert res.files == []


def test_unknown_preset_is_a_warning(layers):
    _write(layers["user"], "org.example.App.yaml", "app: org.example.App\nextends: nope\n")
    assert any("no preset named 'nope'" in w for w in _resolve().warnings)


def test_when_conditions(layers, tmp_path):
    (tmp_path / "addons").mkdir()
    _write(
        layers["user"],
        "org.example.App.yaml",
        f"""
        app: org.example.App
        permissions: {{network: allow, usb: block, camera: block, gpu: block}}
        when:
          - if: {{kernel: apparmor, session: wayland}}
            enforce: auto
          - if: {{exists: "{tmp_path}/addons"}}
            permissions: {{network: internet-only}}
          - if: {{exists: "{tmp_path}/nothing-*"}}
            permissions: {{usb: allow}}
          - if: {{any: [{{package: steam}}, {{package: obs-studio}}]}}
            permissions: {{camera: allow}}
          - if: {{not: {{distro: debian}}}}
            permissions: {{gpu: allow}}
          - if: {{all: [{{group: wheel}}, {{host: "lap*"}}]}}
            sandbox: off
        """,
    )
    res = _resolve()
    assert res.enforce == "auto" and res.enforce_for("network") == ("launcher", "kernel")
    assert res.value("network") == "internet-only"
    assert res.value("usb") == "block"
    assert res.value("camera") == "allow"
    assert res.value("gpu") == "allow"
    assert res.value("sandbox") is None


def test_admin_locks_hold_against_looser_user_values(layers):
    _write(
        layers["admin"],
        "lock.yaml",
        'app: "*"\npermissions: {network: block, files: {keys: hidden}}\nlocked: [network, files.keys]\n',
    )
    _write(
        layers["user"], "org.example.App.yaml", "app: org.example.App\npermissions: {network: allow, camera: allow}\n"
    )
    res = _resolve()
    assert res.value("network") == "block"
    assert res.value("camera") == "allow"
    assert any("network: 'allow' ignored, locked by" in w for w in res.warnings)
    assert policy_render.locked_rows(res) == {"network": res.locked["network"], "keys": res.locked["files.keys"]}


def test_locks_in_user_files_do_not_count(layers):
    _write(
        layers["user"],
        "org.example.App.yaml",
        "app: org.example.App\npermissions: {network: block}\nlocked: [network]\n",
    )
    res = _resolve()
    assert res.locked == {}
    assert any("only count in vendor and admin" in w for w in res.warnings)


def test_stricter_or_equal():
    assert policy.stricter_or_equal("network", "block", "allow")
    assert not policy.stricter_or_equal("network", "allow", "internet-only")
    assert policy.stricter_or_equal("launcher.landlock", True, False)
    assert not policy.stricter_or_equal("launcher.landlock", False, True)
    assert policy.stricter_or_equal("session-bus.talk", ["a.b"], ["a.b", "c.d"])
    assert not policy.stricter_or_equal("sandbox", "off", "every-launch")
    assert not policy.stricter_or_equal("files.private", "allow", "block")
    assert policy.stricter_or_equal("files.private", "block", "hidden")


def test_files_private_legacy_block_lock_cannot_be_bypassed(layers):
    _write(
        layers["admin"],
        "00-lock.yaml",
        "app: org.example.App\npermissions:\n  files: {private: block}\nlocked: [files.private]\n",
    )
    _write(layers["user"], "org.example.App.yaml", "app: org.example.App\npermissions:\n  files: {private: allow}\n")
    res = _resolve()
    assert res.value("files.private") == "hidden"
    assert res.settings["files.private"].origin.endswith("00-lock.yaml")
    assert any("files.private" in w for w in res.warnings)

    _write(
        layers["admin"],
        "00-lock.yaml",
        "app: org.example.App\npermissions:\n  files: {private: hidden}\nlocked: [files.private]\n",
    )
    _write(layers["user"], "org.example.App.yaml", "app: org.example.App\npermissions:\n  files: {private: block}\n")
    res = _resolve()
    assert res.value("files.private") == "hidden" and not res.warnings


# --- writing ----------------------------------------------------------------------------------------
def test_write_keeps_hand_written_keys(layers):
    _write(
        layers["user"],
        "org.example.App.yaml",
        """
        app: org.example.App
        description: mine
        extends: offline-app
        permissions:
          network: {access: block, enforce: [launcher, kernel]}
        when:
          - if: {kernel: apparmor}
            permissions: {usb: block}
        """,
    )
    policy.write_user_policy("org.example.App", {"network": "block", "audio": "allow"}, sandbox="on-demand")
    doc = policy.parse_file(layers["user"] / "org.example.App.yaml").doc
    assert doc["description"] == "mine" and doc["extends"] == "offline-app" and "when" in doc
    assert doc["permissions"]["network"] == {"access": "block", "enforce": ["launcher", "kernel"]}
    assert doc["permissions"]["audio"] == "allow"
    assert doc["sandbox"] == "on-demand"
    assert (layers["user"] / "org.example.App.yaml").stat().st_mode & 0o777 == 0o600


def test_write_replaces_unreadable_file_and_keeps_backup(layers):
    _write(layers["user"], "org.example.App.yaml", "app: [\n")
    policy.write_user_policy("org.example.App", {"network": "block"})
    assert (layers["user"] / "org.example.App.yaml.bak").read_text() == "app: [\n"
    assert _resolve().value("network") == "block"


def test_write_refuses_odd_app_ids():
    with pytest.raises(policy.PolicyError):
        policy.write_user_policy("../../etc/passwd", {})


# --- the Bubblewrap and AppArmor bridge -------------------------------------------------------------
def _odd_profile() -> BwrapProfile:
    return BwrapProfile(
        app_id="org.example.App",
        share_net=True,
        network_isolation="pasta",
        x11=True,
        audio_pipewire=False,
        camera=True,
        home_mode="real_ro",
        xdg_folders={
            "Downloads": "none",
            "Documents": "ro",
            "Pictures": "rw",
            "Music": "none",
            "Videos": "none",
            "Desktop": "none",
        },
        extra_binds=[BwrapExtraBind(host_path="/srv/data", sandbox_path="/data", mode="ro")],
        dbus_talk=["org.freedesktop.Notifications"],
        dbus_own=["org.example.App"],
        clear_env=True,
        seccomp=False,
        unshare_user=True,
        landlock_scope=False,
        new_session=False,
        custom_args=["--hostname", "box"],
    )


@pytest.mark.parametrize("prof", [BwrapProfile(app_id="org.example.App"), _odd_profile()])
def test_bwrap_round_trip(layers, prof):
    policy.write_user_policy(prof.app_id, policy_render.policy_from_bwrap(prof))
    back = policy_render.apply_to_bwrap(_resolve(), BwrapProfile(app_id=prof.app_id, dbus_talk=[]))
    assert back == prof


def test_save_writes_policy_and_hand_edits_win(tmp_path, monkeypatch, layers):
    monkeypatch.setattr(bwrap, "CONFIG_DIR", tmp_path / "bwrap")
    monkeypatch.setattr(bwrap, "USER_APPS_DIR", tmp_path / "apps")
    monkeypatch.setenv("BLOCKER_DB_PATH", str(tmp_path / "h.db"))
    app = DesktopApp(app_id="org.example.App", desktop_filename="org.example.App.desktop", desktop_path="", name="App")
    prof = bwrap.load_bwrap_profile(app)
    prof.share_net = False
    bwrap.save_bwrap_profile(prof, record_history=False)
    user_file = layers["user"] / "org.example.App.yaml"
    doc = policy.parse_file(user_file).doc
    assert doc["permissions"] == {"network": "block"}  # only what differs from the defaults
    assert "sandbox" not in doc and "launcher" not in doc

    text = user_file.read_text().replace("network: block", "network: internet-only")
    user_file.write_text(text)
    policy_render._cache.update(sig=None, store=None)
    loaded = bwrap.load_bwrap_profile(app)
    assert loaded.share_net and loaded.network_isolation == "pasta"

    _write(layers["admin"], "lock.yaml", 'app: "*"\npermissions: {network: block}\nlocked: [network]\n')
    assert bwrap.load_bwrap_profile(app).share_net is False

    bwrap.delete_bwrap_profile("org.example.App")
    assert not user_file.exists()


def test_old_json_profiles_migrate(tmp_path, monkeypatch, layers):
    monkeypatch.setattr(bwrap, "CONFIG_DIR", tmp_path / "bwrap")
    (tmp_path / "bwrap").mkdir()
    (tmp_path / "bwrap" / "org.example.App.json").write_text('{"app_id": "org.example.App", "camera": true}')
    app = DesktopApp(app_id="org.example.App", desktop_filename="org.example.App.desktop", desktop_path="", name="App")
    assert bwrap.load_bwrap_profile(app).camera is True
    assert policy.parse_file(layers["user"] / "org.example.App.yaml").doc["permissions"]["camera"] == "allow"


def test_policy_can_be_switched_off(tmp_path, monkeypatch, layers):
    monkeypatch.setenv("BLOCKER_NO_POLICY", "1")
    _write(layers["admin"], "all.yaml", 'app: "*"\npermissions: {camera: allow}\n')
    app = DesktopApp(app_id="org.example.App", desktop_filename="org.example.App.desktop", desktop_path="", name="App")
    monkeypatch.setattr(bwrap, "CONFIG_DIR", tmp_path / "bwrap")
    assert bwrap.load_bwrap_profile(app).camera is False


def test_policy_only_app_launches_from_its_desktop_entry(tmp_path, monkeypatch, layers):
    from blocker.backends import desktop_apps

    apps = tmp_path / "share" / "applications"
    apps.mkdir(parents=True)
    (apps / "org.example.App.desktop").write_text("[Desktop Entry]\nType=Application\nName=Ex\nExec=/usr/bin/true %U\n")
    monkeypatch.setattr(desktop_apps, "SYSTEM_APPS_DIRS", (apps,))
    monkeypatch.setattr(bwrap, "CONFIG_DIR", tmp_path / "bwrap")
    assert bwrap.load_bwrap_profile_by_id("org.example.App") is None
    _write(layers["admin"], "ex.yaml", "app: org.example.App\npermissions: {network: block}\n")
    prof = bwrap.load_bwrap_profile_by_id("org.example.App")
    assert prof is not None and prof.share_net is False and prof.exec_cmd == "/usr/bin/true %U"


def test_kernel_rules_only_where_asked_and_only_added(layers):
    _write(
        layers["user"],
        "org.example.App.yaml",
        """
        app: org.example.App
        permissions:
          network: {access: block, enforce: [launcher, kernel]}
          camera: block
          files: {documents: {access: hidden, enforce: kernel}, keys: allow}
        """,
    )
    base = AppArmorManagedOverrides(deny_ssh_gpg=True)
    out = policy_render.kernel_overrides(_resolve(), base)
    assert out.deny_network_ipv4 and out.deny_network_ipv6
    assert out.deny_camera is False  # launcher only
    assert out.xdg_access["Documents"] == "deny"
    assert out.deny_ssh_gpg is True  # never removed by a policy


def test_record_kernel_choices(layers):
    policy.write_user_policy("org.example.App", {"network": "block"})
    policy_render.record_kernel_choices(
        "org.example.App", {"network": True, "files.private": True}, {"files.private": "hidden"}
    )
    res = _resolve()
    assert res.enforce_for("network") == ("launcher", "kernel")
    assert res.value("files.private") == "hidden" and res.enforce_for("files.private") == ("launcher", "kernel")
    policy_render.record_kernel_choices("org.example.App", {"network": False})
    assert _resolve().enforce_for("network") == ("launcher",)


# --- CLI ----------------------------------------------------------------------------------------------
def test_cli_check_and_cat(layers, capsys):
    _write(
        layers["admin"],
        "org.example.App.yaml",
        "app: org.example.App\nextends: network-app\npermissions: {usb: block}\n",
    )
    assert cli.main(["--check-policy"]) == 0
    out = capsys.readouterr().out
    assert "ok     " in out and "network-app.yaml" in out
    assert cli.main(["--cat-policy", "org.example.App"]) == 0
    out = capsys.readouterr().out
    assert "network: allow  # " in out and "presets/network-app.yaml" in out
    assert "usb: block  # " in out and "etc/policy.d/org.example.App.yaml" in out

    _write(layers["admin"], "bad.yaml", "app: x.y\npermissions: {nope: 1}\n")
    assert cli.main(["--check-policy"]) == 1
    assert "unknown permission 'nope'" in capsys.readouterr().out


def test_yaml_12_booleans(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text("app: a.b\nsandbox: off\nlauncher: {landlock: true}\n")
    doc = policy.parse_file(path).doc
    assert doc["sandbox"] == "off" and doc["launcher"]["landlock"] is True
    path.write_text("app: a.b\nlauncher: {landlock: yes}\n")
    with pytest.raises(policy.PolicyError, match="true or false"):
        policy.parse_file(path)


def test_policies_travel_in_sync_bundles(tmp_path, monkeypatch, layers):
    from blocker.backends import sync_bundle
    from blocker.backends.history_db import HistoryDB
    from blocker.backends.polkit import ChangeQueue

    monkeypatch.setenv("BLOCKER_DB_PATH", str(tmp_path / "h.db"))
    monkeypatch.setattr(sync_bundle, "BWRAP_CONFIG_DIR", tmp_path / "bwrap")
    original = (
        "# mine\napp: org.example.App\nextends: offline-app\nwhen:\n  - if: {kernel: apparmor}\n    enforce: auto\n"
    )
    _write(layers["user"], "org.example.App.yaml", original)
    _write(layers["user"], "evil.app.yaml", "app: evil.app\nlauncher: {args: [--bind, /, /]}\n")
    cfg = sync_bundle.SyncConfig(
        include_apparmor_local=False, include_apparmor_modes=False, include_apparmor_custom=False, include_ufw=False
    )
    bundle = sync_bundle.collect_local_ruleset(cfg)
    assert set(bundle.policies) == {"org.example.App.yaml", "evil.app.yaml"}
    sync_bundle.sync_bundle_to_folder(bundle, tmp_path / "sync")
    for p in layers["user"].glob("*.yaml"):
        p.unlink()

    back = sync_bundle.load_bundle_from_folder(tmp_path / "sync")
    db = HistoryDB()
    _n, _p, notes = sync_bundle.stage_and_apply_bundle(
        back, ChangeQueue(db=db), db, stage_apparmor=False, stage_ufw=False
    )
    assert (layers["user"] / "org.example.App.yaml").read_text() == original  # comments and when kept
    assert not (layers["user"] / "evil.app.yaml").exists()
    assert any(n.startswith("Skipped policy evil.app.yaml") for n in notes)


def test_bundle_with_a_broken_policy_is_refused(tmp_path):
    from blocker.backends import sync_bundle

    with pytest.raises(ValueError, match="unknown permission"):
        sync_bundle._dict_to_validated_bundle({"policies": {"a.b.yaml": "app: a.b\npermissions: {nope: 1}\n"}})
    with pytest.raises(ValueError, match="names app"):
        sync_bundle._dict_to_validated_bundle({"policies": {"a.b.yaml": "app: c.d\n"}})


# --- the user file records only deviations ------------------------------------------------------------
def _app(app_id="org.example.App"):
    return DesktopApp(app_id=app_id, desktop_filename=f"{app_id}.desktop", desktop_path="", name="App")


@pytest.fixture
def saved_profiles(tmp_path, monkeypatch):
    monkeypatch.setattr(bwrap, "CONFIG_DIR", tmp_path / "bwrap")
    monkeypatch.setattr(bwrap, "USER_APPS_DIR", tmp_path / "apps")
    monkeypatch.setenv("BLOCKER_DB_PATH", str(tmp_path / "h.db"))
    return tmp_path / "bwrap"


def test_later_admin_defaults_reach_apps_the_user_saved(layers, saved_profiles):
    prof = bwrap.load_bwrap_profile(_app())
    prof.camera = True
    bwrap.save_bwrap_profile(prof, record_history=False)
    _write(layers["admin"], "00-defaults.yaml", 'app: "*"\npermissions: {audio: block, camera: block}\n')
    loaded = bwrap.load_bwrap_profile(_app())
    assert loaded.audio_pipewire is False  # the user never chose audio, so the new default applies
    assert loaded.camera is True  # the user's own choice still wins over an unlocked default


def test_saving_on_top_of_a_preset_writes_only_the_difference(layers, saved_profiles):
    _write(layers["user"], "org.example.App.yaml", "app: org.example.App\nextends: offline-app\n")
    prof = bwrap.load_bwrap_profile(_app())
    assert prof.share_net is False and prof.audio_pipewire is False
    prof.audio_pipewire = True
    bwrap.save_bwrap_profile(prof, record_history=False)
    doc = policy.parse_file(layers["user"] / "org.example.App.yaml").doc
    assert doc["extends"] == "offline-app"
    assert doc["permissions"] == {"audio": "allow"}


def test_save_reports_values_a_lock_keeps(layers, saved_profiles):
    _write(layers["admin"], "lock.yaml", 'app: "*"\npermissions: {network: block}\nlocked: [network]\n')
    prof = bwrap.load_bwrap_profile(_app())
    prof.share_net = True
    assert policy_render.sync_user_policy(prof) == ["network"]
    assert bwrap.load_bwrap_profile(_app()).share_net is False


def test_kernel_choice_survives_a_value_equal_to_the_default(layers, saved_profiles):
    prof = bwrap.load_bwrap_profile(_app())
    bwrap.save_bwrap_profile(prof, record_history=False)
    values = policy_render.policy_from_bwrap(prof)
    policy_render.record_kernel_choices("org.example.App", {"camera": True}, values)
    bwrap.save_bwrap_profile(prof, record_history=False)  # e.g. a later save from the Bubblewrap tab
    res = _resolve()
    assert res.value("camera") == "block" and res.enforce_for("camera") == ("launcher", "kernel")


def test_list_entries_from_lower_layers_can_be_removed(layers, saved_profiles, tmp_path):
    _write(
        layers["admin"],
        "data.yaml",
        f'app: "*"\npermissions:\n  files: {{extra: [{{path: "{tmp_path}", mode: ro}}]}}\n',
    )
    prof = bwrap.load_bwrap_profile(_app())
    assert [b.host_path for b in prof.extra_binds] == [str(tmp_path)]
    prof.extra_binds = []
    bwrap.save_bwrap_profile(prof, record_history=False)
    assert bwrap.load_bwrap_profile(_app()).extra_binds == []


def test_unreadable_user_file_falls_back_to_the_saved_profile(layers, saved_profiles):
    prof = bwrap.load_bwrap_profile(_app())
    prof.camera = True
    bwrap.save_bwrap_profile(prof, record_history=False)
    (layers["user"] / "org.example.App.yaml").write_text("app: [\n")
    assert bwrap.load_bwrap_profile(_app()).camera is True
