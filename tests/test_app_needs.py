"""A sandbox made for an app from what its package contains, or brought by its package, and what an update may change."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
import yaml

from blocker import app_needs, cli, policy, policy_render, recommend, review
from blocker.backends import bwrap, package_files, unused_apps
from blocker.models import DesktopApp

ELF = b"\x7fELF" + b"\0" * 60


@pytest.fixture
def pkg(tmp_path):
    """Writes a package's files into a folder of its own, and says what they mean for an app."""
    root = tmp_path / "root"

    def write(files: dict[str, bytes | str]) -> list[str]:
        for path, data in files.items():
            target = root / path.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data.encode() if isinstance(data, str) else data)
        return list(files)

    def look(files: dict[str, bytes | str], **about) -> app_needs.Needs:
        binary = about.pop("binary_path", next(iter(files)))
        about = {"exec_line": Path(binary).name, "binary_name": Path(binary).name, **about}
        app = DesktopApp("tool", "tool.desktop", "", "Tool", binary_path=binary, **about)
        return app_needs.read(app, write(files), "tool", "1", root=str(root))

    return look


def test_a_compiled_program_tells_by_its_libraries_and_functions(pkg):
    needs = pkg({"/usr/bin/tool": ELF + b"libpulse.so.0\0libcurl.so.4\0libgtk-3.so.0\0"})
    assert needs.found["network"] == "libcurl" and needs.found["audio"] == "libpulse" and not needs.against
    assert "camera" not in needs.found and "usb" not in needs.found
    needs = pkg({"/usr/bin/tool": ELF + b"\0getaddrinfo\0"})
    assert needs.found == {"network": "getaddrinfo"}
    # every Rust program has that function; its crates say more
    rust = ELF + b"\0getaddrinfo\0RUST_BACKTRACE\0"
    assert "network" not in pkg({"/usr/bin/tool": rust}).found
    crate = rust + b"/home/ci/.cargo/registry/src/index.crates.io-6f17d22bba15001f/reqwest-0.12.5/src/lib.rs"
    assert pkg({"/usr/bin/tool": crate}).found["network"] == "reqwest"


def test_what_isnt_there_isnt_claimed(pkg):
    """Names that only look like one, and libraries of the package that the program doesn't use."""
    needs = pkg(
        {"/usr/bin/tool": ELF + b"mylibcurl.so.4\0libcurlew.so.1\0", "/usr/lib/libother.so.1": ELF + b"libpulse.so.0\0"}
    )
    assert needs.found == {} and not needs.against
    used = {"/usr/bin/tool": ELF + b"libother.so.1\0", "/usr/lib/libother.so.1": ELF + b"libpulse.so.0\0"}
    assert pkg(used).found["audio"] == "libpulse"
    plugin = {"/usr/bin/tool": ELF, "/usr/lib/tool-plugins/net.so": ELF + b"libcurl.so.4\0systemctl\0"}
    needs = pkg(plugin)
    assert needs.found["network"] == "libcurl" and not needs.against  # a plug-in's extras don't decide about the app


def test_a_python_program_is_followed_through_its_own_modules(pkg):
    lib = "/usr/lib/python3.14/site-packages/tool"
    files = {
        "/usr/bin/tool": "#!/usr/bin/python3\nfrom tool.app import main\nmain()\n",
        f"{lib}/__init__.py": "",
        f"{lib}/app.py": "from . import sound\nfrom .deep.down import x\n",
        f"{lib}/sound.py": "from PySide6 import QtMultimedia\n",
        f"{lib}/deep/__init__.py": "",
        f"{lib}/deep/down.py": "from ..helper import y\n",
        f"{lib}/helper.py": "import json\nNAME = 'org.freedesktop.secrets'\n",
        f"{lib}/service.py": "import requests\nCMD = ['systemctl', '--user']\n",  # another program's part
        f"{lib}/broken.py": "def (",
    }
    needs = pkg(files)
    assert needs.found["audio"] == "PySide6.QtMultimedia" and needs.has("wayland") and needs.has("passwords")
    assert not needs.has("network") and not needs.against
    files["/usr/bin/toold"] = "#!/usr/bin/python3\nfrom tool.service import main\n"
    needs = pkg(files, binary_path="/usr/bin/toold")
    assert needs.found["network"] == "requests" and needs.against == app_needs._AGAINST["services"]


def test_a_start_script_leads_to_the_program(pkg):
    files = {
        "/usr/bin/tool": '#!/bin/sh\nexec "/opt/tool/tool-bin" "$@"\n',
        "/opt/tool/tool-bin": ELF + b"libasound.so.2\0",
    }
    assert pkg(files).found == {"audio": "libasound"}
    assert pkg({"/usr/bin/tool": "#!/bin/sh\nexec electron38 /usr/lib/tool/app.asar\n"}).against


@pytest.mark.parametrize(
    ("files", "about"),
    [
        ({"/usr/bin/tool": ELF, "/opt/tool/chrome-sandbox": ELF}, {}),  # its own sandbox can't start in this one
        ({"/usr/bin/tool": ELF + b"libQt6WebEngineCore.so.6\0"}, {}),
        ({"/usr/bin/tool": ELF}, {"categories": ["System", "TerminalEmulator"]}),
        ({"/usr/bin/tool": ELF + b"\0pkexec\0"}, {}),
        ({"/usr/bin/tool": ELF + b"libpcap.so.1\0"}, {}),
        ({"/usr/bin/tool": "#!/usr/bin/gjs\n"}, {}),  # it can't read these
        ({"/usr/bin/tool": ELF, "/usr/share/tool/tool.jar": b"PK"}, {}),
        ({"/usr/share/doc/tool": ""}, {"binary_path": "/usr/bin/gone"}),
    ],
)
def test_no_sandbox_is_better_than_a_wrong_one(pkg, files, about):
    assert pkg(files, **about).against


def test_files_and_x11(pkg):
    opens = {"mime_types": ["image/png", "x-scheme-handler/tool"], "exec_line": "tool %F"}
    needs = pkg({"/usr/bin/tool": ELF + b"libX11.so.6\0"}, **opens)
    assert needs.opens_files and needs.folders == ("pictures",)
    app = DesktopApp("tool", "tool.desktop", "", "Tool", binary_name="tool")
    perms = app_needs.policy_of(app, needs)["permissions"]
    assert perms["display"] == {"x11": "allow"} and perms["files"]["home"] == "allow"
    links = {"mime_types": ["x-scheme-handler/tool"], "exec_line": "tool %u"}
    needs = pkg({"/usr/bin/tool": ELF + b"libX11.so.6\0libgtk-4.so.1\0"}, **links)
    assert not needs.opens_files and "display" not in app_needs.policy_of(app, needs)["permissions"]
    needs = pkg({"/usr/bin/tool": ELF + b"libgtk-3.so.0\0"}, exec_line="env GDK_BACKEND=x11 tool")
    assert app_needs.policy_of(app, needs)["permissions"]["display"] == {"x11": "allow"}


# --- the recommendation, and what an update may do to it ------------------------------------------------
@pytest.fixture
def installed(monkeypatch, tmp_path):
    """An app in a package that a test can update."""
    program = tmp_path / "bin/tool"
    program.parent.mkdir()
    app = DesktopApp(
        "org.example.Tool", "org.example.Tool.desktop", "", "Tool", exec_line=str(program), binary_path=str(program),
        binary_name="tool",
    )  # fmt: skip

    def update(version: str, content: bytes) -> DesktopApp:
        program.write_bytes(ELF + content)
        pkg = package_files.Package("tool", version, (str(program),))
        monkeypatch.setattr(package_files, "package_of", lambda a: pkg if a.app_id == app.app_id else None)
        meta = {app.app_id: unused_apps.PackageMeta("tool", "pacman", version=version)}
        monkeypatch.setattr(unused_apps, "lookup_packages_for_apps", lambda apps: meta)
        return app

    monkeypatch.setattr(recommend, "PACKAGED", tmp_path / "share/blocker/apps")
    layers = [("vendor", [policy.DATA_DIR, tmp_path / "share/blocker"]), ("user", [policy.user_apps_dir().parent])]
    monkeypatch.setattr(policy, "layer_dirs", lambda: layers)
    policy_render._cache.update(sig=None, store=None)
    return update


def test_one_is_made_only_when_asked_and_counts_only_when_used(installed):
    app = installed("1.0", b"libpulse.so.0\0libsecret\0org.freedesktop.secrets\0")
    assert recommend.for_app(app) is None
    rec = recommend.for_app(app, make=True)
    assert rec.source == "made" and not rec.in_use and rec.needs.found["audio"] == "libpulse"
    assert recommend.for_app(app) == rec  # from now on it is there, like any other
    assert policy_render.resolve(app.app_id, "tool").settings == {} and not policy.user_apps_dir().exists()

    res = policy_render.preset_settings(rec.preset)
    assert res.value("network") == "block" and res.value("audio") == "allow" and res.value("camera") == "block"
    assert res.value("files.private") == "own" and res.value("files.keys") == "hidden"
    assert res.value("session-bus.mode") == "filtered" and res.value("system-bus") == "block"
    assert "org.freedesktop.secrets" not in res.value("session-bus.talk")

    recommend.use(app, rec)
    assert recommend.for_app(app).in_use
    prof = bwrap.load_bwrap_profile(app)
    assert not prof.share_net and prof.audio_pipewire and not prof.camera
    policy_render._offered.clear()  # the next start of Blocker
    policy_render._cache.update(sig=None, store=None)
    assert bwrap.load_bwrap_profile(app) == prof and recommend.for_app(app).source == "made"


def test_an_update_gets_no_more_by_itself(installed):
    app = installed("1.0", b"libpulse.so.0\0")
    recommend.use(app, recommend.for_app(app, make=True))
    assert recommend.news(app) is None
    installed("1.1", b"libpulse.so.0\0")
    assert recommend.news(app) is None  # it wants the same
    installed("1.2", b"")
    assert recommend.news(app) is None  # it wants less

    installed("2.0", b"libcurl.so.4\0libv4l2.so.0\0libpulse.so.0\0")
    new = recommend.news(app)
    assert new.more == {"network": "allow", "camera": "allow"} and new.reasons["network"] == "libcurl"
    assert not bwrap.load_bwrap_profile(app).share_net  # nothing changed so far
    recommend.accept_news(app, new, ["network"])
    prof = bwrap.load_bwrap_profile(app)
    assert prof.share_net and not prof.camera and prof.audio_pipewire
    assert recommend.news(app) is None  # what was left out isn't asked again for this version

    installed("3.0", b"libcurl.so.4\0libv4l2.so.0\0")
    assert set(recommend.news(app).more) == {"camera"}
    installed("3.1", b"libQt6WebEngineCore.so.6\0libcurl.so.4\0libv4l2.so.0\0")
    assert recommend.news(app) is None  # it can't say


def test_what_you_set_yourself_is_no_news(installed):
    app = installed("1.0", b"")
    recommend.use(app, recommend.for_app(app, make=True))
    prof = bwrap.load_bwrap_profile(app)
    prof.share_net, prof.audio_pipewire = True, True
    bwrap.save_bwrap_profile(prof)
    installed("2.0", b"libcurl.so.4\0libpulse.so.0\0")
    assert recommend.news(app) is None


def test_one_from_the_maintainer_is_copied(installed):
    app = installed("1.0", b"libcurl.so.4\0")
    recommend.PACKAGED.mkdir(parents=True)
    shipped = recommend.PACKAGED / "org.example.Tool.yaml"

    def ship(perms: str) -> None:
        shipped.write_text(f"blocker: 1\nfor: [org.example.Tool]\nextends: recommended-base\npermissions: {perms}\n")
        policy_render._cache.update(sig=None, store=None)

    ship("{audio: allow}")
    rec = recommend.for_app(app)
    assert rec.source == "package"  # its word counts more than what Blocker would find
    recommend.use(app, rec)
    copy = yaml.safe_load((policy.user_apps_dir() / shipped.name).read_text())
    assert copy["made-from"] == {"package": "tool", "version": "1.0", "by": "maintainer"}

    installed("1.1", b"")
    ship("{audio: allow, network: allow, session-bus: {own: [org.example.Tool.*]}}")
    assert not bwrap.load_bwrap_profile(app).share_net  # it can't widen its own sandbox
    assert recommend.for_app(app).source == "package" and recommend.for_app(app).in_use
    new = recommend.news(app)
    assert new.by == "maintainer" and new.more["network"] == "allow"
    recommend.accept_news(app, new, list(new.more))
    prof = bwrap.load_bwrap_profile(app)
    assert prof.share_net and "org.example.Tool.*" in prof.dbus_own
    shipped.unlink()
    installed("1.2", b"")
    assert recommend.news(app) is None and bwrap.load_bwrap_profile(app).share_net


def test_it_travels_with_your_rules(installed, tmp_path):
    from blocker.backends import sync_bundle
    from blocker.backends.history_db import HistoryDB
    from blocker.backends.polkit import ChangeQueue

    app = installed("1.0", b"libcurl.so.4\0")
    recommend.use(app, recommend.for_app(app, make=True))
    sync_bundle.sync_bundle_to_folder(sync_bundle.collect_local_ruleset(), tmp_path / "shared")
    for folder in (policy.user_apps_dir(), policy.user_policy_dir()):
        for path in folder.glob("*.yaml"):
            path.unlink()
    bwrap.profile_path_for(app.app_id).unlink()
    policy_render._offered.clear()  # another computer, where nothing was accepted
    db = HistoryDB(tmp_path / "h.db")
    bundle = sync_bundle.load_bundle_from_folder(tmp_path / "shared")
    sync_bundle.stage_and_apply_bundle(bundle, ChangeQueue(db), db)
    assert bwrap.load_bwrap_profile(app).share_net and recommend.for_app(app).in_use
    assert policy_render.resolve(app.app_id, "tool").warnings == []


def test_a_package_cant_recommend_a_way_out(installed):
    app = installed("1.0", b"")
    recommend.PACKAGED.mkdir(parents=True)
    for perms in ("{session-bus: {mode: unfiltered}}", "{files: {home: allow, startup: allow}}"):
        text = f"blocker: 1\nfor: [org.example.Tool]\nextends: recommended-base\npermissions: {perms}\n"
        (recommend.PACKAGED / "org.example.Tool.yaml").write_text(text)
        policy_render._cache.update(sig=None, store=None)
        assert recommend.for_app(app) is None, perms


# --- where you meet it ---------------------------------------------------------------------------------
def _facts(app: DesktopApp) -> review.Facts:
    report = unused_apps.UnusedReport([], watched_since=1.0, sources_used=[])
    return review.Facts([app], {}, {app.app_id: "None"}, {}, report)


def test_review_offers_one_for_what_tagalong_brought(installed, monkeypatch):
    app = installed("1.0", b"libpulse.so.0\0org.freedesktop.secrets\0")
    assert not [c for c in review.cards(_facts(app)) if c.kind == "sandbox"]
    monkeypatch.setattr(package_files, "from_tagalong", lambda: {"tool": "jo/tool"})
    card = next(c for c in review.cards(_facts(app)) if c.kind == "sandbox")
    text = " ".join(card.why)
    assert "without starting it" in text and "sound (libpulse)" in text and "keyring" in text
    assert "If a new version wants more, you are asked." in text
    installed("1.1", b"libpcap.so.1\0")  # a sandbox would break it
    policy_render._offered.clear()
    policy_render._cache.update(sig=None, store=None)
    assert not [c for c in review.cards(_facts(app)) if c.kind == "sandbox"]


def test_review_asks_what_a_new_version_may_have(installed, tmp_path):
    from blocker.backends.history_db import HistoryDB

    app = installed("1.0", b"")
    recommend.use(app, recommend.for_app(app, make=True))
    app.has_saved_bwrap = True
    installed("2.0", b"libcurl.so.4\0libpulse.so.0\0")
    card = next(c for c in review.cards(_facts(app)) if c.kind == "news")
    assert card.title == "Tool 2.0 wants more than before" and not card.ready and not card.needs_password
    assert [(i.title, i.detail) for i in card.items] == [
        ("Audio playback and microphone", "libpulse"), ("Network access", "libcurl"),
    ]  # fmt: skip
    card.items[1].on = True
    assert card.ready and card.summary == "Let Tool have Network access"
    db = HistoryDB(tmp_path / "h.db")
    review._do(card, _facts(app), db)
    prof = bwrap.load_bwrap_profile(app)
    assert prof.share_net and not prof.audio_pipewire
    assert db.list_changes(limit=1)[0].title == "Let Tool have Network access"
    assert not [c for c in review.cards(_facts(app)) if c.kind == "news"]


def test_the_card_shows_in_the_window(installed, monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from blocker.backends.history_db import HistoryDB
    from blocker.backends.polkit import ChangeQueue
    from blocker.ui import review_page

    _qt = widgets.QApplication.instance() or widgets.QApplication([])
    monkeypatch.setattr(package_files, "from_tagalong", lambda: {"tool": "jo/tool"})
    app = installed("1.0", b"")
    page = review_page.ReviewPage(ChangeQueue(HistoryDB()))

    def show(key: str) -> review.Card:
        page._facts = _facts(app)
        page._all, page._wanted = review.cards(page._facts), key
        page._show_wanted()
        return page.view.card

    assert show(f"sandbox:{app.app_id}").data[1].source == "made"
    recommend.use(app, recommend.for_app(app, make=True))
    app.has_saved_bwrap = True
    installed("2.0", b"libcurl.so.4\0libpulse.so.0\0")
    card = show(f"news:{app.app_id}:2.0")
    assert not page.accept_btn.isEnabled()  # nothing is ticked beforehand
    card.items[0].on = True
    page._update_card()
    assert page.accept_btn.isEnabled() and page.accept_btn.text() == "Allow 1 (A)"
    page.deleteLater()


def test_on_the_command_line(installed, monkeypatch, capsys):
    app = installed("1.0", b"libpulse.so.0\0")
    monkeypatch.setattr(cli, "_discover", lambda: ([app], {}))
    assert cli.main(["recommend"]) == 0 and "No recommendations" in capsys.readouterr().out  # (that would take long)
    assert cli.main(["recommend", app.app_id]) == 0
    out = capsys.readouterr().out
    assert "sound (libpulse)" in out and "It doesn't get:" in out and f"blockerctl recommend {app.app_id} --use" in out
    assert cli.main(["recommend", app.app_id, "--json"]) == 0
    said = json.loads(capsys.readouterr().out)[0]
    assert (said["source"], said["package"], said["permissions"]["network"]) == ("made", "tool", "block")
    assert cli.main(["recommend", app.app_id, "--draft"]) == 0
    text = capsys.readouterr().out
    assert policy.parse_text(text, Path("x.yaml"), is_preset=True).doc["for"] == ["org.example.Tool", "tool"]
    assert cli.main(["recommend", app.app_id, "--use"]) == 0 and recommend.for_app(app).in_use

    installed("2.0", b"libpulse.so.0\0libcurl.so.4\0")
    capsys.readouterr()
    assert cli.main(["recommend", app.app_id, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["wants"] == {"network": "allow"}
    assert cli.main(["recommend", app.app_id]) == 0 and "network: allow (libcurl)" in capsys.readouterr().out
    assert not bwrap.load_bwrap_profile(app).share_net
    assert cli.main(["recommend", app.app_id, "--use"]) == 0 and bwrap.load_bwrap_profile(app).share_net
    assert recommend.news(app) is None

    installed("1.0", b"\0pkexec\0")
    monkeypatch.setattr(recommend, "for_app", lambda *a, **k: None)
    monkeypatch.setattr(recommend, "needs", lambda a: app_needs.Needs(against=app_needs._AGAINST["services"]))
    capsys.readouterr()
    assert cli.main(["recommend", app.app_id]) == 1 and "as root" in capsys.readouterr().out


# --- packages ------------------------------------------------------------------------------------------
def test_an_apps_plugins_are_often_packages_of_their_own(monkeypatch, tmp_path):
    for name, base in (("vlc", "vlc"), ("vlc-plugins", "vlc"), ("kate", "kate")):
        (tmp_path / f"{name}-1-1").mkdir()
        (tmp_path / f"{name}-1-1/desc").write_text(f"%NAME%\n{name}\n\n%VERSION%\n1-1\n\n%BASE%\n{base}\n")
    monkeypatch.setattr(package_files, "PACMAN_DB", tmp_path)
    monkeypatch.setattr(package_files.shutil, "which", lambda t: "/usr/bin/pacman" if t == "pacman" else None)
    monkeypatch.setattr(
        package_files, "_run", lambda *argv: "\n".join(f"/usr/lib/{n}/x\n/usr/lib/{n}/" for n in argv[2:])
    )
    monkeypatch.setattr(
        unused_apps, "lookup_packages_for_apps",
        lambda apps: {"vlc": unused_apps.PackageMeta("vlc", "pacman", version="1-1")},
    )  # fmt: skip
    got = package_files.package_of(DesktopApp("vlc", "vlc.desktop", "", "VLC"))
    assert got == package_files.Package("vlc", "1-1", ("/usr/lib/vlc/x", "/usr/lib/vlc-plugins/x"))
    assert package_files.package_of(DesktopApp("other", "other.desktop", "", "Other")) is None


def test_what_tagalong_follows(tmp_path):
    path = tmp_path / "repos.toml"
    assert package_files.from_tagalong(path) == {}
    path.write_text('[[repo]]\nrepo = "jo/tool"\nid = 5\npackages = ["tool", "tool-data"]\nproof = "build"\n')
    assert package_files.from_tagalong(path) == {"tool": "jo/tool", "tool-data": "jo/tool"}
    for rubbish in ("[", "repo = 5", "[[repo]]\npackages = 7", "[[repo]]"):
        path.write_text(rubbish)
        assert package_files.from_tagalong(path) == {}
