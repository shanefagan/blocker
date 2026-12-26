"""Renderers: turn a resolved policy into Bubblewrap and AppArmor settings, and back.

Each renderer is a translation table, the way a PipeWire SPA plugin speaks ALSA or V4L2. The
Bubblewrap renderer covers every permission for launches through the sandbox; the AppArmor
renderer covers the ones it can deny in the kernel, and only for keys whose policy asks for it
(`enforce: [launcher, kernel]`), so rules set by hand on the AppArmor tab are never fought over.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

from blocker import policy
from blocker.models import AppArmorManagedOverrides, BwrapExtraBind, BwrapProfile

XDG_FOLDERS = {k: k.capitalize() for k in policy.XDG_KEYS}  # policy key -> Blocker folder name

# ---------------------------------------------------------------------------
# Bubblewrap renderer
# ---------------------------------------------------------------------------
_BOOL_FIELDS: dict[str, tuple[str, Any]] = {  # policy key -> (BwrapProfile field, value that sets it True)
    "display.wayland": ("wayland", "allow"),
    "display.x11": ("x11", "allow"),
    "display.control": ("wayland_control", "allow"),
    "audio": ("audio_pipewire", "allow"),
    "camera": ("camera", "allow"),
    "gpu": ("gpu_dri", "allow"),
    "usb": ("usb_devices", "allow"),
    "system-bus": ("dbus_system", "allow"),
    "files.keys": ("hide_ssh_gpg", "hidden"),
    "files.startup": ("protect_startup", "read-only"),
    "isolation.processes": ("unshare_pid", "hidden"),
    "isolation.groups": ("unshare_user", "drop"),
    "isolation.syscalls": ("seccomp", "block"),
}
_LAUNCHER_FIELDS = {
    "launcher.new-session": "new_session",
    "launcher.die-with-parent": "die_with_parent",
    "launcher.isolate-ipc": "unshare_ipc",
    "launcher.isolate-uts": "unshare_uts",
    "launcher.opt-read-only": "mount_opt_ro",
    "launcher.etc-read-only": "mount_etc_ro",
    "launcher.landlock": "landlock_scope",
}
_HOME = {"sandbox": "sandbox", "empty": "tmpfs", "read-only": "real_ro", "allow": "real_rw"}
_FOLDER = {"hidden": "none", "ro": "ro", "rw": "rw"}


def apply_to_bwrap(res: policy.Resolved, base: BwrapProfile) -> BwrapProfile:
    """`base` with every key the policy sets applied (keys it leaves out keep their base value)."""
    out = dataclasses.replace(
        base, xdg_folders=dict(base.xdg_folders), dbus_talk=list(base.dbus_talk), dbus_own=list(base.dbus_own)
    )
    for key, setting in res.settings.items():
        v = setting.value
        if key in _BOOL_FIELDS:
            name, true_value = _BOOL_FIELDS[key]
            setattr(out, name, v == true_value)
        elif key in _LAUNCHER_FIELDS:
            setattr(out, _LAUNCHER_FIELDS[key], bool(v))
        elif key == "network":
            out.share_net = v != "block"
            if v != "block":
                out.network_isolation = "pasta" if v == "internet-only" else "host"
        elif key == "files.home":
            out.home_mode = _HOME[v]  # type: ignore[assignment]
        elif key.startswith("files.") and key[6:] in XDG_FOLDERS:
            out.xdg_folders[XDG_FOLDERS[key[6:]]] = _FOLDER[v]  # type: ignore[assignment]
        elif key == "files.private":
            out.hide_private, out.hide_others = v != "allow", v == "own"
        elif key == "files.drives":
            out.drives = _FOLDER[v]  # type: ignore[assignment]
        elif key == "files.extra":
            out.extra_binds = [
                BwrapExtraBind(host_path=policy.expand_path(e["path"]), sandbox_path=e.get("to", ""), mode=e["mode"])
                for e in v
            ]
        elif key == "session-bus.mode":
            out.dbus_session = v != "block"
            out.dbus_unfiltered = v == "unfiltered"
        elif key == "session-bus.talk":
            out.dbus_talk = list(v)
        elif key == "session-bus.own":
            out.dbus_own = list(v)
        elif key == "isolation.secrets":
            out.clear_env = v == "clear"
            out.scrub_secrets = v != "keep"
        elif key == "launcher.args":
            out.custom_args = list(v)
    return out


def policy_from_bwrap(bw: BwrapProfile) -> dict[str, Any]:
    """Every policy key the Bubblewrap renderer understands, read back from a profile."""
    flat: dict[str, Any] = {}
    flat["network"] = "block" if not bw.share_net else ("internet-only" if bw.network_isolation == "pasta" else "allow")
    for key, (name, true_value) in _BOOL_FIELDS.items():
        values = policy.ACCESS[key]
        false_value = next(x for x in values if x != true_value)
        flat[key] = true_value if getattr(bw, name) else false_value
    flat["files.home"] = {v: k for k, v in _HOME.items()}[bw.home_mode]
    rev_folder = {v: k for k, v in _FOLDER.items()}
    flat["files.private"] = "own" if bw.hide_others else "hidden" if bw.hide_private else "allow"
    flat["files.drives"] = rev_folder.get(bw.drives, "hidden")
    for key, folder in XDG_FOLDERS.items():
        flat[f"files.{key}"] = rev_folder.get(bw.xdg_folders.get(folder, "none"), "hidden")
    if bw.extra_binds:
        flat["files.extra"] = [
            {"path": b.host_path, "mode": b.mode, **({"to": b.sandbox_path} if b.sandbox_path else {})}
            for b in bw.extra_binds
        ]
    flat["session-bus.mode"] = "block" if not bw.dbus_session else ("unfiltered" if bw.dbus_unfiltered else "filtered")
    flat["session-bus.talk"] = list(bw.dbus_talk)
    if bw.dbus_own:
        flat["session-bus.own"] = list(bw.dbus_own)
    flat["isolation.secrets"] = "clear" if bw.clear_env else ("remove" if bw.scrub_secrets else "keep")
    for key, name in _LAUNCHER_FIELDS.items():
        flat[key] = bool(getattr(bw, name))
    if bw.custom_args:
        flat["launcher.args"] = list(bw.custom_args)
    return flat


# ---------------------------------------------------------------------------
# AppArmor renderer: only Blocker's own deny rules, only where the policy asks for the kernel
# ---------------------------------------------------------------------------
_KERNEL_FIELDS: dict[str, tuple[str, ...]] = {
    "network": ("deny_network_ipv4", "deny_network_ipv6"),
    "display.wayland": ("deny_wayland",),
    "display.x11": ("deny_x11",),
    "audio": ("deny_audio",),
    "camera": ("deny_camera",),
    "usb": ("deny_usb",),
    "files.keys": ("deny_ssh_gpg",),
    "files.private": ("deny_private_files",),
}


def kernel_overrides(res: policy.Resolved, base: AppArmorManagedOverrides) -> AppArmorManagedOverrides:
    """`base` plus the deny rules the policy asks the kernel to hold.

    Only adds rules: removing one is an explicit choice on the Permissions or AppArmor tab, so a
    policy never quietly takes away a deny rule somebody set by hand.
    """
    out = dataclasses.replace(base, xdg_access=dict(base.xdg_access))
    for key, setting in res.settings.items():
        if "kernel" not in res.enforce_for(key) or setting.value not in ("block", "hidden", "own"):
            continue
        if key in _KERNEL_FIELDS:
            for name in _KERNEL_FIELDS[key]:
                setattr(out, name, True)
        elif key.startswith("files.") and key[6:] in XDG_FOLDERS:
            out.xdg_access[XDG_FOLDERS[key[6:]]] = "deny"
    return out


# Permissions-tab rows (blocker.permissions keys) and the policy keys behind them.
ROW_TO_POLICY = {
    "network": "network",
    "wayland": "display.wayland",
    "x11": "display.x11",
    "screen": "display.control",
    "audio": "audio",
    "camera": "camera",
    "gpu": "gpu",
    "usb": "usb",
    "system_bus": "system-bus",
    "home": "files.home",
    "keys": "files.keys",
    "private": "files.private",
    "drives": "files.drives",
    "startup": "files.startup",
    "extra": "files.extra",
    "session_bus": "session-bus.mode",
    "pids": "isolation.processes",
    "groups": "isolation.groups",
    "secrets": "isolation.secrets",
    "syscalls": "isolation.syscalls",
    **{f"xdg:{folder}": f"files.{key}" for key, folder in XDG_FOLDERS.items()},
}


POLICY_TO_ROW = {key: row for row, key in ROW_TO_POLICY.items()}


def locked_rows(res: policy.Resolved) -> dict[str, str]:
    """Permissions-tab row key -> the file and line that locks it."""
    return {row: res.locked[key] for row, key in ROW_TO_POLICY.items() if key in res.locked}


# ---------------------------------------------------------------------------
# Store cache and the bridge every existing save/load path uses
# ---------------------------------------------------------------------------
OFFERED = "offered"
_cache: dict[str, Any] = {"sig": None, "store": None}


def _signature() -> tuple:
    sig = []
    for _layer, bases in policy.layer_dirs():
        for base in bases:
            for sub in ("policy.d", "presets", "apps"):
                d = base / sub
                if d.is_dir():
                    sig += [(str(p), p.stat().st_mtime_ns) for p in sorted(d.glob("*.yaml"))]
    return tuple(sig)


_steady = threading.local()


@contextlib.contextmanager
def steady_store() -> Iterator[None]:
    """Look for changed policy files once, not at every get_store() in this thread: for a scan that
    asks about every app and writes no policy."""
    get_store()
    _steady.on = True
    try:
        yield
    finally:
        _steady.on = False


def get_store() -> policy.PolicyStore:
    """Every policy file, re-read only when one changed (cheap enough to call per launch)."""
    if getattr(_steady, "on", False) and _cache["store"] is not None:
        return _cache["store"]
    sig = _signature()
    if _cache["store"] is None or _cache["sig"] != sig:
        _cache["store"] = policy.load_store()
        _cache["sig"] = sig
    for name, pf in list(_offered.items()):
        _cache["store"].presets.setdefault(name, pf)
    return _cache["store"]


# Recommendations that Blocker made and nobody accepted yet. A file with the same name wins
_offered: dict[str, policy.PolicyFile] = {}


def offer_preset(name: str, doc: dict[str, Any]) -> None:
    text = yaml.safe_dump(doc, sort_keys=False)
    before = _offered.get(name)
    _offered[name] = policy.parse_text(text, Path(f"{name}.yaml"), OFFERED, is_preset=True)
    store = _cache["store"]
    if store is not None and store.presets.get(name) is before:
        store.presets.pop(name, None)  # the older offer


def preset_settings(name: str) -> policy.Resolved:
    """One preset on its own (with what it extends), as a Resolved; KeyError if there is no such preset."""
    store = get_store()
    pf = store.presets[name]
    settings, enforce = store._contribution(pf, policy.host_facts(), (name,))
    return policy.Resolved(app_id="", settings=settings, enforce=enforce or "launcher", files=[str(pf.path)])


def lint_policy_text(name: str, text: str) -> list[tuple[str, str]]:
    """Weak-setting findings for one policy file on its own, as Bubblewrap would run it.

    Raises PolicyError when the text is not a usable policy. A preset it extends that this
    machine lacks is a warning, since the file then applies without it.
    """
    from blocker.backends.bwrap import lint_bwrap_profile

    pf = policy.parse_text(text, Path(name))
    store = get_store()
    findings: list[tuple[str, str]] = []
    try:
        settings, enforce = store._contribution(pf, policy.host_facts(), ())
    except policy.PolicyError as exc:
        findings.append(("warn", str(exc)))
        settings, enforce = {}, None
    app_id = str(pf.doc.get("app") or Path(name).stem)
    res = policy.Resolved(app_id=app_id, settings=settings, enforce=enforce or "launcher")
    return findings + lint_bwrap_profile(apply_to_bwrap(res, BwrapProfile(app_id=app_id)))


def resolve(app_id: str, binary: str = "") -> policy.Resolved:
    return get_store().resolve(app_id, binary)


def has_explicit_policy(app_id: str, binary: str = "") -> bool:
    store = get_store()
    return any(store.applies(pf, app_id, binary) and pf.doc.get("app") != "*" for pf in store.files)


def user_policy_path(app_id: str) -> Path:
    return policy.user_policy_dir() / f"{app_id}.yaml"


def _user_file(app_id: str) -> policy.PolicyFile | None:
    path = user_policy_path(app_id)
    if not path.exists():
        return None
    try:
        return policy.parse_file(path, "user")
    except policy.PolicyError:
        return None


def _launcher_wrapped(bw: BwrapProfile) -> bool:
    from blocker.backends.bwrap import USER_APPS_DIR

    path = USER_APPS_DIR / (bw.desktop_filename or f"{bw.app_id}.desktop")
    try:
        return "X-Blocker-Bwrap=true" in path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def app_defaults(app_id: str, app_name: str = "") -> BwrapProfile:
    """Blocker's built-in sandbox for an app: the floor every policy layer builds on."""
    from blocker.backends.bwrap import default_bwrap_profile
    from blocker.backends.desktop_apps import find_desktop_entry
    from blocker.models import DesktopApp

    entry = find_desktop_entry(app_id) or DesktopApp(
        app_id=app_id, desktop_filename=f"{app_id}.desktop", desktop_path="", name=app_name or app_id
    )
    return default_bwrap_profile(entry)


def _baseline(app_id: str, binary: str, pf: policy.PolicyFile | None) -> tuple[dict[str, Any], str]:
    """Settings and sandbox mode the app gets from everything except the user's own values for it."""
    replace = {str(user_policy_path(app_id)): policy.without_settings(pf) if pf is not None else None}
    res = get_store().resolve(app_id, binary, replace=replace)
    flat = policy_from_bwrap(apply_to_bwrap(res, app_defaults(app_id)))
    return flat, str(res.value("sandbox", "on-demand"))


def sync_user_policy(bw: BwrapProfile, *, sandbox: str | None = None, binary: str = "") -> list[str]:
    """Record a sandbox as the user's policy: only what differs from the layers beneath it.

    Keys equal to what the defaults, presets and admin files already give are left out, so later
    changes to those still reach the app. Returns the keys that still don't take this value on
    this machine (an admin lock, or a `when:` block in the user's own file).
    """
    pf = _user_file(bw.app_id)
    base, base_sandbox = _baseline(bw.app_id, binary, pf)
    wanted = policy_from_bwrap(bw)
    flat = {k: v for k, v in wanted.items() if base.get(k) != v}
    for key in (*policy.LIST_KEYS, *policy.LAUNCHER_LISTS):
        if base.get(key) and key not in wanted:
            flat[key] = []  # the base adds entries this sandbox doesn't have
    if pf is not None:
        for key, (_value, enforce) in policy.flatten_permissions(pf.doc.get("permissions", {}), pf).items():
            if enforce is not None and key in wanted:
                flat.setdefault(key, wanted[key])  # keep the kernel choice attached to its key
    if sandbox is None:
        old = pf.doc.get("sandbox") if pf is not None else None
        sandbox = "every-launch" if _launcher_wrapped(bw) else ("off" if old == "off" else "on-demand")
    policy.write_user_policy(bw.app_id, flat, sandbox=sandbox if sandbox != base_sandbox else None)
    got = policy_from_bwrap(apply_to_bwrap(resolve(bw.app_id, binary), app_defaults(bw.app_id)))
    return sorted(k for k, v in wanted.items() if got.get(k) != v)


def _user_flat(pf: policy.PolicyFile) -> dict[str, Any]:
    flat = {k: v for k, (v, _e) in policy.flatten_permissions(pf.doc.get("permissions", {}), pf).items()}
    flat.update(policy.flatten_launcher(pf.doc.get("launcher", {}), pf))
    return flat


def set_user_enforce(app_id: str, enforce: dict[str, Any]) -> None:
    """Remember which layers should enforce some keys (None clears a key back to the file default)."""
    pf = _user_file(app_id)
    if pf is not None:
        policy.write_user_policy(app_id, _user_flat(pf), enforce=enforce, sandbox=pf.doc.get("sandbox"))


def record_kernel_choices(app_id: str, picks: dict[str, bool], values: dict[str, Any] | None = None) -> None:
    """After the Permissions tab saved: note which keys the user also wants held in the kernel.

    `picks` maps a policy key to True (launcher and kernel) or False (back to the file default);
    `values` holds the sandbox's current values, for keys the file left out as unchanged.
    """
    pf = _user_file(app_id)
    if pf is None or not picks:
        return
    flat = _user_flat(pf)
    enforce: dict[str, Any] = {}
    for key, kernel in picks.items():
        if key in policy.ACCESS:
            enforce[key] = ["launcher", "kernel"] if kernel else None
            if kernel and key not in flat and values and key in values:
                flat[key] = values[key]
    policy.write_user_policy(app_id, flat, enforce=enforce, sandbox=pf.doc.get("sandbox"))


def add_user_inbound(app_id: str, entry: dict[str, Any]) -> None:
    """Add one incoming port to the user's policy for an app (the plan then opens it in the firewall)."""
    pf = _user_file(app_id)
    flat = _user_flat(pf) if pf is not None else {}
    current = list(flat.get("inbound", []))
    norm = policy._check_inbound([entry], "inbound")[0]
    if norm not in current:
        current.append(norm)
    flat["inbound"] = current
    policy.write_user_policy(app_id, flat, sandbox=pf.doc.get("sandbox") if pf is not None else None)


def extend_user_policy(app_id: str, *presets: str, without: tuple[str, ...] = ()) -> None:
    """Build the user's policy for an app on these presets, the last one winning, and no longer on
    those in `without`; values they set themselves still win over all of them."""
    pf = _user_file(app_id)
    flat = _user_flat(pf) if pf is not None else {}
    sandbox = pf.doc.get("sandbox") if pf is not None else None
    policy.write_user_policy(app_id, flat, sandbox=sandbox, extends=presets, not_extends=without)


def set_user_sandbox(app_id: str, sandbox: str) -> None:
    pf = _user_file(app_id)
    if pf is not None:
        policy.write_user_policy(app_id, _user_flat(pf), sandbox=sandbox)


def sync_user_policy_from_json(app_id: str, json_path: Path) -> None:
    """After a raw JSON write (history revert, sync import): make the user policy match it."""
    if not json_path.exists():
        policy.remove_user_policy(app_id)
        return
    data = json.loads(json_path.read_text(encoding="utf-8"))
    from blocker.backends.bwrap import bwrap_profile_from_dict

    bw = bwrap_profile_from_dict(data, app_defaults(app_id))
    sync_user_policy(bw)


def policy_enabled() -> bool:
    """BLOCKER_NO_POLICY=1 falls back to the old JSON-only behaviour (tests, emergencies)."""
    return os.environ.get("BLOCKER_NO_POLICY", "") != "1"
