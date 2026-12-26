"""Personal ruleset backup, restore, and cloud-drive sync folder engine (Bubblewrap, AppArmor, UFW)."""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import platform
import time
from dataclasses import dataclass, field
from pathlib import Path

from blocker import __version__, policy, policy_render
from blocker.backends.apparmor import (
    AA_INSTALL_FLAGS_FILE,
    APPARMOR_DIR,
    LOCAL_DIR,
    load_all_profiles,
)
from blocker.backends.bwrap import CONFIG_DIR as BWRAP_CONFIG_DIR
from blocker.backends.bwrap import USER_APPS_DIR, profile_path_for
from blocker.backends.history_db import HistoryDB
from blocker.backends.polkit import ChangeQueue
from blocker.backends.ufw import build_ufw_add_argv, load_ufw_state
from blocker.i18n import count
from blocker.models import PrivilegedAction, ProfileOrigin


def bwrap_lint_for_json(parsed: dict) -> list[tuple[str, str]]:
    """Lint a bundled Bubblewrap profile JSON the same way the UI lints a saved one."""
    from blocker.backends.bwrap import bwrap_profile_from_dict, lint_bwrap_profile
    from blocker.models import BwrapProfile

    base = BwrapProfile(app_id=str(parsed.get("app_id", "")))
    return lint_bwrap_profile(bwrap_profile_from_dict(parsed, base))


SYNC_CONFIG_PATH = Path.home() / ".config" / "blocker" / "sync.json"
BUNDLE_SCHEMA_VERSION = 1


@dataclass
class SyncConfig:
    """User preferences for syncing personal security rules to a cloud drive or git folder."""

    sync_folder: str = ""
    last_sync_at: float = 0.0
    include_bwrap: bool = True
    include_apparmor_local: bool = True
    include_apparmor_modes: bool = True
    include_apparmor_custom: bool = True
    include_ufw: bool = True


@dataclass
class RulesetBundle:
    """Portable snapshot of a user's personal Blocker rules across bwrap, AppArmor, and UFW."""

    schema_version: int = BUNDLE_SCHEMA_VERSION
    blocker_version: str = __version__
    exported_at: float = 0.0
    hostname: str = ""
    bwrap_profiles: dict[str, str] = field(default_factory=dict)  # <safe_id>.json -> raw json
    policies: dict[str, str] = field(default_factory=dict)  # <app>.yaml under policy.d -> text
    recommendations: dict[str, str] = field(default_factory=dict)  # <name>.yaml that those policies build on -> text
    desktop_overrides: list[str] = field(default_factory=list)  # <app>.desktop filenames
    apparmor_flags_conf: str = ""  # /etc/apparmor/flags.d/99-blocker.conf
    apparmor_local: dict[str, str] = field(default_factory=dict)  # filename under local/ -> text
    apparmor_custom: dict[str, str] = field(default_factory=dict)  # custom /etc/apparmor.d/<name> -> text
    ufw_rules: list[dict] = field(default_factory=list)

    def summary_counts(self) -> str:
        return (
            f"{count(len(self.bwrap_profiles), 'Bubblewrap profile')}, "
            f"{count(len(self.policies), 'policy file')}, "
            f"{count(len(self.apparmor_local), 'AppArmor local override')}, "
            f"{count(len(self.apparmor_custom), 'custom AppArmor profile')}, "
            f"{count(len(self.ufw_rules), 'UFW rule')}"
        )


def _is_safe_single_name(name: str) -> bool:
    return bool(name) and "/" not in name and "\\" not in name and "\x00" not in name and name not in (".", "..")


def load_sync_config(path: Path | None = None) -> SyncConfig:
    path = path or SYNC_CONFIG_PATH
    if not path.is_file():
        return SyncConfig()
    with contextlib.suppress(OSError, json.JSONDecodeError, TypeError):
        raw = json.loads(path.read_text(encoding="utf-8"))
        return SyncConfig(
            sync_folder=str(raw.get("sync_folder", "")),
            last_sync_at=float(raw.get("last_sync_at", 0.0)),
            include_bwrap=bool(raw.get("include_bwrap", True)),
            include_apparmor_local=bool(raw.get("include_apparmor_local", True)),
            include_apparmor_modes=bool(raw.get("include_apparmor_modes", True)),
            include_apparmor_custom=bool(raw.get("include_apparmor_custom", True)),
            include_ufw=bool(raw.get("include_ufw", True)),
        )
    return SyncConfig()


def save_sync_config(cfg: SyncConfig, path: Path | None = None) -> None:
    path = path or SYNC_CONFIG_PATH
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(dataclasses.asdict(cfg), indent=2) + "\n", encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)


def collect_local_ruleset(cfg: SyncConfig | None = None) -> RulesetBundle:
    """Gather all personal security rules from the local machine without root."""
    cfg = cfg or SyncConfig()
    bundle = RulesetBundle(
        schema_version=BUNDLE_SCHEMA_VERSION,
        blocker_version=__version__,
        exported_at=time.time(),
        hostname=platform.node() or "linux-host",
    )

    if cfg.include_bwrap:
        if BWRAP_CONFIG_DIR.is_dir():
            for p in sorted(BWRAP_CONFIG_DIR.glob("*.json")):
                with contextlib.suppress(OSError):
                    bundle.bwrap_profiles[p.name] = p.read_text(encoding="utf-8")
        for folder, into in (
            (policy.user_policy_dir(), bundle.policies),
            (policy.user_apps_dir(), bundle.recommendations),
        ):
            for p in sorted(folder.glob("*.yaml")) if folder.is_dir() else []:
                with contextlib.suppress(OSError):
                    into[p.name] = p.read_text(encoding="utf-8")
        if USER_APPS_DIR.is_dir():
            for dp in sorted(USER_APPS_DIR.glob("*.desktop")):
                with contextlib.suppress(OSError):
                    txt = dp.read_text(encoding="utf-8", errors="replace")
                    if "X-Blocker-Bwrap=true" in txt:
                        bundle.desktop_overrides.append(dp.name)

    if cfg.include_apparmor_modes and AA_INSTALL_FLAGS_FILE.is_file():
        with contextlib.suppress(OSError):
            bundle.apparmor_flags_conf = AA_INSTALL_FLAGS_FILE.read_text(encoding="utf-8", errors="replace")

    if cfg.include_apparmor_local and LOCAL_DIR.is_dir():
        with contextlib.suppress(OSError):
            for lp in sorted(LOCAL_DIR.iterdir(), key=lambda x: x.name.lower()):
                if not lp.is_file() or lp.name == "README" or lp.name.startswith("."):
                    continue
                txt = lp.read_text(encoding="utf-8", errors="replace")
                # Skip boilerplate comment-only files shipped by packages
                non_comment = [ln for ln in txt.splitlines() if ln.strip() and not ln.strip().startswith("#")]
                if non_comment:
                    bundle.apparmor_local[lp.name] = txt

    if cfg.include_apparmor_custom:
        for prof in load_all_profiles():
            if (
                prof.origin in (ProfileOrigin.BLOCKER, ProfileOrigin.CUSTOM)
                and not prof.is_repo_owned
                and prof.filename != "blocker"
                and prof.raw_content.strip()
            ):
                bundle.apparmor_custom[prof.filename] = prof.raw_content

    if cfg.include_ufw:
        ufw_st = load_ufw_state()
        seen_specs: set[tuple] = set()
        for r in ufw_st.rules:
            # Deduplicate IPv6 mirrors of generic 'any' rules so 'ufw allow ...' recreates both cleanly
            if r.ipv6 and r.src_addr in ("any", "::/0") and r.dst_addr in ("any", "::/0"):
                v4_key = (r.action, r.direction, r.protocol, r.dst_port, "0.0.0.0/0", r.interface, r.app_name)
                if v4_key in seen_specs:
                    continue
            seen_specs.add((r.action, r.direction, r.protocol, r.dst_port, r.src_addr, r.interface, r.app_name))
            bundle.ufw_rules.append(
                {
                    "action": r.action,
                    "direction": r.direction,
                    "protocol": r.protocol,
                    "dst_port": r.dst_port,
                    "src_addr": r.src_addr,
                    "dst_addr": r.dst_addr,
                    "interface": r.interface,
                    "app_name": r.app_name,
                    "comment": r.comment,
                }
            )

    return bundle


def export_bundle_to_file(bundle: RulesetBundle, target_file: Path) -> None:
    """Write a single-file `.blocker-bundle.json` backup."""
    target_file.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(dataclasses.asdict(bundle), indent=2) + "\n"
    tmp = target_file.with_name(f".{target_file.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(raw)
    tmp.replace(target_file)


def load_bundle_from_file(source_file: Path) -> RulesetBundle:
    """Parse and validate a `.blocker-bundle.json` file."""
    data = json.loads(source_file.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Invalid Blocker bundle JSON structure")
    return _dict_to_validated_bundle(data)


def sync_bundle_to_folder(bundle: RulesetBundle, sync_dir: Path) -> None:
    """Write clean, diffable per-layer files to a Cloud Drive / Syncthing / Git folder."""
    sync_dir.mkdir(parents=True, exist_ok=True)
    bwrap_dir = sync_dir / "bwrap"
    policy_dir = sync_dir / "policy.d"
    apps_dir = sync_dir / "apps"
    aa_local_dir = sync_dir / "apparmor" / "local"
    aa_custom_dir = sync_dir / "apparmor" / "custom"
    aa_flags_dir = sync_dir / "apparmor" / "flags.d"
    ufw_dir = sync_dir / "ufw"

    for d in (bwrap_dir, policy_dir, apps_dir, aa_local_dir, aa_custom_dir, aa_flags_dir, ufw_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Write manifest
    manifest = {
        "schema_version": bundle.schema_version,
        "blocker_version": bundle.blocker_version,
        "exported_at": bundle.exported_at,
        "hostname": bundle.hostname,
        "desktop_overrides": bundle.desktop_overrides,
    }
    (sync_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    # Sync bwrap JSON files (prune removed ones in sync_dir/bwrap)
    existing_bw = {p.name for p in bwrap_dir.glob("*.json")}
    for name, content in bundle.bwrap_profiles.items():
        if _is_safe_single_name(name) and name.endswith(".json"):
            (bwrap_dir / name).write_text(content, encoding="utf-8")
            existing_bw.discard(name)
    for stale in existing_bw:
        (bwrap_dir / stale).unlink(missing_ok=True)

    for folder, texts in ((policy_dir, bundle.policies), (apps_dir, bundle.recommendations)):
        stale_files = {p.name for p in folder.glob("*.yaml")}
        for name, content in texts.items():
            if _is_safe_single_name(name) and name.endswith(".yaml"):
                (folder / name).write_text(content, encoding="utf-8")
                stale_files.discard(name)
        for stale in stale_files:
            (folder / stale).unlink(missing_ok=True)

    # Sync AppArmor flags.d
    flags_file = aa_flags_dir / "99-blocker.conf"
    if bundle.apparmor_flags_conf.strip():
        flags_file.write_text(bundle.apparmor_flags_conf, encoding="utf-8")
    elif flags_file.exists():
        flags_file.unlink()

    # Sync AppArmor local overrides
    existing_loc = {p.name for p in aa_local_dir.iterdir() if p.is_file()}
    for name, content in bundle.apparmor_local.items():
        if _is_safe_single_name(name):
            (aa_local_dir / name).write_text(content, encoding="utf-8")
            existing_loc.discard(name)
    for stale in existing_loc:
        (aa_local_dir / stale).unlink(missing_ok=True)

    # Sync custom AppArmor profiles
    existing_cust = {p.name for p in aa_custom_dir.iterdir() if p.is_file()}
    for name, content in bundle.apparmor_custom.items():
        if _is_safe_single_name(name):
            (aa_custom_dir / name).write_text(content, encoding="utf-8")
            existing_cust.discard(name)
    for stale in existing_cust:
        (aa_custom_dir / stale).unlink(missing_ok=True)

    # Sync UFW rules
    (ufw_dir / "rules.json").write_text(json.dumps(bundle.ufw_rules, indent=2) + "\n", encoding="utf-8")


def load_bundle_from_folder(sync_dir: Path) -> RulesetBundle:
    """Read a RulesetBundle back from a Cloud Sync Folder."""
    manifest_path = sync_dir / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError(f"No Blocker manifest.json found in {sync_dir}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    bwrap_map: dict[str, str] = {}
    bwrap_dir = sync_dir / "bwrap"
    if bwrap_dir.is_dir():
        for p in sorted(bwrap_dir.glob("*.json")):
            if _is_safe_single_name(p.name):
                bwrap_map[p.name] = p.read_text(encoding="utf-8")

    def texts(name: str) -> dict[str, str]:
        files = sorted((sync_dir / name).glob("*.yaml")) if (sync_dir / name).is_dir() else []
        return {p.name: p.read_text(encoding="utf-8") for p in files if _is_safe_single_name(p.name)}

    flags_txt = ""
    flags_path = sync_dir / "apparmor" / "flags.d" / "99-blocker.conf"
    if flags_path.is_file():
        flags_txt = flags_path.read_text(encoding="utf-8")

    aa_local: dict[str, str] = {}
    aa_loc_dir = sync_dir / "apparmor" / "local"
    if aa_loc_dir.is_dir():
        for p in sorted(aa_loc_dir.iterdir()):
            if p.is_file() and _is_safe_single_name(p.name):
                aa_local[p.name] = p.read_text(encoding="utf-8")

    aa_custom: dict[str, str] = {}
    aa_cust_dir = sync_dir / "apparmor" / "custom"
    if aa_cust_dir.is_dir():
        for p in sorted(aa_cust_dir.iterdir()):
            if p.is_file() and _is_safe_single_name(p.name):
                aa_custom[p.name] = p.read_text(encoding="utf-8")

    ufw_list: list[dict] = []
    ufw_file = sync_dir / "ufw" / "rules.json"
    if ufw_file.is_file():
        raw_ufw = json.loads(ufw_file.read_text(encoding="utf-8"))
        if isinstance(raw_ufw, list):
            ufw_list = [x for x in raw_ufw if isinstance(x, dict)]

    return _dict_to_validated_bundle(
        {
            **manifest,
            "bwrap_profiles": bwrap_map,
            "policies": texts("policy.d"),
            "recommendations": texts("apps"),
            "apparmor_flags_conf": flags_txt,
            "apparmor_local": aa_local,
            "apparmor_custom": aa_custom,
            "ufw_rules": ufw_list,
        }
    )


def _dict_to_validated_bundle(data: dict) -> RulesetBundle:
    bw_clean: dict[str, str] = {}
    for k, v in (data.get("bwrap_profiles") or {}).items():
        if isinstance(k, str) and isinstance(v, str) and _is_safe_single_name(k) and k.endswith(".json"):
            # Ensure valid JSON with matching app_id
            parsed = json.loads(v)
            if isinstance(parsed, dict) and isinstance(parsed.get("app_id"), str):
                _ = profile_path_for(parsed["app_id"])  # validates traversal
                bw_clean[k] = v

    pol_clean: dict[str, str] = {}
    for k, v in (data.get("policies") or {}).items():
        if isinstance(k, str) and isinstance(v, str) and _is_safe_single_name(k) and k.endswith(".yaml"):
            try:
                pf = policy.parse_text(v, Path(k))
            except policy.PolicyError as exc:
                raise ValueError(f"policy {k}: {exc}") from None
            if pf.doc.get("app") not in (None, Path(k).stem):
                raise ValueError(f"policy {k} names app {pf.doc.get('app')!r}, not {Path(k).stem!r}")
            pol_clean[k] = v

    rec_clean: dict[str, str] = {}
    for k, v in (data.get("recommendations") or {}).items():
        if isinstance(k, str) and isinstance(v, str) and _is_safe_single_name(k) and k.endswith(".yaml"):
            try:
                policy.parse_text(v, Path(k), is_preset=True)
            except policy.PolicyError as exc:
                raise ValueError(f"recommendation {k}: {exc}") from None
            rec_clean[k] = v

    loc_clean: dict[str, str] = {}
    for k, v in (data.get("apparmor_local") or {}).items():
        if isinstance(k, str) and isinstance(v, str) and _is_safe_single_name(k):
            loc_clean[k] = v

    cust_clean: dict[str, str] = {}
    for k, v in (data.get("apparmor_custom") or {}).items():
        if isinstance(k, str) and isinstance(v, str) and _is_safe_single_name(k):
            cust_clean[k] = v

    desk_clean = [
        str(x)
        for x in (data.get("desktop_overrides") or [])
        if isinstance(x, str) and _is_safe_single_name(x) and x.endswith(".desktop")
    ]
    ufw_clean = [x for x in (data.get("ufw_rules") or []) if isinstance(x, dict)]

    return RulesetBundle(
        schema_version=int(data.get("schema_version", 1)),
        blocker_version=str(data.get("blocker_version", "")),
        exported_at=float(data.get("exported_at", 0.0)),
        hostname=str(data.get("hostname", "")),
        bwrap_profiles=bw_clean,
        policies=pol_clean,
        recommendations=rec_clean,
        desktop_overrides=desk_clean,
        apparmor_flags_conf=str(data.get("apparmor_flags_conf", "")),
        apparmor_local=loc_clean,
        apparmor_custom=cust_clean,
        ufw_rules=ufw_clean,
    )


def _write_private(dest: Path, content: str, suffix: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = dest.with_suffix(suffix)
    tmp.write_text(content, encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(dest)


def _apply_bwrap_profiles(bundle: RulesetBundle, db: HistoryDB, allow_dangerous: bool, notes: list[str]) -> int:
    applied = 0
    BWRAP_CONFIG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    for content in bundle.bwrap_profiles.values():
        parsed = json.loads(content)
        app_id = str(parsed["app_id"])
        dangers = [msg for sev, msg in bwrap_lint_for_json(parsed) if sev == "danger"]
        if dangers and not allow_dangerous:
            notes.append(f"Skipped Bubblewrap profile {app_id}: " + "; ".join(dangers))
            continue
        dest = profile_path_for(app_id)
        existed = dest.exists()
        before_txt = dest.read_text(encoding="utf-8", errors="replace") if existed else ""
        if before_txt == content:
            continue
        _write_private(dest, content, ".tmp")
        if policy_render.policy_enabled():
            with contextlib.suppress(policy.PolicyError, OSError, ValueError):
                policy_render.sync_user_policy_from_json(app_id, dest)
        db.record_bwrap_change(
            app_id=app_id,
            title=f"Imported Bubblewrap profile for {app_id} from sync bundle",
            profile_file=dest,
            existed_before=existed,
            before_profile_json=before_txt,
            after_profile_json=content,
        )
        applied += 1
    if applied:
        notes.append(f"Updated {count(applied, 'Bubblewrap profile')}.")
    return applied


def _apply_policies(bundle: RulesetBundle, allow_dangerous: bool, notes: list[str]) -> None:
    written = 0
    pdir = policy.user_policy_dir()
    for name, content in bundle.policies.items():
        dangers = [m for sev, m in policy_render.lint_policy_text(name, content) if sev == "danger"]
        if dangers and not allow_dangerous:
            notes.append(f"Skipped policy {name}: " + "; ".join(dangers))
            continue
        dest = pdir / name
        if dest.exists() and dest.read_text(encoding="utf-8", errors="replace") == content:
            continue
        _write_private(dest, content, ".yaml.tmp")  # the imported text keeps its extends, when blocks and comments
        written += 1
    if written:
        notes.append(f"Updated {count(written, 'policy file')}.")


def _stage_write(queue: ChangeQueue, path: Path, new_txt: str, description: str, reload: Path | None = None) -> bool:
    """Stage a root-owned file write (and a profile reload) when the content differs; True if staged."""
    old_txt = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    if old_txt == new_txt:
        return False
    queue.stage(
        PrivilegedAction(
            kind="write_file", description=description, target_path=str(path), old_content=old_txt, new_content=new_txt
        )
    )
    if reload is not None:
        verb = "Reload" if reload.parent == APPARMOR_DIR and path.parent == LOCAL_DIR else "Load custom"
        queue.stage(
            PrivilegedAction(
                kind="reload_apparmor", description=f"{verb} AppArmor profile {reload.name}", target_path=str(reload)
            )
        )
    return True


def _stage_apparmor(bundle: RulesetBundle, queue: ChangeQueue) -> int:
    staged = 0
    if bundle.apparmor_flags_conf.strip():
        staged += _stage_write(
            queue,
            AA_INSTALL_FLAGS_FILE,
            bundle.apparmor_flags_conf,
            "Sync AppArmor enforcement modes (flags.d/99-blocker.conf)",
        )
    for name, new_txt in bundle.apparmor_local.items():
        base = APPARMOR_DIR / name
        staged += _stage_write(
            queue,
            LOCAL_DIR / name,
            new_txt,
            f"Sync AppArmor local override local/{name}",
            reload=base if base.is_file() else None,
        )
    for name, new_txt in bundle.apparmor_custom.items():
        path = APPARMOR_DIR / name
        staged += _stage_write(queue, path, new_txt, f"Sync custom AppArmor profile {name}", reload=path)
    return staged


def _stage_ufw(bundle: RulesetBundle, queue: ChangeQueue, notes: list[str]) -> int:
    existing = {
        (r.action, r.direction, r.protocol, r.dst_port, r.interface, r.app_name) for r in load_ufw_state().rules
    }
    added = 0
    for item in bundle.ufw_rules:
        act = str(item.get("action", "allow"))
        if act not in ("allow", "deny", "reject", "limit"):
            continue
        direction = str(item.get("direction", "in"))
        proto = str(item.get("protocol", "any"))
        port = str(item.get("dst_port", ""))
        iface = str(item.get("interface", ""))
        app_name = str(item.get("app_name", ""))
        if (act, direction, proto, port, iface, app_name) in existing:
            continue
        peer_raw = str(item.get("src_addr" if direction == "in" else "dst_addr", "any"))
        peer = "any" if peer_raw in ("0.0.0.0/0", "::/0", "any", "") else peer_raw
        argv = build_ufw_add_argv(
            action=act,
            direction=direction,
            protocol=proto,
            port="" if port == "any" else port,
            peer_addr=peer,
            interface=iface,
            app_preset=app_name,
            comment=str(item.get("comment", "")),
        )
        queue.stage(
            PrivilegedAction(
                kind="ufw_cmd",
                description=f"Sync UFW rule: {act.upper()} {direction.upper()} {app_name or port or 'all'}",
                argv=argv,
            )
        )
        added += 1
    if added:
        notes.append(f"Staged {count(added, 'missing UFW rule')}.")
    return added


def stage_and_apply_bundle(
    bundle: RulesetBundle,
    queue: ChangeQueue,
    db: HistoryDB,
    *,
    apply_bwrap: bool = True,
    stage_apparmor: bool = True,
    stage_ufw: bool = True,
    allow_dangerous_bwrap: bool = False,
) -> tuple[int, int, list[str]]:
    """Apply user-level sandboxes and policies now; stage AppArmor and UFW changes for review."""
    notes: list[str] = []
    bwrap_applied = 0
    if apply_bwrap:
        for name, content in bundle.recommendations.items():  # first: the others build on them
            dest = policy.user_apps_dir() / name
            if not dest.exists():  # what you accepted here stays
                _write_private(dest, content, ".yaml.tmp")
        if bundle.bwrap_profiles:
            bwrap_applied = _apply_bwrap_profiles(bundle, db, allow_dangerous_bwrap, notes)
        if bundle.policies:
            _apply_policies(bundle, allow_dangerous_bwrap, notes)
    priv_staged = _stage_apparmor(bundle, queue) if stage_apparmor else 0
    if stage_ufw and bundle.ufw_rules:
        priv_staged += _stage_ufw(bundle, queue, notes)
    if priv_staged:
        notes.append(f"Staged {count(priv_staged, 'change')} to system files for review.")
    if not bwrap_applied and not priv_staged:
        notes.append("Local machine already matches all rules in this bundle.")
    return bwrap_applied, priv_staged, notes
