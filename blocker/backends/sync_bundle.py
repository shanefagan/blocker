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
    desktop_overrides: list[str] = field(default_factory=list)  # <app>.desktop filenames
    apparmor_flags_conf: str = ""  # /etc/apparmor/flags.d/99-blocker.conf
    apparmor_local: dict[str, str] = field(default_factory=dict)  # filename under local/ -> text
    apparmor_custom: dict[str, str] = field(default_factory=dict)  # custom /etc/apparmor.d/<name> -> text
    ufw_rules: list[dict] = field(default_factory=list)

    def summary_counts(self) -> str:
        return (
            f"{len(self.bwrap_profiles)} Bubblewrap profile(s), "
            f"{len(self.policies)} policy file(s), "
            f"{len(self.apparmor_local)} AppArmor local override(s), "
            f"{len(self.apparmor_custom)} custom AppArmor profile(s), "
            f"{len(self.ufw_rules)} UFW rule(s)"
        )


def _is_safe_single_name(name: str) -> bool:
    return bool(name) and "/" not in name and "\\" not in name and "\x00" not in name and name not in (".", "..")


def load_sync_config(path: Path = SYNC_CONFIG_PATH) -> SyncConfig:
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


def save_sync_config(cfg: SyncConfig, path: Path = SYNC_CONFIG_PATH) -> None:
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
        pdir = policy.user_policy_dir()
        if pdir.is_dir():
            for p in sorted(pdir.glob("*.yaml")):
                with contextlib.suppress(OSError):
                    bundle.policies[p.name] = p.read_text(encoding="utf-8")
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
    aa_local_dir = sync_dir / "apparmor" / "local"
    aa_custom_dir = sync_dir / "apparmor" / "custom"
    aa_flags_dir = sync_dir / "apparmor" / "flags.d"
    ufw_dir = sync_dir / "ufw"

    for d in (bwrap_dir, policy_dir, aa_local_dir, aa_custom_dir, aa_flags_dir, ufw_dir):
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

    existing_pol = {p.name for p in policy_dir.glob("*.yaml")}
    for name, content in bundle.policies.items():
        if _is_safe_single_name(name) and name.endswith(".yaml"):
            (policy_dir / name).write_text(content, encoding="utf-8")
            existing_pol.discard(name)
    for stale in existing_pol:
        (policy_dir / stale).unlink(missing_ok=True)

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

    policy_map: dict[str, str] = {}
    if (sync_dir / "policy.d").is_dir():
        for p in sorted((sync_dir / "policy.d").glob("*.yaml")):
            if _is_safe_single_name(p.name):
                policy_map[p.name] = p.read_text(encoding="utf-8")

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
            "policies": policy_map,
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
        desktop_overrides=desk_clean,
        apparmor_flags_conf=str(data.get("apparmor_flags_conf", "")),
        apparmor_local=loc_clean,
        apparmor_custom=cust_clean,
        ufw_rules=ufw_clean,
    )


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
    """Apply user-level bwrap profiles immediately and stage AppArmor/UFW diffs into ChangeQueue."""
    bwrap_applied = 0
    priv_staged = 0
    notes: list[str] = []

    if apply_bwrap and bundle.bwrap_profiles:
        BWRAP_CONFIG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        for _fname, content in bundle.bwrap_profiles.items():
            parsed = json.loads(content)
            app_id = str(parsed["app_id"])
            dangers = [msg for sev, msg in bwrap_lint_for_json(parsed) if sev == "danger"]
            if dangers and not allow_dangerous_bwrap:
                notes.append(f"Skipped Bubblewrap profile {app_id}: " + "; ".join(dangers))
                continue
            dest = profile_path_for(app_id)
            existed = dest.exists()
            before_txt = dest.read_text(encoding="utf-8", errors="replace") if existed else ""
            if before_txt != content:
                dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                tmp = dest.with_suffix(".tmp")
                tmp.write_text(content, encoding="utf-8")
                tmp.chmod(0o600)
                tmp.replace(dest)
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
                bwrap_applied += 1
        if bwrap_applied:
            notes.append(f"Updated {bwrap_applied} user-level Bubblewrap profile(s).")

    if apply_bwrap and bundle.policies:
        written = 0
        pdir = policy.user_policy_dir()
        for name, content in bundle.policies.items():
            dangers = [m for sev, m in policy_render.lint_policy_text(name, content) if sev == "danger"]
            if dangers and not allow_dangerous_bwrap:
                notes.append(f"Skipped policy {name}: " + "; ".join(dangers))
                continue
            dest = pdir / name
            if dest.exists() and dest.read_text(encoding="utf-8", errors="replace") == content:
                continue
            pdir.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp = dest.with_suffix(".yaml.tmp")
            tmp.write_text(content, encoding="utf-8")
            tmp.chmod(0o600)
            tmp.replace(dest)  # the imported text keeps its extends, when blocks and comments
            written += 1
        if written:
            notes.append(f"Updated {written} policy file(s).")

    if stage_apparmor:
        if bundle.apparmor_flags_conf.strip():
            cur_flags = (
                AA_INSTALL_FLAGS_FILE.read_text(encoding="utf-8", errors="replace")
                if AA_INSTALL_FLAGS_FILE.exists()
                else ""
            )
            if cur_flags != bundle.apparmor_flags_conf:
                queue.stage(
                    PrivilegedAction(
                        kind="write_file",
                        description="Sync AppArmor enforcement modes (flags.d/99-blocker.conf)",
                        target_path=str(AA_INSTALL_FLAGS_FILE),
                        old_content=cur_flags,
                        new_content=bundle.apparmor_flags_conf,
                    )
                )
                priv_staged += 1

        for name, new_txt in bundle.apparmor_local.items():
            loc_path = LOCAL_DIR / name
            old_txt = loc_path.read_text(encoding="utf-8", errors="replace") if loc_path.exists() else ""
            if old_txt != new_txt:
                queue.stage(
                    PrivilegedAction(
                        kind="write_file",
                        description=f"Sync AppArmor local override local/{name}",
                        target_path=str(loc_path),
                        old_content=old_txt,
                        new_content=new_txt,
                    )
                )
                base_prof = APPARMOR_DIR / name
                if base_prof.is_file():
                    queue.stage(
                        PrivilegedAction(
                            kind="reload_apparmor",
                            description=f"Reload AppArmor profile {name}",
                            target_path=str(base_prof),
                        )
                    )
                priv_staged += 1

        for name, new_txt in bundle.apparmor_custom.items():
            cust_path = APPARMOR_DIR / name
            old_txt = cust_path.read_text(encoding="utf-8", errors="replace") if cust_path.exists() else ""
            if old_txt != new_txt:
                queue.stage(
                    PrivilegedAction(
                        kind="write_file",
                        description=f"Sync custom AppArmor profile {name}",
                        target_path=str(cust_path),
                        old_content=old_txt,
                        new_content=new_txt,
                    )
                )
                queue.stage(
                    PrivilegedAction(
                        kind="reload_apparmor",
                        description=f"Load custom AppArmor profile {name}",
                        target_path=str(cust_path),
                    )
                )
                priv_staged += 1

    if stage_ufw and bundle.ufw_rules:
        cur_ufw = load_ufw_state()
        existing_sigs = {
            (r.action, r.direction, r.protocol, r.dst_port, r.interface, r.app_name) for r in cur_ufw.rules
        }
        ufw_added = 0
        for item in bundle.ufw_rules:
            act = str(item.get("action", "allow"))
            if act not in ("allow", "deny", "reject", "limit"):
                continue
            direction = str(item.get("direction", "in"))
            proto = str(item.get("protocol", "any"))
            port = str(item.get("dst_port", ""))
            iface = str(item.get("interface", ""))
            app_name = str(item.get("app_name", ""))
            sig = (act, direction, proto, port, iface, app_name)
            if sig in existing_sigs:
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
            priv_staged += 1
            ufw_added += 1
        if ufw_added:
            notes.append(f"Staged {ufw_added} missing UFW firewall rule(s).")

    if priv_staged:
        notes.append(f"Staged {priv_staged} privileged change(s) for unified diff review.")
    if not bwrap_applied and not priv_staged:
        notes.append("Local machine already matches all rules in this bundle.")
    return bwrap_applied, priv_staged, notes
