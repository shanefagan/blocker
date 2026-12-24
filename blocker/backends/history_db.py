"""SQLite change ledger, snapshot store, problematic-change detector, and rollback engine."""

from __future__ import annotations

import contextlib
import dataclasses
import difflib
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from blocker.models import PrivilegedAction

DEFAULT_DB_PATH = Path.home() / ".local" / "share" / "blocker" / "history.db"
SCHEMA_VERSION = 2
MAX_CHANGES_KEPT = 2000

_AA_DENIED_RE = re.compile(
    r"^(\d+(?:\.\d+)?)\s+.*apparmor=\"DENIED\""
    r"(?:.*?operation=\"([^\"]+)\")?"
    r"(?:.*?profile=\"([^\"]+)\")?"
    r"(?:.*?(?:name|family)=\"([^\"]+)\")?"
)
_UFW_BLOCK_RE = re.compile(
    r"^(\d+(?:\.\d+)?)\s+.*\[UFW BLOCK\].*?SRC=([^\s]+).*?DST=([^\s]+).*?PROTO=([^\s]+)(?:.*?DPT=(\d+))?"
)


@dataclass
class ChangeOpRecord:
    id: int
    change_id: int
    seq: int
    op_kind: str
    target: str
    existed_before: bool
    before_text: str
    after_text: str
    forward_data: dict
    inverse_data: dict


@dataclass
class IncidentRecord:
    id: int
    detected_at: float
    change_id: int | None
    source: str
    subject: str
    detail: str
    resolved: bool


@dataclass
class ChangeRecord:
    id: int
    created_at: float
    layer: str
    subject: str
    title: str
    status: str  # 'applied', 'problematic', 'reverted'
    problem_reason: str = ""
    reverted_at: float | None = None
    reverted_by_id: int | None = None
    is_revert_of: int | None = None
    txid: str | None = None  # root-owned helper transaction (rollback source of truth)
    ops: list[ChangeOpRecord] = field(default_factory=list)
    incidents: list[IncidentRecord] = field(default_factory=list)

    @property
    def can_revert(self) -> bool:
        return self.status in ("applied", "problematic") and self.reverted_at is None


def resolve_db_path(custom_path: Path | None = None) -> Path:
    if custom_path is not None:
        return custom_path
    env_override = os.environ.get("BLOCKER_DB_PATH", "").strip()
    if env_override:
        return Path(env_override)
    return DEFAULT_DB_PATH


def _compute_inverse_ufw_argv(argv: list[str], prev_defaults: dict[str, str] | None = None) -> list[str]:
    """Compute inverse UFW command argv for rollback."""
    if len(argv) < 2 or argv[0] != "ufw":
        return []

    tokens = [t for t in argv[1:] if t != "--force"]
    if not tokens:
        return []

    verb = tokens[0]
    if verb in ("allow", "deny", "reject", "limit", "route"):
        # Strip trailing ['comment', '<text>'] since 'ufw delete' takes only the rule spec
        clean = list(tokens)
        if len(clean) >= 2 and clean[-2] == "comment":
            clean = clean[:-2]
        return ["ufw", "--force", "delete", *clean]

    if verb == "delete" and len(tokens) >= 2:
        return ["ufw", *tokens[1:]]

    if verb == "enable":
        return ["ufw", "disable"]

    if verb == "disable":
        return ["ufw", "--force", "enable"]

    if verb == "default" and len(tokens) >= 3:
        direction = tokens[2]  # 'incoming' or 'outgoing'
        defaults = prev_defaults or {}
        prev = defaults.get(direction, "deny" if direction == "incoming" else "allow")
        return ["ufw", "default", prev, direction]

    return []


def _read_current_ufw_defaults() -> dict[str, str]:
    pol_map = {"DROP": "deny", "REJECT": "reject", "ACCEPT": "allow"}
    out = {"incoming": "deny", "outgoing": "allow"}
    p = Path("/etc/default/ufw")
    if not p.exists():
        return out
    with contextlib.suppress(OSError):
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s.startswith("DEFAULT_INPUT_POLICY="):
                raw = s.split("=", 1)[1].strip().strip('"').upper()
                out["incoming"] = pol_map.get(raw, "deny")
            elif s.startswith("DEFAULT_OUTPUT_POLICY="):
                raw = s.split("=", 1)[1].strip().strip('"').upper()
                out["outgoing"] = pol_map.get(raw, "allow")
    return out


def build_inverse_privileged_actions(actions: list[PrivilegedAction]) -> list[tuple[PrivilegedAction, dict]]:
    """Pair each forward PrivilegedAction with its pre-execution snapshot and inverse spec."""
    ufw_defaults = _read_current_ufw_defaults()
    paired: list[tuple[PrivilegedAction, dict]] = []

    for act in actions:
        tp = Path(act.target_path) if act.target_path else None
        existed = False
        before_txt = act.old_content
        after_txt = act.new_content
        inv_actions: list[dict] = []

        if act.kind == "write_file" and tp is not None:
            existed = tp.exists()
            if existed and not before_txt:
                with contextlib.suppress(OSError):
                    before_txt = tp.read_text(encoding="utf-8", errors="replace")
            if existed:
                inv_actions.append(
                    dataclasses.asdict(
                        PrivilegedAction(
                            kind="write_file",
                            description=f"Restore {act.target_path} to previous version",
                            target_path=act.target_path,
                            old_content=after_txt,
                            new_content=before_txt,
                        )
                    )
                )
            else:
                # If a top-level profile in /etc/apparmor.d/<name> was created, unload before deleting
                if tp.parent == Path("/etc/apparmor.d"):
                    inv_actions.append(
                        dataclasses.asdict(
                            PrivilegedAction(
                                kind="unload_apparmor",
                                description=f"Unload newly created profile {tp.name}",
                                target_path=act.target_path,
                            )
                        )
                    )
                inv_actions.append(
                    dataclasses.asdict(
                        PrivilegedAction(
                            kind="delete_file",
                            description=f"Remove newly created {act.target_path}",
                            target_path=act.target_path,
                        )
                    )
                )

        elif act.kind == "delete_file" and tp is not None:
            existed = tp.exists()
            if existed and not before_txt:
                with contextlib.suppress(OSError):
                    before_txt = tp.read_text(encoding="utf-8", errors="replace")
            if existed:
                inv_actions.append(
                    dataclasses.asdict(
                        PrivilegedAction(
                            kind="write_file",
                            description=f"Restore deleted file {act.target_path}",
                            target_path=act.target_path,
                            old_content="",
                            new_content=before_txt,
                        )
                    )
                )

        elif act.kind == "set_disable_symlink" and tp is not None:
            dis_link = Path("/etc/apparmor.d/disable") / tp.name
            was_disabled = dis_link.exists() or dis_link.is_symlink()
            existed = was_disabled
            inv_actions.append(
                dataclasses.asdict(
                    PrivilegedAction(
                        kind="set_disable_symlink",
                        description=f"Restore AppArmor {'disabled' if was_disabled else 'enabled'} state for {tp.name}",
                        target_path=act.target_path,
                        enabled=was_disabled,
                    )
                )
            )

        elif act.kind == "set_force_complain_symlink" and tp is not None:
            fc_link = Path("/etc/apparmor.d/force-complain") / tp.name
            existed = fc_link.exists() or fc_link.is_symlink()
            inv_actions.append(
                dataclasses.asdict(
                    PrivilegedAction(
                        kind="set_force_complain_symlink",
                        description=f"Restore force-complain state for {tp.name}",
                        target_path=act.target_path,
                        enabled=existed,
                    )
                )
            )

        elif act.kind == "reload_apparmor" and tp is not None:
            existed = tp.exists()
            if existed:
                inv_actions.append(
                    dataclasses.asdict(
                        PrivilegedAction(
                            kind="reload_apparmor",
                            description=f"Reload restored AppArmor profile {tp.name}",
                            target_path=act.target_path,
                        )
                    )
                )

        elif act.kind == "ufw_cmd":
            inv_argv = _compute_inverse_ufw_argv(act.argv, prev_defaults=ufw_defaults)
            before_txt = " ".join(shlex.quote(x) for x in inv_argv) if inv_argv else ""
            after_txt = " ".join(shlex.quote(x) for x in act.argv)
            if inv_argv:
                inv_actions.append(
                    dataclasses.asdict(
                        PrivilegedAction(
                            kind="ufw_cmd",
                            description=f"Undo {act.description}",
                            argv=inv_argv,
                        )
                    )
                )

        elif act.kind == "firewalld_cmd":
            from blocker.backends.firewalld import describe_argv, inverse_firewalld_argv

            inv_argv = inverse_firewalld_argv(act.argv)
            before_txt = " ".join(shlex.quote(x) for x in inv_argv)
            after_txt = " ".join(shlex.quote(x) for x in act.argv)
            if inv_argv:
                inv_actions.append(
                    dataclasses.asdict(
                        PrivilegedAction(
                            kind="firewalld_cmd",
                            description=f"Undo: {describe_argv(act.argv)}",
                            argv=inv_argv,
                        )
                    )
                )

        elif act.kind == "audit_log_group" and act.argv:
            from blocker.backends.audit_log import log_group_action

            before_txt, after_txt = f"log_group = {act.old_content or 'root'}", f"log_group = {act.argv[0]}"
            inv = log_group_action(act.old_content or "root", previous=act.argv[0])
            inv.description = f"Undo: {act.description}"
            inv_actions.append(dataclasses.asdict(inv))

        elif act.kind == "audit_retention" and len(act.argv) == 2:
            from blocker.backends.audit_log import retention_action

            prev = (act.old_content or "8 5").split()
            before_txt = f"max_log_file = {prev[0]}, num_logs = {prev[1]}"
            after_txt = f"max_log_file = {act.argv[0]}, num_logs = {act.argv[1]}"
            inv = retention_action(int(prev[0]), int(prev[1]), previous=(int(act.argv[0]), int(act.argv[1])))
            inv.description = f"Undo: {act.description}"
            inv_actions.append(dataclasses.asdict(inv))

        elif act.kind == "selinux_confine":
            before_txt, after_txt = act.old_content, " ".join(act.argv)
            further = [a for a in act.argv if a.startswith("/")]
            undo = act.old_content.split() or ["off"]
            inv = dataclasses.replace(
                act,
                description=f"Undo: {act.description}",
                argv=undo if undo == ["off"] else [*undo, *further],
                old_content=" ".join(a for a in act.argv if not a.startswith("/")),
            )
            inv_actions.append(dataclasses.asdict(inv))

        elif act.kind == "network_monitor":
            before_txt, after_txt = ("off", "on") if act.enabled else ("on", "off")
            inv = dataclasses.replace(act, description=f"Undo: {act.description}", enabled=not act.enabled)
            inv_actions.append(dataclasses.asdict(inv))

        elif act.kind == "pacman_install":
            after_txt = " ".join(shlex.quote(x) for x in act.argv)

        elif act.kind == "service_cmd" and len(act.argv) == 3:
            verb, svc = act.argv[1], act.argv[2]
            inv_verb = {"enable": "disable", "disable": "enable", "start": "stop", "stop": "start"}.get(verb, "")
            after_txt = " ".join(act.argv)
            if inv_verb:
                inv_actions.append(
                    dataclasses.asdict(
                        PrivilegedAction(
                            kind="service_cmd",
                            description=f"Undo systemctl {verb} {svc}",
                            argv=["systemctl", inv_verb, svc],
                        )
                    )
                )

        meta = {
            "existed_before": existed,
            "before_text": before_txt,
            "after_text": after_txt,
            "inverse_actions": inv_actions,
        }
        paired.append((act, meta))

    return paired


def _sync_policy_after_restore(app_id: str, prof_path: Path, desk_path: Path | None) -> None:
    """A restored Bubblewrap profile must also become the user's policy, or the next load undoes it."""
    from blocker import policy, policy_render

    if not policy_render.policy_enabled():
        return
    with contextlib.suppress(policy.PolicyError, OSError, ValueError):
        policy_render.sync_user_policy_from_json(app_id, prof_path)
        if prof_path.exists() and desk_path is not None:
            wrapped = bool(
                desk_path.exists() and "X-Blocker-Bwrap=true" in desk_path.read_text(encoding="utf-8", errors="replace")
            )
            policy_render.set_user_sandbox(app_id, "every-launch" if wrapped else "on-demand")


def _plain(title: str) -> str:
    """Changes from before 0.39 were called after the files they were in."""
    m = re.fullmatch(r"(Enabled|Disabled) sandboxed \.desktop launcher for (.+)", title)
    return title if m is None else f"Start {m[2]} {'in' if m[1] == 'Enabled' else 'without'} its sandbox"


class HistoryDB:
    """SQLite persistence and rollback coordinator for all Blocker changes."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.path = resolve_db_path(db_path)
        self._init_db()
        self.prune()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Open a connection, commit or roll back, and always close it.

        (`with sqlite3.connect()` alone only manages the transaction; it never closes.)
        """
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not self.path.exists():
            # Create the file 0600 first: SQLite gives -wal/-shm files the database file's mode
            with contextlib.suppress(FileExistsError):
                os.close(os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        conn = sqlite3.connect(str(self.path), timeout=10.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _migrate(self, conn: sqlite3.Connection) -> None:
        version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if version < 2:
            cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(changes)")}
            if "txid" not in cols:
                conn.execute("ALTER TABLE changes ADD COLUMN txid TEXT")
        if version < SCHEMA_VERSION:
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        # Older releases created the database (and WAL/SHM) with the umask's permissions
        for suffix in ("", "-wal", "-shm"):
            with contextlib.suppress(OSError):
                Path(f"{self.path}{suffix}").chmod(0o600)

    def prune(self, keep: int = MAX_CHANGES_KEPT) -> int:
        """Drop the oldest changes (and their snapshots) beyond `keep`; returns rows removed."""
        with self._connect() as conn:
            row = conn.execute("SELECT id FROM changes ORDER BY id DESC LIMIT 1 OFFSET ?", (keep,)).fetchone()
            if row is None:
                return 0
            cur = conn.execute("DELETE FROM changes WHERE id <= ?", (int(row["id"]),))
            return int(cur.rowcount or 0)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS changes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    layer TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'applied',
                    problem_reason TEXT NOT NULL DEFAULT '',
                    reverted_at REAL,
                    reverted_by_id INTEGER,
                    is_revert_of INTEGER
                );

                CREATE TABLE IF NOT EXISTS change_ops (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    change_id INTEGER NOT NULL REFERENCES changes(id) ON DELETE CASCADE,
                    seq INTEGER NOT NULL,
                    op_kind TEXT NOT NULL,
                    target TEXT NOT NULL DEFAULT '',
                    existed_before INTEGER NOT NULL DEFAULT 0,
                    before_text TEXT NOT NULL DEFAULT '',
                    after_text TEXT NOT NULL DEFAULT '',
                    forward_json TEXT NOT NULL DEFAULT '{}',
                    inverse_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    detected_at REAL NOT NULL,
                    change_id INTEGER REFERENCES changes(id) ON DELETE SET NULL,
                    source TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    resolved INTEGER NOT NULL DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_changes_subject ON changes(subject);
                CREATE INDEX IF NOT EXISTS idx_changes_status ON changes(status);
                CREATE INDEX IF NOT EXISTS idx_incidents_change ON incidents(change_id);
                CREATE INDEX IF NOT EXISTS idx_ops_change ON change_ops(change_id);
                """
            )
            self._migrate(conn)

    def record_privileged_batch(
        self,
        paired_actions: list[tuple[PrivilegedAction, dict]],
        is_revert_of: int | None = None,
    ) -> int:
        """Persist an applied batch of privileged AppArmor/UFW actions and their rollback snapshots."""
        if not paired_actions:
            return 0

        layers: set[str] = set()
        subjects: list[str] = []
        descriptions: list[str] = []

        for act, _ in paired_actions:
            descriptions.append(act.description)
            if act.kind in ("ufw_cmd", "service_cmd") and "ufw" in " ".join(act.argv):
                layers.add("ufw")
                subjects.append("ufw")
            elif act.kind == "firewalld_cmd":
                layers.add("firewalld")
                subjects.append(act.argv[2].removeprefix("--zone=") if len(act.argv) > 2 else "firewalld")
            elif act.kind in ("audit_log_group", "audit_retention"):
                layers.add("auditd")
                subjects.append("auditd")
            elif act.kind == "network_monitor":
                layers.add("monitor")
                subjects.append("monitor")
            elif act.kind == "selinux_confine":
                layers.add("selinux")
                subjects.append(Path(act.target_path).name)
            else:
                layers.add("apparmor")
                if act.target_path:
                    subjects.append(Path(act.target_path).name)

        layer = next(iter(layers)) if len(layers) == 1 else "mixed"
        subject = subjects[0] if subjects else layer
        if is_revert_of is not None:
            title = f"Reverted change #{is_revert_of} ({descriptions[0]})"
        elif len(descriptions) == 1:
            title = descriptions[0]
        else:
            title = f"{descriptions[0]} (+{len(descriptions) - 1} more)"

        txid = next((str(m["txid"]) for _, m in paired_actions if m.get("txid")), None)
        now = time.time()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO changes (created_at, layer, subject, title, status, is_revert_of, txid)
                VALUES (?, ?, ?, ?, 'applied', ?, ?)
                """,
                (now, layer, subject, title, is_revert_of, txid),
            )
            change_id = int(cur.lastrowid or 0)

            for seq, (act, meta) in enumerate(paired_actions):
                conn.execute(
                    """
                    INSERT INTO change_ops (
                        change_id, seq, op_kind, target, existed_before,
                        before_text, after_text, forward_json, inverse_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        change_id,
                        seq,
                        act.kind,
                        act.target_path or " ".join(act.argv),
                        1 if meta["existed_before"] else 0,
                        meta["before_text"],
                        meta["after_text"],
                        json.dumps(dataclasses.asdict(act)),
                        json.dumps(meta["inverse_actions"]),
                    ),
                )

            if is_revert_of is not None:
                conn.execute(
                    """
                    UPDATE changes
                       SET status = 'reverted', reverted_at = ?, reverted_by_id = ?
                     WHERE id = ?
                    """,
                    (now, change_id, is_revert_of),
                )
                conn.execute("UPDATE incidents SET resolved = 1 WHERE change_id = ?", (is_revert_of,))

        return change_id

    def record_bwrap_change(
        self,
        app_id: str,
        title: str,
        profile_file: Path,
        existed_before: bool,
        before_profile_json: str,
        after_profile_json: str,
        desktop_file: Path | None = None,
        desktop_existed_before: bool = False,
        before_desktop_text: str = "",
        after_desktop_text: str = "",
        is_revert_of: int | None = None,
    ) -> int:
        """Persist an unprivileged Bubblewrap profile or .desktop launcher change."""
        now = time.time()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO changes (created_at, layer, subject, title, status, is_revert_of)
                VALUES (?, 'bwrap', ?, ?, 'applied', ?)
                """,
                (now, app_id, title, is_revert_of),
            )
            change_id = int(cur.lastrowid or 0)

            conn.execute(
                """
                INSERT INTO change_ops (
                    change_id, seq, op_kind, target, existed_before,
                    before_text, after_text, forward_json, inverse_json
                ) VALUES (?, 0, 'bwrap_profile', ?, ?, ?, ?, ?, ?)
                """,
                (
                    change_id,
                    str(profile_file),
                    1 if existed_before else 0,
                    before_profile_json,
                    after_profile_json,
                    json.dumps({"app_id": app_id, "path": str(profile_file)}),
                    json.dumps(
                        {
                            "op": "restore_bwrap_file",
                            "path": str(profile_file),
                            "existed_before": existed_before,
                            "content": before_profile_json,
                        }
                    ),
                ),
            )

            if desktop_file is not None and (
                before_desktop_text != after_desktop_text or desktop_existed_before != desktop_file.exists()
            ):
                conn.execute(
                    """
                    INSERT INTO change_ops (
                        change_id, seq, op_kind, target, existed_before,
                        before_text, after_text, forward_json, inverse_json
                    ) VALUES (?, 1, 'bwrap_desktop', ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        change_id,
                        str(desktop_file),
                        1 if desktop_existed_before else 0,
                        before_desktop_text,
                        after_desktop_text,
                        json.dumps({"app_id": app_id, "path": str(desktop_file)}),
                        json.dumps(
                            {
                                "op": "restore_bwrap_file",
                                "path": str(desktop_file),
                                "existed_before": desktop_existed_before,
                                "content": before_desktop_text,
                            }
                        ),
                    ),
                )

            if is_revert_of is not None:
                conn.execute(
                    """
                    UPDATE changes
                       SET status = 'reverted', reverted_at = ?, reverted_by_id = ?
                     WHERE id = ?
                    """,
                    (now, change_id, is_revert_of),
                )
                conn.execute("UPDATE incidents SET resolved = 1 WHERE change_id = ?", (is_revert_of,))

        return change_id

    def record_incident(
        self,
        source: str,
        subject: str,
        detail: str,
        change_id: int | None = None,
        mark_problematic: bool = True,
    ) -> int:
        """Record an error/denial incident and flag the associated change as problematic."""
        now = time.time()
        with self._connect() as conn:
            if change_id is None:
                row = conn.execute(
                    """
                    SELECT id FROM changes
                     WHERE subject = ? AND status IN ('applied', 'problematic') AND is_revert_of IS NULL
                     ORDER BY created_at DESC LIMIT 1
                    """,
                    (subject,),
                ).fetchone()
                if row is not None:
                    change_id = int(row["id"])

            # The log is read again and again; every start of an app is something new
            if change_id is not None and source != "bwrap_exit":
                dup = conn.execute(
                    "SELECT id FROM incidents WHERE change_id = ? AND source = ? AND detail = ?",
                    (change_id, source, detail),
                ).fetchone()
                if dup is not None:
                    return int(dup["id"])

            cur = conn.execute(
                """
                INSERT INTO incidents (detected_at, change_id, source, subject, detail, resolved)
                VALUES (?, ?, ?, ?, ?, 0)
                """,
                (now, change_id, source, subject, detail),
            )
            inc_id = int(cur.lastrowid or 0)

            if mark_problematic and change_id is not None:
                conn.execute(
                    """
                    UPDATE changes
                       SET status = 'problematic', problem_reason = ?
                     WHERE id = ? AND status != 'reverted'
                    """,
                    (detail[:240], change_id),
                )
        return inc_id

    def settle(self, source: str = "", *, subject: str = "", change_id: int | None = None) -> bool:
        """What was noticed about this app or change (from one `source`, or all of it) is over. A change with
        nothing else against it is an ordinary one again."""
        where, value = ("change_id = ?", change_id) if change_id is not None else ("subject = ?", subject)
        with self._connect() as conn:
            found = conn.execute(
                f"SELECT id FROM changes WHERE status = 'problematic' AND {where.replace('change_id', 'id')}",  # noqa: S608 - only "?" placeholders  # nosec B608
                (value,),
            ).fetchall()
            for (cid,) in found:
                conn.execute(
                    "UPDATE incidents SET resolved = 1 WHERE change_id = ? AND (source = ? OR ? = '')",
                    (cid, source, source),
                )
                left = conn.execute(
                    "SELECT detail FROM incidents WHERE change_id = ? AND resolved = 0 "
                    "AND source != 'apparmor_blocked_as_intended' ORDER BY detected_at DESC LIMIT 1",
                    (cid,),
                ).fetchone()
                conn.execute(
                    "UPDATE changes SET status = ?, problem_reason = ? WHERE id = ?",
                    ("problematic", left[0][:240], cid) if left else ("applied", "", cid),
                )
        return bool(found)

    def mark_change_problematic(self, change_id: int, reason: str) -> None:
        self.record_incident(
            source="user_flagged",
            subject="manual",
            detail=reason or "Flagged as problematic by user",
            change_id=change_id,
            mark_problematic=True,
        )

    def list_changes(self, limit: int = 200, subject: str = "") -> list[ChangeRecord]:
        query = "SELECT * FROM changes"
        params: list = []
        if subject:
            query += " WHERE subject = ?"
            params.append(subject)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
            ids = [int(r["id"]) for r in rows]
            ops_by: dict[int, list[sqlite3.Row]] = {i: [] for i in ids}
            incs_by: dict[int, list[sqlite3.Row]] = {i: [] for i in ids}
            if ids:
                marks = ",".join("?" * len(ids))
                for o in conn.execute(
                    f"SELECT * FROM change_ops WHERE change_id IN ({marks}) ORDER BY change_id, seq",  # noqa: S608 - only "?" placeholders  # nosec B608
                    ids,
                ):
                    ops_by[int(o["change_id"])].append(o)
                for ir in conn.execute(
                    f"SELECT * FROM incidents WHERE change_id IN ({marks}) ORDER BY detected_at DESC",  # noqa: S608 - only "?" placeholders  # nosec B608
                    ids,
                ):
                    incs_by[int(ir["change_id"])].append(ir)

        records: list[ChangeRecord] = []
        for r in rows:
            cid = int(r["id"])
            ops = [
                ChangeOpRecord(
                    id=int(o["id"]),
                    change_id=cid,
                    seq=int(o["seq"]),
                    op_kind=str(o["op_kind"]),
                    target=str(o["target"]),
                    existed_before=bool(o["existed_before"]),
                    before_text=str(o["before_text"]),
                    after_text=str(o["after_text"]),
                    forward_data=json.loads(o["forward_json"] or "{}"),
                    inverse_data={"items": json.loads(o["inverse_json"] or "[]")}
                    if (o["inverse_json"] or "").startswith("[")
                    else json.loads(o["inverse_json"] or "{}"),
                )
                for o in ops_by[cid]
            ]
            incs = [
                IncidentRecord(
                    id=int(ir["id"]),
                    detected_at=float(ir["detected_at"]),
                    change_id=cid,
                    source=str(ir["source"]),
                    subject=str(ir["subject"]),
                    detail=str(ir["detail"]),
                    resolved=bool(ir["resolved"]),
                )
                for ir in incs_by[cid]
            ]
            records.append(
                ChangeRecord(
                    id=cid,
                    created_at=float(r["created_at"]),
                    layer=str(r["layer"]),
                    subject=str(r["subject"]),
                    title=_plain(str(r["title"])),
                    status=str(r["status"]),
                    problem_reason=str(r["problem_reason"] or ""),
                    reverted_at=float(r["reverted_at"]) if r["reverted_at"] is not None else None,
                    reverted_by_id=int(r["reverted_by_id"]) if r["reverted_by_id"] is not None else None,
                    is_revert_of=int(r["is_revert_of"]) if r["is_revert_of"] is not None else None,
                    txid=str(r["txid"]) if r["txid"] else None,
                    ops=ops,
                    incidents=incs,
                )
            )
        return records

    def get_change(self, change_id: int) -> ChangeRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT id FROM changes WHERE id = ?", (change_id,)).fetchone()
            if row is None:
                return None
        for rec in self.list_changes(limit=500):
            if rec.id == change_id:
                return rec
        return None

    def format_change_diff(self, rec: ChangeRecord, problem: str = "") -> str:
        """Render both what this change modified and what reverting it will restore. `problem` says what went
        wrong after it."""
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(rec.created_at))
        sections: list[str] = [
            f"Change #{rec.id}: {rec.title}",
            f"{when}, {rec.layer}, {rec.subject}, {rec.status}",
        ]
        if problem or rec.problem_reason:
            sections.append(f"⚠ {problem or rec.problem_reason}")
        sections.append("")

        for op in rec.ops:
            sections.append(f"=== {op.seq + 1}. {op.op_kind}: {op.target} ===")
            if op.op_kind in ("write_file", "delete_file", "bwrap_profile", "bwrap_desktop"):
                diff = list(
                    difflib.unified_diff(
                        op.before_text.splitlines(keepends=True),
                        op.after_text.splitlines(keepends=True),
                        fromfile=f"{op.target} (before)",
                        tofile=f"{op.target} (after)",
                    )
                )
                sections.append("".join(diff).rstrip() if diff else "(No text diff)")
            else:
                sections.append(f"Applied:  {op.after_text or op.target}")
                if op.before_text:
                    sections.append(f"Rollback: {op.before_text}")
            sections.append("")

        if rec.incidents:
            sections.append("=== Recorded Incidents / Denials ===")
            for inc in rec.incidents:
                ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(inc.detected_at))
                sections.append(f"[{ts}] ({inc.source}) {inc.detail}")

        return "\n".join(sections).strip()

    def build_rollback_privileged_actions(self, rec: ChangeRecord) -> list[PrivilegedAction]:
        """Construct ordered PrivilegedAction list to revert an AppArmor or UFW change."""
        out: list[PrivilegedAction] = []
        reload_targets: list[str] = []

        # Walk operations in reverse sequence order
        for op in reversed(rec.ops):
            items = op.inverse_data.get("items", [])
            for raw_act in items:
                pa = PrivilegedAction(**raw_act)
                if pa.kind == "reload_apparmor":
                    if pa.target_path not in reload_targets:
                        reload_targets.append(pa.target_path)
                else:
                    out.append(pa)

        # Reload any modified AppArmor base profiles at the end if they still exist
        for rt in reload_targets:
            out.append(
                PrivilegedAction(
                    kind="reload_apparmor",
                    description=f"Reload restored AppArmor profile {Path(rt).name}",
                    target_path=rt,
                )
            )
        return out

    def revert_change(self, change_id: int, *, force: bool = False) -> tuple[bool, str]:
        """Revert a recorded change (unprivileged for bwrap; via pkexec for AppArmor/UFW)."""
        rec = self.get_change(change_id)
        if rec is None:
            return False, f"Change #{change_id} not found."
        if not rec.can_revert:
            return False, f"Change #{change_id} has already been reverted."

        if rec.layer == "bwrap":
            return self._revert_bwrap_change(rec)

        from blocker.backends.privileged_client import run_helper

        if rec.txid:
            # Root-owned pre-images: the only thing sent to the helper is the transaction id
            res = run_helper(
                {"actions": [{"kind": "rollback_transaction", "txid": rec.txid, "force": force}]}, timeout=120
            )
            if not res.ok:
                if res.drifted:
                    return False, (
                        f"{res.message}\n\nRoll back the later changes first, or revert with force to overwrite them."
                    )
                return False, res.message or "Helper failed to revert change."
            undo_pairs = [
                (
                    PrivilegedAction(kind="write_file", description=f"Roll back transaction {rec.txid}"),
                    {
                        "existed_before": True,
                        "before_text": "",
                        "after_text": "",
                        "inverse_actions": [],
                        "txid": res.txid,
                    },
                )
            ]
            self.record_privileged_batch(undo_pairs, is_revert_of=rec.id)
            return True, f"Reverted change #{rec.id}: {rec.title}"

        # Legacy (pre-0.7) records carry client-side inverse actions; re-read current files first.
        inv_actions = self.build_rollback_privileged_actions(rec)
        if not inv_actions:
            return False, f"No reversible system operations recorded for change #{change_id}."

        paired = build_inverse_privileged_actions(inv_actions)
        res = run_helper({"actions": [dataclasses.asdict(a) for a in inv_actions]}, timeout=120)
        if not res.ok:
            return False, res.message or "Helper failed to revert change."
        for _act, meta in paired:
            meta["txid"] = res.txid
        self.record_privileged_batch(paired, is_revert_of=rec.id)
        return True, f"Reverted change #{rec.id}: {rec.title}"

    def _revert_bwrap_change(self, rec: ChangeRecord) -> tuple[bool, str]:
        from blocker.backends.bwrap import _refresh_desktop_db

        prof_op = next((o for o in rec.ops if o.op_kind == "bwrap_profile"), None)
        desk_op = next((o for o in rec.ops if o.op_kind == "bwrap_desktop"), None)
        if prof_op is None:
            return False, "Missing Bubblewrap snapshot data."

        prof_path = Path(prof_op.target)
        cur_prof_exists = prof_path.exists()
        cur_prof_txt = prof_path.read_text(encoding="utf-8", errors="replace") if cur_prof_exists else ""

        desk_path: Path | None = None
        cur_desk_exists = False
        cur_desk_txt = ""

        try:
            if prof_op.existed_before:
                prof_path.parent.mkdir(parents=True, exist_ok=True)
                prof_path.write_text(prof_op.before_text, encoding="utf-8")
                prof_path.chmod(0o600)
            elif prof_path.exists():
                prof_path.unlink()

            if desk_op is not None:
                desk_path = Path(desk_op.target)
                cur_desk_exists = desk_path.exists()
                cur_desk_txt = desk_path.read_text(encoding="utf-8", errors="replace") if cur_desk_exists else ""
                if desk_op.existed_before:
                    desk_path.parent.mkdir(parents=True, exist_ok=True)
                    desk_path.write_text(desk_op.before_text, encoding="utf-8")
                elif desk_path.exists():
                    desk_path.unlink()
                _refresh_desktop_db()
            _sync_policy_after_restore(rec.subject, prof_path, desk_path)
        except OSError as exc:
            return False, f"Failed restoring Bubblewrap files: {exc}"

        self.record_bwrap_change(
            app_id=rec.subject,
            title=f"Reverted change #{rec.id} ({rec.title})",
            profile_file=prof_path,
            existed_before=cur_prof_exists,
            before_profile_json=cur_prof_txt,
            after_profile_json=prof_op.before_text if prof_op.existed_before else "",
            desktop_file=desk_path,
            desktop_existed_before=cur_desk_exists,
            before_desktop_text=cur_desk_txt,
            after_desktop_text=(desk_op.before_text if (desk_op and desk_op.existed_before) else ""),
            is_revert_of=rec.id,
        )
        return True, f"Reverted Bubblewrap change #{rec.id}: {rec.title}"

    def scan_system_for_problematic_changes(self) -> list[str]:
        """Correlate systemd journal AppArmor denials and broken profiles with recent DB changes."""
        findings: list[str] = []
        active_changes = [c for c in self.list_changes(limit=100) if c.can_revert and c.is_revert_of is None]
        if not active_changes:
            return findings

        aa_by_subject: dict[str, ChangeRecord] = {}
        for c in active_changes:
            if c.layer in ("apparmor", "mixed") and c.subject not in aa_by_subject:
                aa_by_subject[c.subject] = c
                stem = c.subject.removesuffix(".apparmor.d")
                aa_by_subject.setdefault(stem, c)

        # 1. Check modified AppArmor profiles for syntax/include breakage
        from blocker.backends.apparmor import APPARMOR_DIR, check_installed_profiles

        texts: dict[str, str] = {}
        for subj in aa_by_subject:
            pfile = APPARMOR_DIR / subj
            if pfile.is_file():
                with contextlib.suppress(OSError):
                    texts[subj] = pfile.read_text(encoding="utf-8", errors="replace")
        for subj, (valid, err) in check_installed_profiles(texts).items():
            if valid:
                self.settle("profile_invalid", change_id=aa_by_subject[subj].id)
            else:
                err_head = err.splitlines()[0] if err else "syntax error"
                msg = f"Profile {subj} fails apparmor_parser validation: {err_head}"
                self.record_incident("profile_invalid", subj, msg, change_id=aa_by_subject[subj].id)
                findings.append(msg)

        # 2. Scan journalctl for AppArmor DENIED events occurring after a change was applied
        if shutil.which("journalctl") and aa_by_subject:
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                res = subprocess.run(
                    ["journalctl", "-b", "-g", 'apparmor="DENIED"', "-n", "80", "--no-pager", "-o", "short-unix"],
                    capture_output=True,
                    text=True,
                    timeout=4,
                    check=False,
                )
                from blocker.backends.apparmor import LOCAL_DIR, managed_deny_matches, parse_local_override_file
                from blocker.backends.log_tuner import parse_audit_kv

                overrides_cache: dict[str, object] = {}
                for line in res.stdout.splitlines():
                    m = _AA_DENIED_RE.match(line.strip())
                    if not m:
                        continue
                    ts_str, op, prof, target = m.groups()
                    if not prof:
                        continue
                    ts = float(ts_str)
                    base_prof = prof.split("//", 1)[0]
                    matched_chg = aa_by_subject.get(base_prof)
                    if not matched_chg or ts < matched_chg.created_at:
                        continue
                    if base_prof not in overrides_cache:
                        local_txt = ""
                        with contextlib.suppress(OSError):
                            local_txt = (LOCAL_DIR / base_prof).read_text(encoding="utf-8", errors="replace")
                        overrides_cache[base_prof] = parse_local_override_file(local_txt)[1]
                    event = parse_audit_kv(line)
                    if managed_deny_matches(overrides_cache[base_prof], event):  # type: ignore[arg-type]
                        # The user's own deny rule fired: evidence it works, not breakage
                        self.record_incident(
                            "apparmor_blocked_as_intended",
                            base_prof,
                            f"Blocked as intended: {op or 'access'} on {target or 'resource'}",
                            change_id=matched_chg.id,
                            mark_problematic=False,
                        )
                        continue
                    msg = f"AppArmor DENIED {op or 'access'} on {target or 'resource'} for profile '{base_prof}'"
                    self.record_incident("apparmor_denied", base_prof, msg, change_id=matched_chg.id)
                    findings.append(msg)

        return findings


def read_recent_ufw_blocks(limit: int = 15) -> list[str]:
    """Read recent [UFW BLOCK] packet log lines from journalctl if accessible unprivileged."""
    blocks: list[str] = []
    if not shutil.which("journalctl"):
        return blocks
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        res = subprocess.run(
            ["journalctl", "-b", "-g", r"\[UFW BLOCK\]", "-n", str(limit), "--no-pager", "-o", "short-unix"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        for line in res.stdout.splitlines():
            m = _UFW_BLOCK_RE.match(line.strip())
            if m:
                ts_s, src, dst, proto, dpt = m.groups()
                ts_fmt = time.strftime("%H:%M:%S", time.localtime(float(ts_s)))
                port_s = f":{dpt}" if dpt else ""
                blocks.append(f"[{ts_fmt}] Blocked {proto} {src} -> {dst}{port_s}")
    return blocks
