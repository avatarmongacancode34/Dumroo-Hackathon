"""Tamper-evident SHA-256 hash-chained audit logger and disposable tamper demo."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from crypto_auth import canonical_json, utc_now_iso
from db import Database


class AuditLogger:
    """Append-only SHA-256 hash-chained audit trail with isolated tamper-demo support."""

    GENESIS_HASH: str = "0" * 64
    VALID_TABLES: frozenset[str] = frozenset({"audit_log", "audit_log_tamper_demo"})

    def __init__(self, db: Database) -> None:
        self.db = db

    def _validate_table(self, table: str) -> str:
        if table not in self.VALID_TABLES:
            raise ValueError(f"Unsupported audit table: {table!r}")
        return table

    def _compute_hash(
        self,
        prev_hash: str,
        timestamp: str,
        event_type: str,
        actor_id: str | None,
        task_id: str | None,
        details_dict: dict[str, Any],
    ) -> str:
        payload = {
            "prev_hash": prev_hash,
            "timestamp": timestamp,
            "event_type": event_type,
            "actor_id": actor_id,
            "task_id": task_id,
            "details": details_dict,
        }
        return hashlib.sha256(canonical_json(payload)).hexdigest()

    def log(
        self,
        conn: sqlite3.Connection,
        event_type: str,
        actor_id: str | None = None,
        task_id: str | None = None,
        details: dict[str, Any] | None = None,
        table: str = "audit_log",
    ) -> dict[str, Any]:
        """Append a hash-chained audit entry using the caller's open transaction."""
        valid_table = self._validate_table(table)
        timestamp = utc_now_iso()
        details_json = canonical_json(dict(details) if details is not None else {}).decode(
            "ascii"
        )
        normalized_details: dict[str, Any] = json.loads(details_json)

        latest = conn.execute(
            f"SELECT entry_hash FROM {valid_table} ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = str(latest["entry_hash"]) if latest is not None else self.GENESIS_HASH
        entry_hash = self._compute_hash(
            prev_hash=prev_hash,
            timestamp=timestamp,
            event_type=event_type,
            actor_id=actor_id,
            task_id=task_id,
            details_dict=normalized_details,
        )

        cursor = conn.execute(
            f"""
            INSERT INTO {valid_table} (
                timestamp,
                event_type,
                actor_id,
                task_id,
                details_json,
                prev_hash,
                entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                event_type,
                actor_id,
                task_id,
                details_json,
                prev_hash,
                entry_hash,
            ),
        )
        return {
            "seq": int(cursor.lastrowid),
            "timestamp": timestamp,
            "event_type": event_type,
            "actor_id": actor_id,
            "task_id": task_id,
            "details": normalized_details,
            "details_json": details_json,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def get_entries(
        self,
        table: str = "audit_log",
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Return up to limit most recent audit rows ordered by seq ASC with parsed details."""
        valid_table = self._validate_table(table)
        if limit <= 0:
            return []
        with self.db.read() as conn:
            rows = conn.execute(
                f"""
                SELECT seq, timestamp, event_type, actor_id, task_id, details_json, prev_hash, entry_hash
                FROM (
                    SELECT seq, timestamp, event_type, actor_id, task_id, details_json, prev_hash, entry_hash
                    FROM {valid_table}
                    ORDER BY seq DESC
                    LIMIT ?
                )
                ORDER BY seq ASC
                """,
                (int(limit),),
            ).fetchall()

        entries: list[dict[str, Any]] = []
        for row in rows:
            try:
                parsed_details: Any = json.loads(row["details_json"])
            except json.JSONDecodeError:
                parsed_details = row["details_json"]
            entries.append(
                {
                    "seq": int(row["seq"]),
                    "timestamp": row["timestamp"],
                    "event_type": row["event_type"],
                    "actor_id": row["actor_id"],
                    "task_id": row["task_id"],
                    "details": parsed_details,
                    "prev_hash": row["prev_hash"],
                    "entry_hash": row["entry_hash"],
                }
            )
        return entries

    def verify_chain(self, table: str = "audit_log") -> dict[str, Any]:
        """Verify prev_hash linkage and recomputed SHA-256 entry_hash for every row."""
        valid_table = self._validate_table(table)
        with self.db.read() as conn:
            rows = conn.execute(
                f"""
                SELECT seq, timestamp, event_type, actor_id, task_id, details_json, prev_hash, entry_hash
                FROM {valid_table}
                ORDER BY seq ASC
                """
            ).fetchall()

        expected_prev_hash = self.GENESIS_HASH
        checked = 0
        for row in rows:
            checked += 1
            seq = int(row["seq"])
            if row["prev_hash"] != expected_prev_hash:
                return {
                    "valid": False,
                    "checked": checked,
                    "broken_seq": seq,
                    "reason": f"prev_hash mismatch at seq {seq}",
                }
            try:
                details_dict = json.loads(row["details_json"])
            except json.JSONDecodeError:
                return {
                    "valid": False,
                    "checked": checked,
                    "broken_seq": seq,
                    "reason": f"invalid details_json at seq {seq}",
                }
            if not isinstance(details_dict, dict):
                return {
                    "valid": False,
                    "checked": checked,
                    "broken_seq": seq,
                    "reason": f"details_json is not an object at seq {seq}",
                }
            recomputed = self._compute_hash(
                prev_hash=row["prev_hash"],
                timestamp=row["timestamp"],
                event_type=row["event_type"],
                actor_id=row["actor_id"],
                task_id=row["task_id"],
                details_dict=details_dict,
            )
            if row["entry_hash"] != recomputed:
                return {
                    "valid": False,
                    "checked": checked,
                    "broken_seq": seq,
                    "reason": f"entry_hash mismatch at seq {seq}",
                }
            expected_prev_hash = row["entry_hash"]

        return {
            "valid": True,
            "checked": checked,
            "broken_seq": None,
            "reason": None,
        }

    def clone_to_tamper_demo(self) -> int:
        """Copy all rows from audit_log verbatim into audit_log_tamper_demo."""
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM audit_log_tamper_demo")
            conn.execute(
                """
                INSERT INTO audit_log_tamper_demo (
                    seq,
                    timestamp,
                    event_type,
                    actor_id,
                    task_id,
                    details_json,
                    prev_hash,
                    entry_hash
                )
                SELECT
                    seq,
                    timestamp,
                    event_type,
                    actor_id,
                    task_id,
                    details_json,
                    prev_hash,
                    entry_hash
                FROM audit_log
                ORDER BY seq ASC
                """
            )
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM audit_log_tamper_demo"
            ).fetchone()
            return int(row["cnt"])

    def tamper_demo_row(
        self,
        seq: int | None = None,
        new_event_type: str = "TAMPERED_ENTRY",
    ) -> dict[str, Any]:
        """Alter one row in audit_log_tamper_demo only, without recomputing hashes."""
        with self.db.transaction() as conn:
            if seq is None:
                rows = conn.execute(
                    "SELECT seq, event_type FROM audit_log_tamper_demo ORDER BY seq ASC"
                ).fetchall()
                if not rows:
                    raise ValueError(
                        "audit_log_tamper_demo is empty; clone audit_log before tampering"
                    )
                chosen = rows[len(rows) // 2]
            else:
                chosen = conn.execute(
                    "SELECT seq, event_type FROM audit_log_tamper_demo WHERE seq = ?",
                    (int(seq),),
                ).fetchone()
                if chosen is None:
                    raise ValueError(
                        f"Row seq={seq} not found in audit_log_tamper_demo"
                    )

            target_seq = int(chosen["seq"])
            old_event_type = str(chosen["event_type"])
            conn.execute(
                "UPDATE audit_log_tamper_demo SET event_type = ? WHERE seq = ?",
                (new_event_type, target_seq),
            )
            return {
                "table": "audit_log_tamper_demo",
                "seq": target_seq,
                "old_event_type": old_event_type,
                "new_event_type": new_event_type,
            }
