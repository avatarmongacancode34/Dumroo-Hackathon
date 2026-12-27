from __future__ import annotations

from contextlib import contextmanager
from decimal import Decimal
import json
import sqlite3
from typing import Any, Iterator

from audit import AuditLogger
from config import TrustPolicy
from crypto_auth import (
    canonical_json,
    is_timestamp_fresh,
    utc_now_iso,
    verify_envelope_signature,
)
from db import Database
from models import AgentProfile, AgentStatus, SignedEnvelope, money_str, to_money

_AGENT_ORDER = "ORDER BY trust_score DESC, completed_tasks DESC, created_at ASC, agent_id ASC"


def _rank_key(agent: AgentProfile) -> tuple[float, int, str, str]:
    return (-agent.trust_score, -agent.completed_tasks, agent.created_at, agent.agent_id)


def _row_to_profile(row: sqlite3.Row) -> AgentProfile:
    return AgentProfile(
        agent_id=row["agent_id"],
        owner_id=row["owner_id"],
        capabilities=json.loads(row["capabilities_json"]),
        permissions=json.loads(row["permissions_json"]),
        permanent_max_amount_scope=to_money(row["permanent_max_amount_scope"]),
        status=AgentStatus(row["status"]),
        public_key_b64=row["public_key_b64"],
        trust_score=float(row["trust_score"]),
        completed_tasks=int(row["completed_tasks"]),
        created_at=row["created_at"],
        quarantine_reason=row["quarantine_reason"],
    )


class Registry:
    def __init__(
        self,
        db: Database,
        audit: AuditLogger,
        policy: type[TrustPolicy] = TrustPolicy,
    ) -> None:
        self.db = db
        self.audit = audit
        self.policy = policy

    @contextmanager
    def _conn(
        self,
        conn: sqlite3.Connection | None,
        write: bool = False,
    ) -> Iterator[sqlite3.Connection]:
        if conn is not None:
            yield conn
            return
        ctx = self.db.transaction() if write else self.db.read()
        with ctx as managed:
            yield managed

    def _require_agent(self, conn: sqlite3.Connection, agent_id: str) -> AgentProfile:
        profile = self.get_agent(agent_id, conn=conn)
        if profile is None:
            raise ValueError(f"Unknown agent_id: {agent_id!r}")
        return profile

    def ensure_owner(
        self,
        owner_id: str,
        display_name: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        with self._conn(conn, write=True) as tx:
            tx.execute(
                "INSERT OR IGNORE INTO owners (owner_id, display_name, created_at) VALUES (?, ?, ?)",
                (owner_id, display_name or owner_id, utc_now_iso()),
            )

    def enroll_agent(
        self,
        agent_id: str,
        owner_id: str,
        capabilities: list[str],
        permissions: list[str],
        permanent_max_amount_scope: Decimal | int | str,
        public_key_b64: str,
        trust_score: float | None = None,
        completed_tasks: int = 0,
        status: AgentStatus = AgentStatus.ACTIVE,
        created_at: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> AgentProfile:
        if not public_key_b64 or not public_key_b64.strip():
            raise ValueError("public_key_b64 must be a non-empty string")
        scope_str = money_str(to_money(permanent_max_amount_scope))
        score = self.policy.clamp_trust(
            self.policy.INITIAL_TRUST if trust_score is None else trust_score
        )
        agent_status = AgentStatus(status)
        caps, perms = list(capabilities), list(permissions)
        created_ts = created_at or utc_now_iso()

        with self._conn(conn, write=True) as tx:
            if tx.execute("SELECT 1 FROM owners WHERE owner_id = ?", (owner_id,)).fetchone() is None:
                raise ValueError(f"Unknown owner_id: {owner_id!r}")
            if tx.execute("SELECT 1 FROM agents WHERE agent_id = ?", (agent_id,)).fetchone() is not None:
                raise ValueError(f"Duplicate agent_id: {agent_id!r}")

            tx.execute(
                """
                INSERT INTO agents (
                    agent_id, owner_id, capabilities_json, permissions_json,
                    permanent_max_amount_scope, status, public_key_b64,
                    trust_score, completed_tasks, quarantine_reason, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    agent_id,
                    owner_id,
                    canonical_json(caps).decode("ascii"),
                    canonical_json(perms).decode("ascii"),
                    scope_str,
                    agent_status.value,
                    public_key_b64,
                    score,
                    int(completed_tasks),
                    created_ts,
                ),
            )
            self.audit.log(
                tx,
                "AGENT_ENROLLED",
                actor_id="admin",
                details={
                    "agent_id": agent_id,
                    "owner_id": owner_id,
                    "capabilities": caps,
                    "permissions": perms,
                    "permanent_max_amount_scope": scope_str,
                    "trust_score": score,
                    "status": agent_status.value,
                },
            )
            return self._require_agent(tx, agent_id)

    def rotate_key(
        self,
        agent_id: str,
        new_public_key_b64: str,
        conn: sqlite3.Connection | None = None,
    ) -> AgentProfile:
        if not new_public_key_b64 or not new_public_key_b64.strip():
            raise ValueError("new_public_key_b64 must be a non-empty string")
        with self._conn(conn, write=True) as tx:
            existing = self._require_agent(tx, agent_id)
            tx.execute(
                "UPDATE agents SET public_key_b64 = ? WHERE agent_id = ?",
                (new_public_key_b64, agent_id),
            )
            self.audit.log(
                tx,
                "KEY_ROTATED",
                actor_id="admin",
                details={
                    "agent_id": agent_id,
                    "old_public_key_b64": existing.public_key_b64,
                    "new_public_key_b64": new_public_key_b64,
                },
            )
            return self._require_agent(tx, agent_id)

    def set_status(
        self,
        agent_id: str,
        new_status: AgentStatus,
        reason: str,
        actor: str = "admin",
        conn: sqlite3.Connection | None = None,
    ) -> AgentProfile:
        target = AgentStatus(new_status)
        with self._conn(conn, write=True) as tx:
            existing = self._require_agent(tx, agent_id)
            quarantine_reason = reason if target == AgentStatus.QUARANTINED else None
            tx.execute(
                "UPDATE agents SET status = ?, quarantine_reason = ? WHERE agent_id = ?",
                (target.value, quarantine_reason, agent_id),
            )
            if target == AgentStatus.PAUSED:
                event = "AGENT_PAUSED"
            elif target == AgentStatus.QUARANTINED:
                event = "AGENT_QUARANTINED"
            elif existing.status == AgentStatus.QUARANTINED:
                event = "AGENT_UNQUARANTINED"
            else:
                event = "AGENT_RESUMED"

            self.audit.log(
                tx,
                event,
                actor_id=actor,
                details={
                    "agent_id": agent_id,
                    "old_status": existing.status.value,
                    "new_status": target.value,
                    "reason": reason,
                },
            )
            return self._require_agent(tx, agent_id)

    def get_agent(
        self,
        agent_id: str,
        conn: sqlite3.Connection | None = None,
    ) -> AgentProfile | None:
        with self._conn(conn) as read_conn:
            row = read_conn.execute(
                "SELECT * FROM agents WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
            return _row_to_profile(row) if row is not None else None

    def list_agents(
        self,
        status: AgentStatus | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> list[AgentProfile]:
        sql = "SELECT * FROM agents"
        params: tuple[Any, ...] = ()
        if status is not None:
            sql += " WHERE status = ?"
            params = (AgentStatus(status).value,)
        with self._conn(conn) as read_conn:
            rows = read_conn.execute(f"{sql} {_AGENT_ORDER}", params).fetchall()
            return [_row_to_profile(row) for row in rows]

    def get_vendor(
        self,
        vendor_name: str,
        conn: sqlite3.Connection | None = None,
    ) -> str | None:
        with self._conn(conn) as read_conn:
            row = read_conn.execute(
                "SELECT approved_bank_account FROM vendors WHERE vendor_name = ?",
                (vendor_name,),
            ).fetchone()
            return str(row["approved_bank_account"]) if row is not None else None

    def list_vendors(
        self,
        conn: sqlite3.Connection | None = None,
    ) -> list[dict[str, str]]:
        with self._conn(conn) as read_conn:
            rows = read_conn.execute(
                "SELECT vendor_name, approved_bank_account, created_at FROM vendors ORDER BY vendor_name ASC"
            ).fetchall()
            return [dict(row) for row in rows]

    def discover(
        self,
        capability: str,
        required_permission: str | None = None,
        required_amount: Decimal | None = None,
        exclude_ids: set[str] | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        excluded = exclude_ids or set()
        req_amount = to_money(required_amount) if required_amount is not None else None

        eligible_pairs: list[tuple[AgentProfile, Decimal]] = []
        skipped_entries: list[tuple[AgentProfile, Decimal, str]] = []

        for agent in self.list_agents(conn=conn):
            if capability not in agent.capabilities:
                continue
            t_limit = self.policy.trust_limit(agent.trust_score)
            eff_limit = self.policy.effective_limit(
                agent.trust_score, agent.permanent_max_amount_scope
            )
            if agent.agent_id in excluded:
                skip_reason = "excluded_from_retry"
            elif (
                agent.status == AgentStatus.QUARANTINED
                or self.policy.is_quarantined_score(agent.trust_score)
            ):
                skip_reason = "quarantined"
            elif agent.status == AgentStatus.PAUSED:
                skip_reason = "paused"
            elif required_permission is not None and required_permission not in agent.permissions:
                skip_reason = "missing_permission"
            elif req_amount is not None and req_amount > agent.permanent_max_amount_scope:
                skip_reason = "exceeds_permanent_scope"
            elif req_amount is not None and req_amount > t_limit:
                skip_reason = "exceeds_trust_limit"
            else:
                eligible_pairs.append((agent, eff_limit))
                continue
            skipped_entries.append((agent, eff_limit, skip_reason))

        eligible_pairs.sort(key=lambda pair: _rank_key(pair[0]))
        skipped_entries.sort(key=lambda entry: _rank_key(entry[0]))

        def _entry(agent: AgentProfile, eff_limit: Decimal, decision: str, reason: str) -> dict[str, Any]:
            return {
                "agent_id": agent.agent_id,
                "decision": decision,
                "reason": reason,
                "trust_score": agent.trust_score,
                "completed_tasks": agent.completed_tasks,
                "effective_limit": money_str(eff_limit),
            }

        rank_labels = (
            ("selected", "highest_ranked_eligible"),
            ("backup", "second_ranked_eligible"),
        )
        decisions = [
            _entry(agent, eff_limit, *(rank_labels[idx] if idx < 2 else ("skipped", "lower_rank")))
            for idx, (agent, eff_limit) in enumerate(eligible_pairs)
        ] + [
            _entry(agent, eff_limit, "skipped", reason)
            for agent, eff_limit, reason in skipped_entries
        ]

        eligible = [agent for agent, _ in eligible_pairs]
        return {
            "selected": eligible[0] if len(eligible) >= 1 else None,
            "backup": eligible[1] if len(eligible) >= 2 else None,
            "eligible": eligible,
            "decisions": decisions,
        }

    def verify_and_consume_envelope(
        self,
        envelope: SignedEnvelope,
        conn: sqlite3.Connection,
        expected_recipient: str | None = None,
        expected_action: str | None = None,
        claimed_agent_id: str | None = None,
    ) -> tuple[bool, str, AgentProfile | None]:
        def _reject(
            event: str,
            reason: str,
            details: dict[str, Any],
            profile: AgentProfile | None = None,
        ) -> tuple[bool, str, AgentProfile | None]:
            self.audit.log(
                conn,
                event,
                actor_id=envelope.agent_id,
                task_id=envelope.task_id,
                details=details,
            )
            return False, reason, profile

        if not is_timestamp_fresh(envelope.timestamp, self.policy.ENVELOPE_MAX_AGE_SECONDS):
            return _reject(
                "REJECTED_STALE_ENVELOPE",
                "stale_timestamp",
                {"timestamp": envelope.timestamp, "nonce": envelope.nonce, "action": envelope.action},
            )

        agent = self.get_agent(envelope.agent_id, conn=conn)
        if agent is None:
            return _reject(
                "REJECTED_UNKNOWN_AGENT",
                "unknown_agent",
                {"agent_id": envelope.agent_id, "action": envelope.action},
            )

        if not verify_envelope_signature(envelope, agent.public_key_b64):
            return _reject(
                "REJECTED_SIGNATURE",
                "invalid_signature",
                {"claimed_agent_id": envelope.agent_id, "action": envelope.action},
            )

        if expected_recipient is not None and envelope.recipient_id != expected_recipient:
            return _reject(
                "REJECTED_RECIPIENT",
                "wrong_recipient",
                {
                    "expected_recipient": expected_recipient,
                    "actual_recipient": envelope.recipient_id,
                    "action": envelope.action,
                },
                profile=agent,
            )

        if expected_action is not None and envelope.action != expected_action:
            return _reject(
                "REJECTED_ACTION",
                "wrong_action",
                {"expected_action": expected_action, "actual_action": envelope.action},
                profile=agent,
            )

        try:
            conn.execute(
                "INSERT INTO used_nonces (agent_id, nonce, task_id, created_at) VALUES (?, ?, ?, ?)",
                (envelope.agent_id, envelope.nonce, envelope.task_id, utc_now_iso()),
            )
        except sqlite3.IntegrityError:
            return _reject(
                "REJECTED_REPLAY",
                "replayed_nonce",
                {"nonce": envelope.nonce, "action": envelope.action},
            )

        if agent.status != AgentStatus.ACTIVE:
            return _reject(
                "REJECTED_AGENT_STATUS",
                f"agent_{agent.status.value}",
                {"status": agent.status.value, "action": envelope.action},
                profile=agent,
            )

        effective_claimed = claimed_agent_id
        if effective_claimed is None:
            payload_claimed = envelope.payload.get("claimed_agent_id")
            if isinstance(payload_claimed, str) and payload_claimed:
                effective_claimed = payload_claimed

        if effective_claimed is not None and effective_claimed != envelope.agent_id:
            return _reject(
                "IMPERSONATION_ATTEMPT",
                "identity_mismatch",
                {
                    "authenticated_attacker_id": envelope.agent_id,
                    "claimed_agent_id": effective_claimed,
                    "action": envelope.action,
                },
                profile=agent,
            )

        return True, "ok", agent
