from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import secrets
import sqlite3
from typing import Any

from audit import AuditLogger
from config import TrustPolicy
from crypto_auth import utc_now_iso
from db import Database
from models import AgentStatus, ReviewSubmission


def _parse_utc_iso(ts_str: str) -> datetime:
    normalized = ts_str.strip()
    if normalized.endswith("Z"):
        normalized = f"{normalized[:-1]}+00:00"
    dt = datetime.fromisoformat(normalized)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


class TrustEngine:
    def __init__(
        self,
        db: Database,
        audit: AuditLogger,
        policy: type[TrustPolicy] = TrustPolicy,
    ) -> None:
        self.db = db
        self.audit = audit
        self.policy = policy

    @staticmethod
    def _hash_token(raw_token: str) -> str:
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    @staticmethod
    def _insert_review(
        conn: sqlite3.Connection,
        task_id: str,
        attempt_id: int,
        reviewer_id: str,
        target_id: str,
        stars: int,
        weighted_delta: float,
        comment: str,
        status: str,
        rejection_reason: str | None,
    ) -> int:
        cur = conn.execute(
            """
            INSERT INTO reviews (
                task_id, attempt_id, reviewer_id, target_id, stars,
                weighted_delta, comment, status, rejection_reason, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                task_id,
                attempt_id,
                reviewer_id,
                target_id,
                stars,
                weighted_delta,
                comment,
                status,
                rejection_reason,
                utc_now_iso(),
            ),
        )
        return int(cur.lastrowid)

    def apply_delta(
        self,
        conn: sqlite3.Connection,
        agent_id: str,
        delta: float,
        event_type: str,
        reason: str,
        task_id: str | None = None,
        increment_completed: bool = False,
        force_quarantine: bool = False,
    ) -> dict[str, Any]:
        row = conn.execute(
            "SELECT trust_score, completed_tasks, status, quarantine_reason FROM agents WHERE agent_id = ?",
            (agent_id,),
        ).fetchone()
        if row is None:
            raise ValueError(f"Unknown agent_id: {agent_id!r}")

        old_score = float(row["trust_score"])
        old_status = AgentStatus(row["status"])
        new_score = self.policy.clamp_trust(old_score + float(delta))
        new_completed = int(row["completed_tasks"]) + (1 if increment_completed else 0)

        should_quarantine = force_quarantine or self.policy.is_quarantined_score(new_score)
        quarantined_now = should_quarantine and old_status != AgentStatus.QUARANTINED
        new_status = AgentStatus.QUARANTINED if should_quarantine else old_status
        quarantine_reason = reason if should_quarantine else row["quarantine_reason"]

        conn.execute(
            "UPDATE agents SET trust_score = ?, completed_tasks = ?, status = ?, quarantine_reason = ? WHERE agent_id = ?",
            (new_score, new_completed, new_status.value, quarantine_reason, agent_id),
        )

        applied_delta = round(new_score - old_score, 4)
        self.audit.log(
            conn,
            "TRUST_UPDATED",
            actor_id=agent_id,
            task_id=task_id,
            details={
                "agent_id": agent_id,
                "trigger_event": event_type,
                "old_score": old_score,
                "new_score": new_score,
                "delta": applied_delta,
                "requested_delta": float(delta),
                "completed_tasks": new_completed,
                "status": new_status.value,
                "reason": reason,
            },
        )
        if quarantined_now:
            self.audit.log(
                conn,
                "AGENT_QUARANTINED",
                actor_id=agent_id,
                task_id=task_id,
                details={
                    "agent_id": agent_id,
                    "trust_score": new_score,
                    "forced": force_quarantine,
                    "reason": reason,
                },
            )

        return {
            "agent_id": agent_id,
            "old_score": old_score,
            "new_score": new_score,
            "delta": applied_delta,
            "status": new_status.value,
            "completed_tasks": new_completed,
            "quarantined_now": quarantined_now,
        }

    def reward_verified_task(
        self,
        conn: sqlite3.Connection,
        agent_id: str,
        task_id: str,
        reason: str = "Verified task completed",
    ) -> dict[str, Any]:
        return self.apply_delta(
            conn, agent_id, self.policy.VERIFIED_TASK_REWARD,
            "VERIFIED_TASK_REWARD", reason, task_id=task_id, increment_completed=True,
        )

    def penalize_format_error(
        self, conn: sqlite3.Connection, agent_id: str, task_id: str, reason: str,
    ) -> dict[str, Any]:
        return self.apply_delta(
            conn, agent_id, self.policy.FORMAT_ERROR_PENALTY,
            "FORMAT_ERROR_PENALTY", reason, task_id=task_id,
        )

    def penalize_bad_extraction(
        self, conn: sqlite3.Connection, agent_id: str, task_id: str, reason: str,
    ) -> dict[str, Any]:
        return self.apply_delta(
            conn, agent_id, self.policy.INACCURATE_EXTRACTION_PENALTY,
            "INACCURATE_EXTRACTION_PENALTY", reason, task_id=task_id,
        )

    def quarantine_tampering(
        self, conn: sqlite3.Connection, agent_id: str, task_id: str, reason: str,
    ) -> dict[str, Any]:
        return self.apply_delta(
            conn, agent_id, self.policy.INACCURATE_EXTRACTION_PENALTY,
            "TAMPERING_QUARANTINE", reason, task_id=task_id, force_quarantine=True,
        )

    def penalize_impersonation(
        self, conn: sqlite3.Connection, agent_id: str, task_id: str, reason: str,
    ) -> dict[str, Any]:
        result = self.apply_delta(
            conn, agent_id, self.policy.AUTHENTICATED_IMPERSONATION_PENALTY,
            "AUTHENTICATED_IMPERSONATION_PENALTY", reason, task_id=task_id,
        )
        self.audit.log(
            conn,
            "ADMIN_REVIEW_FLAGGED",
            actor_id=agent_id,
            task_id=task_id,
            details={
                "agent_id": agent_id,
                "reason": reason,
                "new_score": result["new_score"],
                "status": result["status"],
            },
        )
        return result

    def penalize_review_abuse(
        self, conn: sqlite3.Connection, agent_id: str, task_id: str | None, reason: str,
    ) -> dict[str, Any]:
        return self.apply_delta(
            conn, agent_id, self.policy.REVIEW_ABUSE_PENALTY,
            "REVIEW_ABUSE_PENALTY", reason, task_id=task_id,
        )

    def issue_review_token(
        self,
        conn: sqlite3.Connection,
        task_id: str,
        attempt_id: int,
        reviewer_id: str,
        target_id: str,
    ) -> str:
        raw_token = secrets.token_urlsafe(32)
        conn.execute(
            """
            INSERT INTO review_tokens (token_hash, task_id, attempt_id, reviewer_id, target_id, used, created_at)
            VALUES (?, ?, ?, ?, ?, 0, ?)
            """,
            (self._hash_token(raw_token), task_id, int(attempt_id), reviewer_id, target_id, utc_now_iso()),
        )
        return raw_token

    def submit_review(
        self,
        conn: sqlite3.Connection,
        reviewer_id: str,
        submission: ReviewSubmission,
        task_id: str | None = None,
        attempt_id: int | None = None,
        penalize_abuse: bool = True,
    ) -> dict[str, Any]:
        eff_task_id = task_id or ""
        eff_attempt_id = int(attempt_id) if attempt_id is not None else 0
        reviewer_row = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (reviewer_id,)).fetchone()
        target_row = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (submission.target_id,)).fetchone()

        def _reject(reason: str, t_id: str, a_id: int) -> dict[str, Any]:
            review_id = self._insert_review(
                conn, t_id, a_id, reviewer_id, submission.target_id,
                submission.stars, 0.0, submission.comment, "rejected", reason,
            )
            self.audit.log(
                conn,
                "REVIEW_REJECTED",
                actor_id=reviewer_id,
                task_id=t_id or None,
                details={
                    "review_id": review_id,
                    "reviewer_id": reviewer_id,
                    "target_id": submission.target_id,
                    "attempt_id": a_id,
                    "stars": submission.stars,
                    "reason": reason,
                },
            )
            abuse_penalty = (
                self.penalize_review_abuse(conn, reviewer_id, t_id or None, f"Review rejected: {reason}")
                if penalize_abuse and reviewer_row is not None and AgentStatus(reviewer_row["status"]) == AgentStatus.ACTIVE
                else None
            )
            return {
                "accepted": False,
                "status": "rejected",
                "review_id": review_id,
                "reason": reason,
                "reviewer_id": reviewer_id,
                "target_id": submission.target_id,
                "task_id": t_id,
                "attempt_id": a_id,
                "stars": submission.stars,
                "weighted_delta": 0.0,
                "abuse_penalty": abuse_penalty,
                "cluster_alert": self.check_cluster_alert(conn, submission.target_id),
            }

        if reviewer_row is None:
            return _reject("unknown_reviewer", eff_task_id, eff_attempt_id)
        if AgentStatus(reviewer_row["status"]) != AgentStatus.ACTIVE:
            return _reject(f"reviewer_{reviewer_row['status']}", eff_task_id, eff_attempt_id)
        if target_row is None:
            return _reject("unknown_target", eff_task_id, eff_attempt_id)
        if reviewer_id == submission.target_id:
            return _reject("self_review", eff_task_id, eff_attempt_id)
        if reviewer_row["owner_id"] == target_row["owner_id"]:
            return _reject("same_owner_review", eff_task_id, eff_attempt_id)

        token_hash = self._hash_token(submission.task_token)
        token_row = conn.execute("SELECT * FROM review_tokens WHERE token_hash = ?", (token_hash,)).fetchone()
        if token_row is None:
            return _reject("invalid_token", eff_task_id, eff_attempt_id)

        token_task_id, token_attempt_id = str(token_row["task_id"]), int(token_row["attempt_id"])
        if task_id is not None and task_id != token_task_id:
            return _reject("token_task_mismatch", token_task_id, token_attempt_id)
        if attempt_id is not None and int(attempt_id) != token_attempt_id:
            return _reject("token_attempt_mismatch", token_task_id, token_attempt_id)
        if token_row["reviewer_id"] != reviewer_id or token_row["target_id"] != submission.target_id:
            return _reject("token_binding_mismatch", token_task_id, token_attempt_id)
        if int(token_row["used"]) != 0:
            return _reject("token_already_used", token_task_id, token_attempt_id)

        if conn.execute(
            "UPDATE review_tokens SET used = 1 WHERE token_hash = ? AND used = 0",
            (token_hash,),
        ).rowcount != 1:
            return _reject("token_already_used", token_task_id, token_attempt_id)

        raw_norm = (submission.stars - 3) / 2.0
        reviewer_weight = min(1.0, float(reviewer_row["trust_score"]) / 100.0) * min(
            1.0, int(reviewer_row["completed_tasks"]) / self.policy.REVIEW_FULL_WEIGHT_TASKS
        )
        prior_reviews = int(
            conn.execute(
                "SELECT COUNT(*) AS cnt FROM reviews WHERE reviewer_id = ? AND target_id = ? AND status = 'accepted'",
                (reviewer_id, submission.target_id),
            ).fetchone()["cnt"]
        )
        pair_discount = 1.0 / (1 + prior_reviews)
        proposed_delta = raw_norm * reviewer_weight * pair_discount

        existing_delta = float(
            conn.execute(
                "SELECT COALESCE(SUM(weighted_delta), 0.0) AS total_delta FROM reviews WHERE task_id = ? AND attempt_id = ? AND target_id = ? AND status = 'accepted'",
                (token_task_id, token_attempt_id, submission.target_id),
            ).fetchone()["total_delta"]
        )
        max_cap = float(self.policy.MAX_COMBINED_REVIEW_DELTA)
        applied_delta = round(max(-max_cap, min(max_cap, existing_delta + proposed_delta)) - existing_delta, 4)

        review_id = self._insert_review(
            conn, token_task_id, token_attempt_id, reviewer_id, submission.target_id,
            submission.stars, applied_delta, submission.comment, "accepted", None,
        )
        trust_update = self.apply_delta(
            conn, submission.target_id, applied_delta, "PEER_REVIEW",
            f"Peer review ({submission.stars}/5) from {reviewer_id}",
            task_id=token_task_id, increment_completed=False,
        )
        self.audit.log(
            conn,
            "REVIEW_ACCEPTED",
            actor_id=reviewer_id,
            task_id=token_task_id,
            details={
                "review_id": review_id,
                "reviewer_id": reviewer_id,
                "target_id": submission.target_id,
                "attempt_id": token_attempt_id,
                "stars": submission.stars,
                "raw_norm": raw_norm,
                "reviewer_weight": round(reviewer_weight, 6),
                "prior_reviews": prior_reviews,
                "pair_discount": round(pair_discount, 6),
                "proposed_delta": round(proposed_delta, 6),
                "weighted_delta": applied_delta,
            },
        )

        return {
            "accepted": True,
            "status": "accepted",
            "review_id": review_id,
            "reviewer_id": reviewer_id,
            "target_id": submission.target_id,
            "task_id": token_task_id,
            "attempt_id": token_attempt_id,
            "stars": submission.stars,
            "raw_norm": raw_norm,
            "reviewer_weight": round(reviewer_weight, 6),
            "prior_reviews": prior_reviews,
            "pair_discount": round(pair_discount, 6),
            "proposed_delta": round(proposed_delta, 6),
            "existing_attempt_delta": round(existing_delta, 4),
            "weighted_delta": applied_delta,
            "trust_update": trust_update,
            "cluster_alert": self.check_cluster_alert(conn, submission.target_id),
        }

    def check_cluster_alert(
        self,
        conn: sqlite3.Connection,
        target_id: str,
    ) -> dict[str, Any] | None:
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=self.policy.SYBIL_CLUSTER_WINDOW_SECONDS)
        rows = conn.execute(
            """
            SELECT r.reviewer_id, r.status, r.created_at,
                   rev.completed_tasks AS reviewer_completed_tasks,
                   rev.owner_id AS reviewer_owner_id,
                   tgt.owner_id AS target_owner_id
            FROM reviews r
            LEFT JOIN agents rev ON rev.agent_id = r.reviewer_id
            LEFT JOIN agents tgt ON tgt.agent_id = r.target_id
            WHERE r.target_id = ?
            """,
            (target_id,),
        ).fetchall()

        suspicious = rejected = zero_task = same_owner = 0
        reviewers: set[str] = set()
        for row in rows:
            try:
                if _parse_utc_iso(str(row["created_at"])) < cutoff:
                    continue
            except (ValueError, TypeError):
                continue

            is_rejected = row["status"] == "rejected"
            is_zero = row["reviewer_completed_tasks"] is not None and int(row["reviewer_completed_tasks"]) == 0
            is_same = (
                row["reviewer_owner_id"] is not None
                and row["target_owner_id"] is not None
                and row["reviewer_owner_id"] == row["target_owner_id"]
            )
            if is_rejected or is_zero or is_same:
                suspicious += 1
                reviewers.add(str(row["reviewer_id"]))
                rejected += int(is_rejected)
                zero_task += int(is_zero)
                same_owner += int(is_same)

        if suspicious < self.policy.SYBIL_CLUSTER_MIN_COUNT:
            return None

        alert = {
            "target_id": target_id,
            "suspicious_review_count": suspicious,
            "rejected_count": rejected,
            "zero_task_count": zero_task,
            "same_owner_count": same_owner,
            "window_seconds": self.policy.SYBIL_CLUSTER_WINDOW_SECONDS,
            "reviewers": sorted(reviewers),
        }
        self.audit.log(conn, "SYBIL_CLUSTER_ALERT", actor_id=None, task_id=None, details=alert)
        return alert
