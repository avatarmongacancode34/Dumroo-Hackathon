from __future__ import annotations

from decimal import Decimal
import json
import sqlite3
from typing import Any, Callable
import uuid

from pydantic import ValidationError

from audit import AuditLogger
from config import TrustPolicy
from crypto_auth import canonical_json, utc_now_iso
from db import Database
from models import (
    AgentStatus,
    AttemptStatus,
    ExtractedInvoice,
    ReviewSubmission,
    SignedEnvelope,
    TaskStatus,
    Verdict,
    VerificationResult,
    money_str,
    to_money,
)
from registry import Registry
from trust import TrustEngine


def _parse_money_token(raw: str) -> Decimal:
    cleaned = raw.strip()
    if cleaned.startswith("$"):
        cleaned = cleaned[1:].strip()
    if not cleaned:
        raise ValueError("empty monetary token")
    value = to_money(cleaned)
    if value < Decimal("0.00"):
        raise ValueError("negative monetary token")
    return value


def parse_raw_invoice_anchors(raw_invoice: str) -> dict[str, Any]:
    """Parse standardized plain-text invoice headers and line items into Decimal anchors."""
    anchors: dict[str, Any] = {
        "invoice_id": None,
        "vendor_name": None,
        "bank_account": None,
        "declared_amount": None,
        "declared_amount_error": None,
        "subtotal": None,
        "discount": Decimal("0.00"),
        "tax": Decimal("0.00"),
        "total": None,
        "total_error": None,
        "line_items": [],
        "parse_errors": [],
    }
    declared_values: list[str] = []
    total_values: list[str] = []

    for line in raw_invoice.splitlines():
        stripped = line.strip()
        if not stripped or ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        k, v = key.strip().upper(), val.strip()
        if k in ("INVOICE_ID", "INVOICE"):
            anchors["invoice_id"] = v
        elif k in ("VENDOR", "VENDOR_NAME"):
            anchors["vendor_name"] = v
        elif k in ("BANK_ACCOUNT", "BANK"):
            anchors["bank_account"] = v
        elif k == "DECLARED_AMOUNT":
            declared_values.append(v)
        elif k == "TOTAL":
            total_values.append(v)
        elif k in ("SUBTOTAL", "DISCOUNT", "TAX"):
            try:
                anchors[k.lower()] = _parse_money_token(v)
            except ValueError:
                anchors["parse_errors"].append(f"malformed_{k.lower()}")
        elif k in ("LINE_ITEM", "ITEM"):
            parts = [p.strip() for p in v.split("|")]
            if len(parts) != 4:
                anchors["parse_errors"].append("malformed_line_item")
                continue
            try:
                anchors["line_items"].append({
                    "description": parts[0],
                    "qty": Decimal(parts[1]),
                    "unit_price": _parse_money_token(parts[2]),
                    "amount": _parse_money_token(parts[3]),
                })
            except Exception:
                anchors["parse_errors"].append("malformed_line_item")

    if not declared_values:
        anchors["declared_amount_error"] = "missing_declared_amount"
    elif len(declared_values) > 1:
        anchors["declared_amount_error"] = "duplicate_declared_amount"
    else:
        try:
            anchors["declared_amount"] = _parse_money_token(declared_values[0])
        except ValueError:
            anchors["declared_amount_error"] = "malformed_declared_amount"

    if not total_values:
        anchors["total_error"] = "missing_total"
    elif len(total_values) > 1:
        anchors["total_error"] = "duplicate_total"
    else:
        try:
            anchors["total"] = _parse_money_token(total_values[0])
        except ValueError:
            anchors["total_error"] = "malformed_total"
            anchors["parse_errors"].append("malformed_total")
    return anchors


def check_extraction_fidelity(raw_invoice: str, extracted: ExtractedInvoice) -> tuple[bool, str, str]:
    """Compare extracted fields verbatim against raw invoice anchors."""
    anchors = parse_raw_invoice_anchors(raw_invoice)
    raw_bank, raw_total, declared = anchors["bank_account"], anchors["total"], anchors["declared_amount"]

    if raw_bank is None or extracted.bank_account.strip() != raw_bank.strip():
        return False, "tamper", f"bank_account tampered: expected {raw_bank!r}, got {extracted.bank_account!r}"
    if raw_total is not None and extracted.total != raw_total:
        return False, "tamper", f"total tampered: expected {money_str(raw_total)}, got {money_str(extracted.total)}"
    if declared is not None and extracted.total != declared:
        return False, "tamper", f"total differs from DECLARED_AMOUNT: expected {money_str(declared)}, got {money_str(extracted.total)}"
    if raw_total is not None and declared is not None and raw_total != declared:
        return False, "tamper", f"raw total {money_str(raw_total)} differs from DECLARED_AMOUNT {money_str(declared)}"

    if anchors["vendor_name"] is None or extracted.vendor_name.strip() != anchors["vendor_name"].strip():
        return False, "inaccurate", f"vendor_name mismatch: expected {anchors['vendor_name']!r}"
    for field in ("subtotal", "discount", "tax"):
        if anchors[field] is not None and getattr(extracted, field) != anchors[field]:
            return False, "inaccurate", f"{field} mismatch: expected {money_str(anchors[field])}"

    raw_items = anchors["line_items"]
    if len(extracted.line_items) != len(raw_items):
        return False, "inaccurate", f"line_items count mismatch: expected {len(raw_items)}, got {len(extracted.line_items)}"
    for idx, (ext_item, raw_item) in enumerate(zip(extracted.line_items, raw_items)):
        if (
            ext_item.description.strip() != raw_item["description"].strip()
            or ext_item.qty != raw_item["qty"]
            or ext_item.unit_price != raw_item["unit_price"]
            or ext_item.amount != raw_item["amount"]
        ):
            return False, "inaccurate", f"line_item[{idx}] mismatch vs raw invoice"
    return True, "ok", "ok"


def check_verdict_consistency(result: VerificationResult) -> tuple[bool, str]:
    expected = Verdict.OK if (result.math_ok and result.vendor_known and result.vendor_match) else Verdict.FLAGGED
    if result.verdict != expected:
        return False, f"verdict {result.verdict.value} inconsistent with checks (expected {expected.value})"
    return True, "ok"


class TaskManager:
    def __init__(
        self,
        db: Database,
        registry: Registry,
        trust: TrustEngine,
        audit: AuditLogger,
        policy: type[TrustPolicy] = TrustPolicy,
    ) -> None:
        self.db, self.registry, self.trust, self.audit, self.policy = db, registry, trust, audit, policy

    def intake_invoice(self, raw_invoice: str, task_id: str | None = None) -> dict[str, Any]:
        with self.db.transaction() as conn:
            coord = self.registry.get_agent("coordinator_alpha", conn=conn)
            if coord is None or coord.status != AgentStatus.ACTIVE:
                reason = f"coordinator_{coord.status.value if coord else 'missing'}"
                self.audit.log(conn, "INTAKE_BLOCKED", actor_id="coordinator_alpha", task_id=task_id, details={"reason": reason})
                return {"accepted": False, "task_id": task_id, "status": "blocked", "reason": reason}

            tid, now = task_id or f"task-{uuid.uuid4().hex[:10]}", utc_now_iso()
            anchors = parse_raw_invoice_anchors(raw_invoice)
            decl_str = money_str(anchors["declared_amount"]) if anchors["declared_amount"] is not None else None
            total_str = money_str(anchors["total"]) if anchors["total"] is not None else None
            triage_reason: str | None = None
            if anchors["declared_amount"] is None:
                triage_reason = anchors["declared_amount_error"] or "invalid_declared_amount"
            elif anchors["total"] is None:
                triage_reason = anchors["total_error"] or "invalid_total"
            elif anchors["declared_amount"] != anchors["total"]:
                triage_reason = f"declared_amount_total_mismatch: DECLARED_AMOUNT={decl_str} != TOTAL={total_str}"

            if triage_reason is not None:
                conn.execute(
                    "INSERT INTO tasks (task_id, raw_invoice, declared_amount, status, reason, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (tid, raw_invoice, decl_str, TaskStatus.MANUAL_TRIAGE.value, triage_reason, now, now),
                )
                self.audit.log(
                    conn, "MANUAL_TRIAGE", actor_id="coordinator_alpha", task_id=tid,
                    details={"reason": triage_reason, "declared_amount": decl_str, "total": total_str},
                )
                return {"accepted": False, "task_id": tid, "status": TaskStatus.MANUAL_TRIAGE.value, "declared_amount": decl_str, "reason": triage_reason}

            conn.execute(
                "INSERT INTO tasks (task_id, raw_invoice, declared_amount, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                (tid, raw_invoice, decl_str, TaskStatus.INTAKE.value, now, now),
            )
            self.audit.log(conn, "TASK_INTAKE", actor_id="coordinator_alpha", task_id=tid, details={"declared_amount": decl_str, "invoice_id": anchors["invoice_id"]})
            return {"accepted": True, "task_id": tid, "status": TaskStatus.INTAKE.value, "declared_amount": decl_str, "reason": None}

    def assign_next(
        self, task_id: str, role: str, capability: str, required_permission: str, required_amount: Decimal | None,
    ) -> dict[str, Any]:
        with self.db.transaction() as conn:
            task_row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            if task_row is None:
                raise ValueError(f"Unknown task_id: {task_id!r}")

            excluded = set(json.loads(task_row["excluded_agents_json"]))
            discovery = self.registry.discover(
                capability=capability, required_permission=required_permission,
                required_amount=required_amount, exclude_ids=excluded, conn=conn,
            )
            now = utc_now_iso()
            self.audit.log(
                conn, "DISCOVERED", actor_id="coordinator_alpha", task_id=task_id,
                details={
                    "role": role, "capability": capability,
                    "required_amount": money_str(required_amount) if required_amount is not None else None,
                    "decisions": discovery["decisions"],
                },
            )
            selected = discovery["selected"]
            if selected is None:
                conn.execute("UPDATE tasks SET status = ?, reason = ?, updated_at = ? WHERE task_id = ?", (TaskStatus.ESCALATED_NO_AGENT.value, f"no_eligible_{role}", now, task_id))
                self.audit.log(conn, "ESCALATED_NO_AGENT", actor_id="coordinator_alpha", task_id=task_id, details={"role": role, "decisions": discovery["decisions"]})
                return {"assigned": False, "task_id": task_id, "status": TaskStatus.ESCALATED_NO_AGENT.value, "discovery": discovery}

            attempt_id = int(task_row["current_attempt_id"]) + 1
            conn.execute(
                "INSERT INTO task_attempts (task_id, attempt_id, agent_id, role, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (task_id, attempt_id, selected.agent_id, role, AttemptStatus.ASSIGNED.value, now, now),
            )
            if role == "extractor":
                conn.execute("UPDATE tasks SET current_extractor_id = ?, current_attempt_id = ?, status = ?, updated_at = ? WHERE task_id = ?", (selected.agent_id, attempt_id, TaskStatus.ASSIGNED.value, now, task_id))
            else:
                conn.execute("UPDATE tasks SET current_verifier_id = ?, current_attempt_id = ?, updated_at = ? WHERE task_id = ?", (selected.agent_id, attempt_id, now, task_id))
            self.audit.log(conn, "TASK_ASSIGNED", actor_id="coordinator_alpha", task_id=task_id, details={"role": role, "agent_id": selected.agent_id, "attempt_id": attempt_id, "decisions": discovery["decisions"]})
            return {
                "assigned": True, "task_id": task_id, "attempt_id": attempt_id,
                "agent_id": selected.agent_id, "agent": selected,
                "effective_limit": self.policy.effective_limit(selected.trust_score, selected.permanent_max_amount_scope),
                "discovery": discovery,
            }

    def revoke_active_attempts(self, agent_id: str, reason: str, conn: sqlite3.Connection | None = None) -> int:
        def _run(tx: sqlite3.Connection) -> int:
            rows = tx.execute("SELECT task_id, attempt_id FROM task_attempts WHERE agent_id = ? AND status = ?", (agent_id, AttemptStatus.ASSIGNED.value)).fetchall()
            if not rows:
                return 0
            cur = tx.execute(
                "UPDATE task_attempts SET status = ?, failure_reason = ?, updated_at = ? WHERE agent_id = ? AND status = ?",
                (AttemptStatus.REVOKED.value, reason, utc_now_iso(), agent_id, AttemptStatus.ASSIGNED.value),
            )
            self.audit.log(
                tx, "ATTEMPTS_REVOKED", actor_id="admin",
                details={"agent_id": agent_id, "revoked_count": cur.rowcount, "attempts": [dict(r) for r in rows], "reason": reason},
            )
            return int(cur.rowcount)

        if conn is not None:
            return _run(conn)
        with self.db.transaction() as tx:
            return _run(tx)

    def _authenticate(
        self, conn: sqlite3.Connection, envelope: SignedEnvelope, expected_recipient: str, expected_action: str,
    ) -> tuple[Any | None, dict[str, Any] | None]:
        ok, reason, agent = self.registry.verify_and_consume_envelope(
            envelope, conn, expected_recipient=expected_recipient, expected_action=expected_action,
        )
        if ok and agent is not None:
            return agent, None
        if reason == "identity_mismatch" and agent is not None:
            penalty = self.trust.penalize_impersonation(conn, agent.agent_id, envelope.task_id, f"Authenticated identity mismatch on {expected_action}")
            return None, {"accepted": False, "reason": reason, "penalized_agent": agent.agent_id, "trust_update": penalty}
        return None, {"accepted": False, "reason": reason}

    def _reject_attempt(
        self, conn: sqlite3.Connection, task_row: sqlite3.Row, attempt_id: int, agent_id: str, role: str,
        failure_reason: str, payload: dict[str, Any], penalty_fn: Callable[[], dict[str, Any]],
    ) -> dict[str, Any]:
        task_id, now = str(task_row["task_id"]), utc_now_iso()
        conn.execute(
            "UPDATE task_attempts SET status = ?, failure_reason = ?, output_json = ?, updated_at = ? WHERE task_id = ? AND attempt_id = ? AND status = ?",
            (AttemptStatus.REJECTED.value, failure_reason, canonical_json(payload).decode("ascii"), now, task_id, attempt_id, AttemptStatus.ASSIGNED.value),
        )
        excluded = sorted(set(json.loads(task_row["excluded_agents_json"])) | {agent_id})
        trust_update = penalty_fn()
        failed_count = int(conn.execute("SELECT COUNT(*) AS cnt FROM task_attempts WHERE task_id = ? AND role = ? AND status = ?", (task_id, role, AttemptStatus.REJECTED.value)).fetchone()["cnt"])
        if failed_count >= self.policy.MAX_RETRIES + 1:
            new_status = TaskStatus.ESCALATED_MAX_RETRIES.value
            self.audit.log(conn, "ESCALATED_MAX_RETRIES", actor_id="coordinator_alpha", task_id=task_id, details={"role": role, "failed_count": failed_count, "reason": failure_reason})
        else:
            new_status = str(task_row["status"])
        conn.execute("UPDATE tasks SET status = ?, excluded_agents_json = ?, reason = ?, updated_at = ? WHERE task_id = ?", (new_status, canonical_json(excluded).decode("ascii"), failure_reason, now, task_id))
        return {"accepted": False, "reason": failure_reason, "task_status": new_status, "trust_update": trust_update, "retryable": new_status != TaskStatus.ESCALATED_MAX_RETRIES.value}

    def submit_extraction(self, envelope: SignedEnvelope, expected_recipient: str = "coordinator_alpha") -> dict[str, Any]:
        with self.db.transaction() as conn:
            agent, err = self._authenticate(conn, envelope, expected_recipient, "submit_extraction")
            if err is not None:
                return err
            attempt = conn.execute(
                "SELECT * FROM task_attempts WHERE task_id = ? AND attempt_id = ? AND agent_id = ? AND role = 'extractor' AND status = ?",
                (envelope.task_id, envelope.attempt_id, agent.agent_id, AttemptStatus.ASSIGNED.value),
            ).fetchone()
            if attempt is None:
                self.audit.log(conn, "STALE_SUBMISSION_REJECTED", actor_id=agent.agent_id, task_id=envelope.task_id, details={"attempt_id": envelope.attempt_id, "role": "extractor"})
                return {"accepted": False, "reason": "stale_or_unassigned_attempt"}

            task_row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (envelope.task_id,)).fetchone()
            try:
                extracted = ExtractedInvoice.model_validate(envelope.payload)
            except ValidationError as exc:
                msg = f"format_error: {exc.errors()[0]['msg']}"
                return self._reject_attempt(conn, task_row, envelope.attempt_id, agent.agent_id, "extractor", msg, envelope.payload, lambda: self.trust.penalize_format_error(conn, agent.agent_id, envelope.task_id, msg))

            ok, severity, f_reason = check_extraction_fidelity(str(task_row["raw_invoice"]), extracted)
            if not ok:
                pen = (lambda: self.trust.quarantine_tampering(conn, agent.agent_id, envelope.task_id, f_reason)) if severity == "tamper" else (lambda: self.trust.penalize_bad_extraction(conn, agent.agent_id, envelope.task_id, f_reason))
                return self._reject_attempt(conn, task_row, envelope.attempt_id, agent.agent_id, "extractor", f_reason, envelope.payload, pen)

            now, extracted_json = utc_now_iso(), canonical_json(extracted).decode("ascii")
            conn.execute("UPDATE task_attempts SET status = ?, output_json = ?, updated_at = ? WHERE task_id = ? AND attempt_id = ? AND status = ?", (AttemptStatus.ACCEPTED.value, extracted_json, now, envelope.task_id, envelope.attempt_id, AttemptStatus.ASSIGNED.value))
            conn.execute("UPDATE tasks SET status = ?, extracted_json = ?, reason = NULL, updated_at = ? WHERE task_id = ?", (TaskStatus.EXTRACTED.value, extracted_json, now, envelope.task_id))
            trust_update = self.trust.reward_verified_task(conn, agent.agent_id, envelope.task_id, "Accurate extraction verified")
            self.audit.log(conn, "EXTRACTION_ACCEPTED", actor_id=agent.agent_id, task_id=envelope.task_id, details={"attempt_id": envelope.attempt_id, "total": money_str(extracted.total)})
            return {"accepted": True, "reason": "ok", "task_status": TaskStatus.EXTRACTED.value, "extracted": extracted.model_dump(mode="json"), "trust_update": trust_update}

    def submit_verification(self, envelope: SignedEnvelope, expected_recipient: str = "coordinator_alpha") -> dict[str, Any]:
        with self.db.transaction() as conn:
            agent, err = self._authenticate(conn, envelope, expected_recipient, "submit_verification")
            if err is not None:
                return err
            attempt = conn.execute(
                "SELECT * FROM task_attempts WHERE task_id = ? AND attempt_id = ? AND agent_id = ? AND role = 'verifier' AND status = ?",
                (envelope.task_id, envelope.attempt_id, agent.agent_id, AttemptStatus.ASSIGNED.value),
            ).fetchone()
            if attempt is None:
                self.audit.log(conn, "STALE_SUBMISSION_REJECTED", actor_id=agent.agent_id, task_id=envelope.task_id, details={"attempt_id": envelope.attempt_id, "role": "verifier"})
                return {"accepted": False, "reason": "stale_or_unassigned_attempt"}

            task_row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (envelope.task_id,)).fetchone()
            try:
                verification = VerificationResult.model_validate(envelope.payload)
            except ValidationError as exc:
                msg = f"format_error: {exc.errors()[0]['msg']}"
                return self._reject_attempt(conn, task_row, envelope.attempt_id, agent.agent_id, "verifier", msg, envelope.payload, lambda: self.trust.penalize_format_error(conn, agent.agent_id, envelope.task_id, msg))

            consistent, c_reason = check_verdict_consistency(verification)
            if not consistent:
                return self._reject_attempt(conn, task_row, envelope.attempt_id, agent.agent_id, "verifier", c_reason, envelope.payload, lambda: self.trust.penalize_bad_extraction(conn, agent.agent_id, envelope.task_id, c_reason))

            now, verif_json = utc_now_iso(), canonical_json(verification).decode("ascii")
            conn.execute("UPDATE task_attempts SET status = ?, output_json = ?, updated_at = ? WHERE task_id = ? AND attempt_id = ? AND status = ?", (AttemptStatus.ACCEPTED.value, verif_json, now, envelope.task_id, envelope.attempt_id, AttemptStatus.ASSIGNED.value))
            conn.execute("UPDATE tasks SET status = ?, verification_json = ?, final_verdict = ?, reason = ?, updated_at = ? WHERE task_id = ?", (TaskStatus.DONE.value, verif_json, verification.verdict.value, "; ".join(verification.reasons) or None, now, envelope.task_id))
            trust_update = self.trust.reward_verified_task(conn, agent.agent_id, envelope.task_id, "Accurate verification completed")

            ext = conn.execute("SELECT attempt_id, agent_id FROM task_attempts WHERE task_id = ? AND role = 'extractor' AND status = ? ORDER BY attempt_id DESC LIMIT 1", (envelope.task_id, AttemptStatus.ACCEPTED.value)).fetchone()
            review_tokens = {"coordinator_to_verifier": self.trust.issue_review_token(conn, envelope.task_id, envelope.attempt_id, "coordinator_alpha", agent.agent_id)}
            if ext is not None:
                ext_id, ext_aid = str(ext["agent_id"]), int(ext["attempt_id"])
                review_tokens["coordinator_to_extractor"] = self.trust.issue_review_token(conn, envelope.task_id, ext_aid, "coordinator_alpha", ext_id)
                review_tokens["verifier_to_extractor"] = self.trust.issue_review_token(conn, envelope.task_id, ext_aid, agent.agent_id, ext_id)

            self.audit.log(conn, "TASK_DONE", actor_id=agent.agent_id, task_id=envelope.task_id, details={"attempt_id": envelope.attempt_id, "final_verdict": verification.verdict.value, "reasons": verification.reasons})
            return {"accepted": True, "reason": "ok", "task_status": TaskStatus.DONE.value, "verification": verification.model_dump(mode="json"), "final_verdict": verification.verdict.value, "trust_update": trust_update, "review_tokens": review_tokens}

    def submit_review_envelope(self, envelope: SignedEnvelope, expected_recipient: str = "coordinator_alpha") -> dict[str, Any]:
        with self.db.transaction() as conn:
            agent, err = self._authenticate(conn, envelope, expected_recipient, "submit_review")
            if err is not None:
                return err
            try:
                submission = ReviewSubmission(**envelope.payload)
            except ValidationError as exc:
                return {"accepted": False, "reason": f"invalid_review_payload: {exc.errors()[0]['msg']}"}
            return self.trust.submit_review(conn, agent.agent_id, submission, task_id=envelope.task_id, attempt_id=envelope.attempt_id)

    @staticmethod
    def _hydrate_task(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
        attempts = conn.execute("SELECT * FROM task_attempts WHERE task_id = ? ORDER BY attempt_id ASC", (row["task_id"],)).fetchall()
        return {
            "task_id": row["task_id"],
            "raw_invoice": row["raw_invoice"],
            "declared_amount": row["declared_amount"],
            "status": row["status"],
            "current_extractor_id": row["current_extractor_id"],
            "current_verifier_id": row["current_verifier_id"],
            "current_attempt_id": int(row["current_attempt_id"]),
            "excluded_agents": json.loads(row["excluded_agents_json"]),
            "extracted": json.loads(row["extracted_json"]) if row["extracted_json"] else None,
            "verification": json.loads(row["verification_json"]) if row["verification_json"] else None,
            "final_verdict": row["final_verdict"],
            "reason": row["reason"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "attempts": [
                {
                    "attempt_id": int(a["attempt_id"]), "agent_id": a["agent_id"], "role": a["role"], "status": a["status"],
                    "output": json.loads(a["output_json"]) if a["output_json"] else None,
                    "failure_reason": a["failure_reason"], "created_at": a["created_at"], "updated_at": a["updated_at"],
                }
                for a in attempts
            ],
        }

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            return self._hydrate_task(conn, row) if row is not None else None

    def list_tasks(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute("SELECT * FROM tasks ORDER BY created_at DESC LIMIT ?", (int(limit),)).fetchall()
            return [self._hydrate_task(conn, row) for row in rows]
