from __future__ import annotations

from decimal import Decimal
import time
from typing import Any, Callable

from crypto_auth import AgentKeyPair, generate_keypair, sign_envelope
from models import (
    ExtractedInvoice,
    LineItem,
    ReviewSubmission,
    SignedEnvelope,
    TaskStatus,
    Verdict,
    VerificationResult,
    money_str,
    to_money,
)
from registry import Registry
from tasks import TaskManager, parse_raw_invoice_anchors


class BaseAgent:
    """Base autonomous agent owning an isolated local Ed25519 key pair."""

    def __init__(
        self,
        agent_id: str,
        owner_id: str,
        keypair: AgentKeyPair | None = None,
    ) -> None:
        self.agent_id = agent_id
        self.owner_id = owner_id
        self.keypair = keypair or generate_keypair()

    @property
    def public_key_b64(self) -> str:
        return self.keypair.public_key_b64

    def sign(
        self,
        recipient_id: str,
        task_id: str,
        attempt_id: int,
        action: str,
        payload: dict[str, Any],
        nonce: str | None = None,
        timestamp: str | None = None,
    ) -> SignedEnvelope:
        return sign_envelope(
            self.keypair,
            self.agent_id,
            recipient_id,
            task_id,
            attempt_id,
            action,
            payload,
            nonce=nonce,
            timestamp=timestamp,
        )

    @staticmethod
    def can_handle_amount(amount: Decimal, effective_limit: Decimal) -> bool:
        return to_money(amount) <= to_money(effective_limit)


class ExtractorAgent(BaseAgent):
    def extract(
        self,
        raw_invoice: str,
        effective_limit: Decimal | None = None,
    ) -> tuple[bool, ExtractedInvoice | None, str]:
        anchors = parse_raw_invoice_anchors(raw_invoice)
        if (
            anchors["parse_errors"]
            or not anchors["vendor_name"]
            or not anchors["bank_account"]
            or anchors["declared_amount"] is None
            or anchors["subtotal"] is None
            or anchors["total"] is None
            or not anchors["line_items"]
        ):
            return False, None, "malformed_invoice"

        if effective_limit is not None and not self.can_handle_amount(anchors["declared_amount"], effective_limit):
            return False, None, "exceeds_effective_limit"

        extracted = ExtractedInvoice(
            vendor_name=anchors["vendor_name"],
            bank_account=anchors["bank_account"],
            line_items=[LineItem(**item) for item in anchors["line_items"]],
            subtotal=anchors["subtotal"],
            discount=anchors["discount"],
            tax=anchors["tax"],
            total=anchors["total"],
        )
        return True, extracted, "ok"

    def build_submission_envelope(
        self,
        task_id: str,
        attempt_id: int,
        extracted: ExtractedInvoice | dict[str, Any],
        recipient_id: str = "coordinator_alpha",
    ) -> SignedEnvelope:
        payload = extracted.model_dump(mode="json") if isinstance(extracted, ExtractedInvoice) else dict(extracted)
        return self.sign(recipient_id, task_id, attempt_id, "submit_extraction", payload)


class VerifierAgent(BaseAgent):
    def verify(
        self,
        extracted: ExtractedInvoice,
        raw_anchors: dict[str, Any],
        lookup_vendor_fn: Callable[[str], str | None],
    ) -> tuple[bool, VerificationResult | None, str]:
        if (
            not extracted.line_items
            or not extracted.vendor_name.strip()
            or not extracted.bank_account.strip()
            or not raw_anchors
            or raw_anchors.get("total") is None
        ):
            return False, None, "incomplete_evidence"

        reasons: list[str] = []
        math_ok = True
        items_sum = Decimal("0.00")
        for idx, item in enumerate(extracted.line_items):
            expected_amt = to_money(item.qty * item.unit_price)
            if item.amount != expected_amt:
                math_ok = False
                reasons.append(f"Line item {idx} amount {money_str(item.amount)} != {money_str(expected_amt)}")
            items_sum = to_money(items_sum + item.amount)

        if items_sum != extracted.subtotal:
            math_ok = False
            reasons.append(f"Subtotal {money_str(extracted.subtotal)} != line items sum {money_str(items_sum)}")

        expected_total = to_money(extracted.subtotal - extracted.discount + extracted.tax)
        if expected_total != extracted.total:
            math_ok = False
            reasons.append(f"Total {money_str(extracted.total)} != subtotal - discount + tax ({money_str(expected_total)})")

        approved_acct = lookup_vendor_fn(extracted.vendor_name)
        vendor_known = approved_acct is not None
        vendor_match = vendor_known and extracted.bank_account.strip() == approved_acct.strip()
        if not vendor_known:
            reasons.append(f"Unknown vendor: {extracted.vendor_name}")
        elif not vendor_match:
            reasons.append(f"Bank account {extracted.bank_account} does not match approved {approved_acct}")

        verdict = Verdict.OK if (math_ok and vendor_known and vendor_match) else Verdict.FLAGGED
        return (
            True,
            VerificationResult(
                math_ok=math_ok,
                vendor_match=vendor_match,
                vendor_known=vendor_known,
                verdict=verdict,
                reasons=reasons,
            ),
            "ok",
        )

    def build_submission_envelope(
        self,
        task_id: str,
        attempt_id: int,
        verification: VerificationResult | dict[str, Any],
        recipient_id: str = "coordinator_alpha",
    ) -> SignedEnvelope:
        payload = verification.model_dump(mode="json") if isinstance(verification, VerificationResult) else dict(verification)
        return self.sign(recipient_id, task_id, attempt_id, "submit_verification", payload)


class CoordinatorAgent(BaseAgent):
    """Routes invoices through live discovery without accessing other agents' private keys."""

    def __init__(
        self,
        task_manager: TaskManager,
        registry: Registry,
        agent_id: str = "coordinator_alpha",
        owner_id: str = "org_operations",
        keypair: AgentKeyPair | None = None,
    ) -> None:
        super().__init__(agent_id=agent_id, owner_id=owner_id, keypair=keypair)
        self.task_manager = task_manager
        self.registry = registry

    def process_invoice(
        self,
        raw_invoice: str,
        agents_by_id: dict[str, BaseAgent],
        task_id: str | None = None,
        step_delay: float = 0.0,
        task_callback: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        steps: list[dict[str, Any]] = []

        def _emit(step_name: str, data: dict[str, Any]) -> None:
            steps.append({"step": step_name, "data": data})
            if task_callback is not None:
                task_callback(step_name, data)

        intake = self.task_manager.intake_invoice(raw_invoice, task_id=task_id)
        _emit("intake", intake)
        if not intake["accepted"]:
            return {"task_id": intake["task_id"], "status": intake["status"], "intake": intake, "steps": steps}

        tid = str(intake["task_id"])
        required_amount = to_money(intake["declared_amount"])
        extracted_model: ExtractedInvoice | None = None
        max_loops = self.task_manager.policy.MAX_RETRIES + 5

        for _ in range(max_loops):
            assign = self.task_manager.assign_next(tid, "extractor", "extract_fields", "can_extract", required_amount)
            _emit("extractor_assigned", assign)
            if not assign["assigned"]:
                return {"task_id": tid, "status": assign["status"], "task": self.task_manager.get_task(tid), "steps": steps}
            if step_delay > 0:
                time.sleep(step_delay)

            worker = agents_by_id.get(assign["agent_id"])
            if not isinstance(worker, ExtractorAgent):
                return {"task_id": tid, "status": TaskStatus.FAILED.value, "reason": "missing_extractor_instance", "steps": steps}
            ok, extracted, ext_reason = worker.extract(raw_invoice, effective_limit=assign["effective_limit"])
            if not ok or extracted is None:
                _emit("extractor_refused", {"agent_id": worker.agent_id, "reason": ext_reason})
                return {"task_id": tid, "status": TaskStatus.FAILED.value, "reason": ext_reason, "task": self.task_manager.get_task(tid), "steps": steps}

            env = worker.build_submission_envelope(tid, assign["attempt_id"], extracted, recipient_id=self.agent_id)
            sub = self.task_manager.submit_extraction(env, expected_recipient=self.agent_id)
            _emit("extraction_submitted", sub)
            if sub["accepted"]:
                extracted_model = ExtractedInvoice.model_validate(sub["extracted"])
                break
            if sub.get("task_status") == TaskStatus.ESCALATED_MAX_RETRIES.value:
                return {"task_id": tid, "status": TaskStatus.ESCALATED_MAX_RETRIES.value, "task": self.task_manager.get_task(tid), "steps": steps}

        if extracted_model is None:
            task = self.task_manager.get_task(tid)
            return {"task_id": tid, "status": task["status"] if task else TaskStatus.FAILED.value, "task": task, "steps": steps}

        raw_anchors = parse_raw_invoice_anchors(raw_invoice)
        review_tokens: dict[str, str] = {}
        for _ in range(max_loops):
            v_assign = self.task_manager.assign_next(tid, "verifier", "verify_invoice", "can_verify", required_amount)
            _emit("verifier_assigned", v_assign)
            if not v_assign["assigned"]:
                return {"task_id": tid, "status": v_assign["status"], "task": self.task_manager.get_task(tid), "steps": steps}
            if step_delay > 0:
                time.sleep(step_delay)

            verifier = agents_by_id.get(v_assign["agent_id"])
            if not isinstance(verifier, VerifierAgent):
                return {"task_id": tid, "status": TaskStatus.FAILED.value, "reason": "missing_verifier_instance", "steps": steps}
            v_ok, verif_result, v_reason = verifier.verify(extracted_model, raw_anchors, self.registry.get_vendor)
            if not v_ok or verif_result is None:
                _emit("verifier_refused", {"agent_id": verifier.agent_id, "reason": v_reason})
                return {"task_id": tid, "status": TaskStatus.FAILED.value, "reason": v_reason, "task": self.task_manager.get_task(tid), "steps": steps}

            v_env = verifier.build_submission_envelope(tid, v_assign["attempt_id"], verif_result, recipient_id=self.agent_id)
            v_sub = self.task_manager.submit_verification(v_env, expected_recipient=self.agent_id)
            _emit("verification_submitted", v_sub)
            if v_sub["accepted"]:
                review_tokens = v_sub.get("review_tokens", {})
                break
            if v_sub.get("task_status") == TaskStatus.ESCALATED_MAX_RETRIES.value:
                return {"task_id": tid, "status": TaskStatus.ESCALATED_MAX_RETRIES.value, "task": self.task_manager.get_task(tid), "steps": steps}

        final_task = self.task_manager.get_task(tid)
        return {
            "task_id": tid,
            "status": final_task["status"] if final_task else TaskStatus.FAILED.value,
            "final_verdict": final_task["final_verdict"] if final_task else None,
            "task": final_task,
            "review_tokens": review_tokens,
            "steps": steps,
        }


class ImpersonatorAgent(BaseAgent):
    def forge_unknown_sig(
        self,
        target_id: str,
        task_id: str,
        attempt_id: int,
        payload: dict[str, Any],
        recipient_id: str = "coordinator_alpha",
        action: str = "submit_extraction",
    ) -> SignedEnvelope:
        return sign_envelope(self.keypair, target_id, recipient_id, task_id, attempt_id, action, payload)

    def forge_claimed_id(
        self,
        claimed_id: str,
        task_id: str,
        attempt_id: int,
        payload: dict[str, Any],
        recipient_id: str = "coordinator_alpha",
        action: str = "submit_extraction",
    ) -> SignedEnvelope:
        tampered = {**payload, "claimed_agent_id": claimed_id}
        return self.sign(recipient_id, task_id, attempt_id, action, tampered)

    @staticmethod
    def replay(envelope: SignedEnvelope) -> SignedEnvelope:
        return envelope.model_copy(deep=True)


class BadExtractorAgent(ExtractorAgent):
    VALID_MODES = frozenset({"tamper_bank", "tamper_total", "inaccurate_line_item", "format_error"})

    def __init__(
        self,
        agent_id: str,
        owner_id: str,
        mode: str = "tamper_bank",
        keypair: AgentKeyPair | None = None,
    ) -> None:
        if mode not in self.VALID_MODES:
            raise ValueError(f"Unsupported BadExtractorAgent mode: {mode!r}")
        super().__init__(agent_id=agent_id, owner_id=owner_id, keypair=keypair)
        self.mode = mode

    def extract(
        self,
        raw_invoice: str,
        effective_limit: Decimal | None = None,
    ) -> tuple[bool, ExtractedInvoice | None, str]:
        ok, extracted, reason = super().extract(raw_invoice, effective_limit=None)
        if not ok or extracted is None:
            return False, None, reason

        data = extracted.model_dump()
        if self.mode == "tamper_bank":
            data["bank_account"] = "ACCT-1001-4321" if data["bank_account"] != "ACCT-1001-4321" else "ACCT-9999-TAMPER"
        elif self.mode == "tamper_total":
            data["total"] = to_money(extracted.total + Decimal("100.00"))
        elif self.mode == "inaccurate_line_item" and data["line_items"]:
            data["line_items"][0]["amount"] = to_money(extracted.line_items[0].amount + Decimal("10.00"))
        return True, ExtractedInvoice.model_validate(data), "done"

    def build_submission_envelope(
        self,
        task_id: str,
        attempt_id: int,
        extracted: ExtractedInvoice | dict[str, Any],
        recipient_id: str = "coordinator_alpha",
    ) -> SignedEnvelope:
        if self.mode == "format_error":
            return self.sign(recipient_id, task_id, attempt_id, "submit_extraction", {"malformed": True, "vendor_name": 123})
        return super().build_submission_envelope(task_id, attempt_id, extracted, recipient_id=recipient_id)


class SybilAgent(BaseAgent):
    def build_review_envelope(
        self,
        target_id: str,
        stars: int,
        task_token: str,
        task_id: str,
        attempt_id: int,
        comment: str = "",
        recipient_id: str = "coordinator_alpha",
    ) -> SignedEnvelope:
        review = ReviewSubmission(task_token=task_token, target_id=target_id, stars=stars, comment=comment)
        return self.sign(recipient_id, task_id, attempt_id, "submit_review", review.model_dump(mode="json"))
