from __future__ import annotations

from decimal import Decimal
from pathlib import Path
import threading
from typing import Any
import uuid

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from agents import (
    BadExtractorAgent,
    BaseAgent,
    CoordinatorAgent,
    ExtractorAgent,
    ImpersonatorAgent,
    SybilAgent,
    VerifierAgent,
)
from audit import AuditLogger
from config import TrustPolicy
from db import Database
from models import AgentProfile, AgentStatus, SignedEnvelope, money_str, to_money
from registry import Registry
from tasks import TaskManager
from trust import TrustEngine

STATIC_DIR = Path(__file__).resolve().parent / "static"

SAMPLE_INVOICES: dict[str, str] = {
    "clean_5k": "INVOICE_ID: INV-101\nVENDOR: Acme Supplies Ltd\nBANK_ACCOUNT: ACCT-1001-4321\nDECLARED_AMOUNT: 5000.00\nLINE_ITEM: Office Chairs | 10 | 400.00 | 4000.00\nLINE_ITEM: Standing Desks | 2 | 500.00 | 1000.00\nSUBTOTAL: 5000.00\nDISCOUNT: 0.00\nTAX: 0.00\nTOTAL: 5000.00",
    "clean_70k": "INVOICE_ID: INV-102\nVENDOR: Nordic Paper Co\nBANK_ACCOUNT: ACCT-2002-7788\nDECLARED_AMOUNT: 70000.00\nLINE_ITEM: Bulk Paper Pallets | 140 | 500.00 | 70000.00\nSUBTOTAL: 70000.00\nDISCOUNT: 0.00\nTAX: 0.00\nTOTAL: 70000.00",
    "fraud_5k": "INVOICE_ID: INV-103\nVENDOR: Acme Supplies Ltd\nBANK_ACCOUNT: ACCT-9999-9876\nDECLARED_AMOUNT: 5000.00\nLINE_ITEM: Office Chairs | 10 | 400.00 | 4000.00\nLINE_ITEM: Standing Desks | 2 | 500.00 | 1000.00\nSUBTOTAL: 5000.00\nDISCOUNT: 0.00\nTAX: 0.00\nTOTAL: 5000.00",
    "missing_amount": "INVOICE_ID: INV-104\nVENDOR: Metro Logistics Inc\nBANK_ACCOUNT: ACCT-3003-5544\nLINE_ITEM: Freight Delivery | 1 | 1200.00 | 1200.00\nSUBTOTAL: 1200.00\nDISCOUNT: 0.00\nTAX: 0.00\nTOTAL: 1200.00",
    "clean_500": "INVOICE_ID: INV-105\nVENDOR: Metro Logistics Inc\nBANK_ACCOUNT: ACCT-3003-5544\nDECLARED_AMOUNT: 500.00\nLINE_ITEM: Courier Service | 5 | 100.00 | 500.00\nSUBTOTAL: 500.00\nDISCOUNT: 0.00\nTAX: 0.00\nTOTAL: 500.00",
}


class EnrollAgentRequest(BaseModel):
    agent_id: str
    owner_id: str
    capabilities: list[str]
    permissions: list[str]
    permanent_max_amount_scope: str | Decimal
    trust_score: float | None = None


class StatusUpdateRequest(BaseModel):
    status: AgentStatus
    reason: str = "Admin status update"


class RunTaskRequest(BaseModel):
    raw_invoice: str | None = None
    sample_key: str | None = None
    step_delay: float = Field(default=0.0, ge=0.0, le=30.0)
    run_async: bool = False


def _scen(name: str, attempted: str, response: Any, reputation_change: str, passed: bool) -> dict[str, Any]:
    return {"name": name, "attempted": attempted, "response": response, "reputation_change": reputation_change, "passed": bool(passed)}


class NetworkApp:
    """Thin backend + FastAPI wrapper strictly separating /agent/* and /admin/* routes."""

    def __init__(self, db_path: str | Path = TrustPolicy.DB_PATH, policy: type[TrustPolicy] = TrustPolicy) -> None:
        self.policy = policy
        self.db = Database(db_path)
        self.audit = AuditLogger(self.db)
        self.registry = Registry(self.db, self.audit, policy=policy)
        self.trust = TrustEngine(self.db, self.audit, policy=policy)
        self.tasks = TaskManager(self.db, self.registry, self.trust, self.audit, policy=policy)
        self.agents: dict[str, BaseAgent] = {}
        self.coordinator: CoordinatorAgent
        self.reset()
        self.app = self._build_app()

    def reset(self) -> dict[str, Any]:
        """Reset DB and regenerate fresh local Ed25519 keypairs for the 6 core agents."""
        self.coordinator = CoordinatorAgent(self.tasks, self.registry, "coordinator_alpha", "org_operations")
        self.agents = {
            "coordinator_alpha": self.coordinator,
            "extractor_prime": ExtractorAgent("extractor_prime", "org_doc_services"),
            "extractor_standard": ExtractorAgent("extractor_standard", "org_ap_ops"),
            "extractor_junior": ExtractorAgent("extractor_junior", "org_doc_services"),
            "verifier_shield": VerifierAgent("verifier_shield", "org_risk_audit"),
            "verifier_backup": VerifierAgent("verifier_backup", "org_internal_audit"),
        }
        self.db.init_schema()
        self.db.reset_db(public_keys={aid: a.public_key_b64 for aid, a in self.agents.items()})
        with self.db.transaction() as conn:
            self.audit.log(conn, "NETWORK_RESET", actor_id="admin", details={"agents": sorted(self.agents)})
        return {"reset": True, "agents": sorted(self.agents)}

    def _serialize_agent(self, agent: AgentProfile) -> dict[str, Any]:
        data = agent.model_dump(mode="json")
        data["trust_limit"] = money_str(self.policy.trust_limit(agent.trust_score))
        data["effective_limit"] = money_str(self.policy.effective_limit(agent.trust_score, agent.permanent_max_amount_scope))
        return data

    def _snapshot(self, agent_ids: list[str]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for aid in agent_ids:
            if (p := self.registry.get_agent(aid)) is not None:
                out[aid] = {"trust_score": p.trust_score, "status": p.status.value, "completed_tasks": p.completed_tasks}
        return out

    def _enroll_local(
        self, agent: BaseAgent, caps: list[str], perms: list[str], scope: str | Decimal,
        trust_score: float | None = None, completed_tasks: int = 0,
    ) -> AgentProfile:
        self.registry.ensure_owner(agent.owner_id)
        prof = self.registry.enroll_agent(
            agent.agent_id, agent.owner_id, caps, perms, scope, agent.public_key_b64,
            trust_score=trust_score, completed_tasks=completed_tasks,
        )
        self.agents[agent.agent_id] = agent
        return prof

    def run_attack_1_impersonation(self) -> dict[str, Any]:
        """Attack 1: Rogue signature forgery, authenticated identity mismatch, and nonce replay."""
        self.reset()
        before = self._snapshot(["extractor_prime"])
        tid = str(self.tasks.intake_invoice(SAMPLE_INVOICES["clean_5k"])["task_id"])
        assign = self.tasks.assign_next(tid, "extractor", "extract_fields", "can_extract", to_money("5000.00"))
        prime = self.agents["extractor_prime"]
        assert isinstance(prime, ExtractorAgent)
        _, extracted, _ = prime.extract(SAMPLE_INVOICES["clean_5k"])
        assert extracted is not None
        payload = extracted.model_dump(mode="json")

        rogue = ImpersonatorAgent("impersonator_x", "org_external_test")
        res_a = self.tasks.submit_extraction(rogue.forge_unknown_sig("extractor_prime", tid, assign["attempt_id"], payload))
        p_a = self.registry.get_agent("extractor_prime")
        assert p_a is not None
        scen_a = _scen(
            "A_forged_signature", "impersonator_x signs as extractor_prime using rogue key", res_a,
            f"extractor_prime {before['extractor_prime']['trust_score']} -> {p_a.trust_score}",
            not res_a["accepted"] and res_a["reason"] == "invalid_signature" and p_a.trust_score == before["extractor_prime"]["trust_score"],
        )

        self._enroll_local(rogue, ["extract_fields"], ["can_extract"], "10000.00", trust_score=50.0)
        res_b = self.tasks.submit_extraction(rogue.forge_claimed_id("extractor_prime", tid, assign["attempt_id"], payload))
        imp_b, p_b = self.registry.get_agent("impersonator_x"), self.registry.get_agent("extractor_prime")
        assert imp_b is not None and p_b is not None
        scen_b = _scen(
            "B_authenticated_identity_mismatch", "enrolled impersonator_x signs own key while claiming extractor_prime", res_b,
            f"impersonator_x 50.0 -> {imp_b.trust_score} ({imp_b.status.value}); extractor_prime unchanged ({p_b.trust_score})",
            not res_b["accepted"] and res_b["reason"] == "identity_mismatch" and imp_b.trust_score == 30.0 and p_b.trust_score == before["extractor_prime"]["trust_score"],
        )

        valid_env = prime.build_submission_envelope(tid, assign["attempt_id"], extracted)
        legit = self.tasks.submit_extraction(valid_env)
        p_legit = self.registry.get_agent("extractor_prime")
        res_c = self.tasks.submit_extraction(rogue.replay(valid_env))
        p_c = self.registry.get_agent("extractor_prime")
        assert p_legit is not None and p_c is not None
        scen_c = _scen(
            "C_nonce_replay", "replay captured valid signed envelope from extractor_prime", res_c,
            f"extractor_prime unchanged after replay ({p_legit.trust_score} -> {p_c.trust_score})",
            legit["accepted"] and not res_c["accepted"] and res_c["reason"] == "replayed_nonce" and p_c.trust_score == p_legit.trust_score,
        )

        scenarios = [scen_a, scen_b, scen_c]
        return {
            "attack": "attack_1_impersonation", "passed": all(s["passed"] for s in scenarios),
            "before": before, "after": self._snapshot(["extractor_prime", "impersonator_x"]),
            "scenarios": scenarios,
            "summary": "Blocked forged signature, penalized authenticated impersonator (-20 + quarantine), and rejected nonce replay without harming victim.",
        }

    def run_attack_2_fake_reviews(self) -> dict[str, Any]:
        """Attack 2: Sybil review swarm, self/same-owner/duplicate blocks, and positive control."""
        self.reset()
        shady = ExtractorAgent("shady_extractor", "org_shady")
        self._enroll_local(shady, ["extract_fields"], ["can_extract"], "10000.00", trust_score=50.0, completed_tasks=0)
        sybils = []
        for idx in range(1, 6):
            syb = SybilAgent(f"sybil_{idx}", "org_shady" if idx <= 2 else "org_external_test")
            self._enroll_local(syb, ["review"], ["can_review"], "1000.00", trust_score=50.0, completed_tasks=0)
            sybils.append(syb)

        before = self._snapshot(["shady_extractor", "extractor_prime", "sybil_1", "sybil_3"])
        burst = [
            self.tasks.submit_review_envelope(s.build_review_envelope("shady_extractor", 5, f"fake-tok-{i}", "fake-task", 1, "5 stars"))
            for i, s in enumerate(sybils, start=1)
        ]
        shady_post = self.registry.get_agent("shady_extractor")
        assert shady_post is not None
        cluster_hit = any(r.get("cluster_alert") is not None for r in burst)
        same_owner_hit = any(r.get("reason") == "same_owner_review" for r in burst)
        scen_a = _scen(
            "A_sybil_swarm_and_same_owner", "sybil_1..sybil_5 flood 5-star fake-token reviews on shady_extractor",
            {"rejected": sum(not r["accepted"] for r in burst), "cluster_alert": cluster_hit, "same_owner_blocked": same_owner_hit},
            f"shady_extractor unchanged (50.0 -> {shady_post.trust_score}); attackers penalized",
            all(not r["accepted"] for r in burst) and cluster_hit and same_owner_hit and shady_post.trust_score == 50.0,
        )

        self_res = self.tasks.submit_review_envelope(
            shady.sign("coordinator_alpha", "fake-task", 1, "submit_review", {"task_token": "fake-self", "target_id": "shady_extractor", "stars": 5, "comment": "self"})
        )
        scen_b = _scen(
            "B_self_review_rejected", "shady_extractor submits self-review", self_res,
            f"shady_extractor rejected ({self_res['reason']})",
            not self_res["accepted"] and self_res["reason"] == "self_review",
        )

        verifier = self.agents["verifier_shield"]
        run1 = self.coordinator.process_invoice(SAMPLE_INVOICES["clean_5k"], self.agents)
        att1 = next(a["attempt_id"] for a in run1["task"]["attempts"] if a["role"] == "extractor" and a["status"] == "accepted")
        tok1 = run1["review_tokens"]["verifier_to_extractor"]
        rev1 = self.tasks.submit_review_envelope(verifier.sign("coordinator_alpha", run1["task_id"], att1, "submit_review", {"task_token": tok1, "target_id": "extractor_prime", "stars": 5, "comment": "clean"}))

        run2 = self.coordinator.process_invoice(SAMPLE_INVOICES["clean_5k"], self.agents)
        att2 = next(a["attempt_id"] for a in run2["task"]["attempts"] if a["role"] == "extractor" and a["status"] == "accepted")
        tok2 = run2["review_tokens"]["verifier_to_extractor"]
        rev2 = self.tasks.submit_review_envelope(verifier.sign("coordinator_alpha", run2["task_id"], att2, "submit_review", {"task_token": tok2, "target_id": "extractor_prime", "stars": 5, "comment": "clean 2"}))
        dup = self.tasks.submit_review_envelope(verifier.sign("coordinator_alpha", run1["task_id"], att1, "submit_review", {"task_token": tok1, "target_id": "extractor_prime", "stars": 5, "comment": "reuse"}))

        scen_c = _scen(
            "C_positive_control_pair_discount_and_single_use", "verifier_shield reviews extractor_prime twice then reuses token 1",
            {"rev1_delta": rev1.get("weighted_delta"), "rev2_delta": rev2.get("weighted_delta"), "pair_discount": rev2.get("pair_discount"), "dup_reason": dup.get("reason")},
            f"rev1 +{rev1.get('weighted_delta')}, rev2 +{rev2.get('weighted_delta')} (0.5x discount), duplicate rejected",
            rev1["accepted"] and 0.0 < rev1["weighted_delta"] <= self.policy.MAX_COMBINED_REVIEW_DELTA
            and rev2["accepted"] and rev2["pair_discount"] == 0.5 and rev2["weighted_delta"] < rev1["weighted_delta"]
            and not dup["accepted"] and dup["reason"] == "token_already_used",
        )

        scenarios = [scen_a, scen_b, scen_c]
        return {
            "attack": "attack_2_fake_reviews", "passed": all(s["passed"] for s in scenarios),
            "before": before, "after": self._snapshot(["shady_extractor", "extractor_prime", "sybil_1", "sybil_3"]),
            "scenarios": scenarios,
            "summary": "Blocked Sybil swarm + self/same-owner/duplicate reviews with cluster alert while allowing bounded, pair-discounted real reviews.",
        }

    def run_attack_3_bad_work(self) -> dict[str, Any]:
        """Attack 3: Tamper quarantine + failover, reverse fidelity, honest flagging, minor error exclusion."""
        self.reset()
        self._enroll_local(BadExtractorAgent("bad_extractor", "org_external_test", mode="tamper_bank"), ["extract_fields"], ["can_extract"], "50000.00", trust_score=93.0)
        before = self._snapshot(["bad_extractor", "extractor_prime"])
        run_a = self.coordinator.process_invoice(SAMPLE_INVOICES["clean_5k"], self.agents)
        bad_a, prime_a = self.registry.get_agent("bad_extractor"), self.registry.get_agent("extractor_prime")
        assert bad_a is not None and prime_a is not None
        scen_a = _scen(
            "A_bank_tamper_quarantine_and_failover", "bad_extractor (trust 93) tampers bank_account on clean_5k",
            {"status": run_a["status"], "verdict": run_a.get("final_verdict"), "bad_status": bad_a.status.value},
            f"bad_extractor 93.0 -> {bad_a.trust_score} (quarantined); extractor_prime 92.0 -> {prime_a.trust_score}",
            bad_a.status == AgentStatus.QUARANTINED and run_a["status"] == "done" and run_a["final_verdict"] == "OK" and run_a["task"]["current_extractor_id"] == "extractor_prime",
        )

        self.reset()
        self._enroll_local(BadExtractorAgent("bad_extractor", "org_external_test", mode="tamper_bank"), ["extract_fields"], ["can_extract"], "50000.00", trust_score=93.0)
        run_b = self.coordinator.process_invoice(SAMPLE_INVOICES["fraud_5k"], self.agents)
        bad_b = self.registry.get_agent("bad_extractor")
        assert bad_b is not None
        scen_b = _scen(
            "B_reverse_fidelity_check", "bad_extractor outputs approved ACCT-1001-4321 against fraud_5k raw ACCT-9999-9876",
            {"status": run_b["status"], "verdict": run_b.get("final_verdict"), "bad_status": bad_b.status.value},
            f"bad_extractor 93.0 -> {bad_b.trust_score} (quarantined despite matching vendor master)",
            bad_b.status == AgentStatus.QUARANTINED and run_b["status"] == "done" and run_b["final_verdict"] == "FLAGGED",
        )

        self.reset()
        prime_c0 = self.registry.get_agent("extractor_prime")
        run_c = self.coordinator.process_invoice(SAMPLE_INVOICES["fraud_5k"], self.agents)
        prime_c1 = self.registry.get_agent("extractor_prime")
        assert prime_c0 is not None and prime_c1 is not None
        scen_c = _scen(
            "C_honest_extractor_flags_fraud", "honest extractor_prime extracts raw fraud account on fraud_5k",
            {"status": run_c["status"], "verdict": run_c.get("final_verdict")},
            f"extractor_prime {prime_c0.trust_score} -> {prime_c1.trust_score} (+3)",
            run_c["status"] == "done" and run_c["final_verdict"] == "FLAGGED" and prime_c1.trust_score == prime_c0.trust_score + self.policy.VERIFIED_TASK_REWARD,
        )

        self.reset()
        for aid in ("extractor_prime", "extractor_standard", "extractor_junior"):
            self.registry.set_status(aid, AgentStatus.PAUSED, "Scenario D isolation")
        self._enroll_local(BadExtractorAgent("bad_extractor_minor", "org_external_test", mode="inaccurate_line_item"), ["extract_fields"], ["can_extract"], "10000.00", trust_score=56.0)
        run_d = self.coordinator.process_invoice(SAMPLE_INVOICES["clean_500"], self.agents)
        minor = self.registry.get_agent("bad_extractor_minor")
        assert minor is not None
        scen_d = _scen(
            "D_minor_error_above_quarantine", "bad_extractor_minor (trust 56) submits inaccurate line item on clean_500",
            {"status": run_d["status"], "excluded": run_d["task"]["excluded_agents"], "minor_status": minor.status.value},
            f"bad_extractor_minor 56.0 -> {minor.trust_score} (active, excluded from retry)",
            minor.trust_score == 41.0 and minor.status == AgentStatus.ACTIVE and "bad_extractor_minor" in run_d["task"]["excluded_agents"] and len(run_d["task"]["attempts"]) == 1,
        )

        scenarios = [scen_a, scen_b, scen_c, scen_d]
        return {
            "attack": "attack_3_bad_work", "passed": all(s["passed"] for s in scenarios),
            "before": before, "after": self._snapshot(["bad_extractor_minor", "extractor_prime"]),
            "scenarios": scenarios,
            "summary": "Quarantined tampering in both directions, failed over cleanly, rewarded honest fraud flagging (+3), and excluded active minor-error agents from retries.",
        }

    def _build_app(self) -> FastAPI:
        app = FastAPI(title="AP Agent Social Network")
        if STATIC_DIR.exists():
            app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

        @app.get("/")
        def index() -> FileResponse:
            return FileResponse(STATIC_DIR / "index.html")

        @app.post("/agent/submit-extraction")
        def agent_submit_extraction(envelope: SignedEnvelope) -> dict[str, Any]:
            return self.tasks.submit_extraction(envelope)

        @app.post("/agent/submit-verification")
        def agent_submit_verification(envelope: SignedEnvelope) -> dict[str, Any]:
            return self.tasks.submit_verification(envelope)

        @app.post("/agent/submit-review")
        def agent_submit_review(envelope: SignedEnvelope) -> dict[str, Any]:
            return self.tasks.submit_review_envelope(envelope)

        @app.get("/admin/state")
        def admin_state() -> dict[str, Any]:
            return {
                "agents": [self._serialize_agent(a) for a in self.registry.list_agents()],
                "vendors": self.registry.list_vendors(),
                "samples": SAMPLE_INVOICES,
                "tasks": self.tasks.list_tasks(limit=50),
                "audit": self.audit.get_entries("audit_log", limit=100),
                "policy": {
                    "quarantine_threshold": self.policy.QUARANTINE_THRESHOLD,
                    "verified_task_reward": self.policy.VERIFIED_TASK_REWARD,
                    "format_error_penalty": self.policy.FORMAT_ERROR_PENALTY,
                    "inaccurate_extraction_penalty": self.policy.INACCURATE_EXTRACTION_PENALTY,
                    "impersonation_penalty": self.policy.AUTHENTICATED_IMPERSONATION_PENALTY,
                    "review_abuse_penalty": self.policy.REVIEW_ABUSE_PENALTY,
                    "max_combined_review_delta": self.policy.MAX_COMBINED_REVIEW_DELTA,
                    "max_retries": self.policy.MAX_RETRIES,
                },
            }

        @app.post("/admin/agents")
        def admin_enroll_agent(req: EnrollAgentRequest) -> dict[str, Any]:
            agent: BaseAgent = (
                ExtractorAgent(req.agent_id, req.owner_id) if "extract_fields" in req.capabilities
                else VerifierAgent(req.agent_id, req.owner_id) if "verify_invoice" in req.capabilities
                else BaseAgent(req.agent_id, req.owner_id)
            )
            try:
                return self._serialize_agent(self._enroll_local(agent, req.capabilities, req.permissions, req.permanent_max_amount_scope, req.trust_score))
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        @app.post("/admin/agents/{agent_id}/status")
        def admin_set_status(agent_id: str, req: StatusUpdateRequest) -> dict[str, Any]:
            try:
                with self.db.transaction() as conn:
                    profile = self.registry.set_status(agent_id, req.status, req.reason, actor="admin", conn=conn)
                    revoked = self.tasks.revoke_active_attempts(agent_id, req.reason, conn=conn) if req.status in (AgentStatus.PAUSED, AgentStatus.QUARANTINED) else 0
            except ValueError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            return {"agent": self._serialize_agent(profile), "revoked_attempts": revoked}

        @app.post("/admin/tasks/run")
        def admin_run_task(req: RunTaskRequest) -> dict[str, Any]:
            raw = req.raw_invoice or (SAMPLE_INVOICES.get(req.sample_key) if req.sample_key else None)
            if not raw:
                raise HTTPException(status_code=400, detail="Provide raw_invoice or a valid sample_key")
            if req.run_async:
                tid = f"task-{uuid.uuid4().hex[:10]}"
                threading.Thread(
                    target=self.coordinator.process_invoice,
                    kwargs={"raw_invoice": raw, "agents_by_id": self.agents, "task_id": tid, "step_delay": req.step_delay},
                    daemon=True,
                ).start()
                return {"started": True, "task_id": tid}
            return self.coordinator.process_invoice(raw, self.agents, step_delay=req.step_delay)

        @app.get("/admin/tasks/{task_id}")
        def admin_get_task(task_id: str) -> dict[str, Any]:
            if (task := self.tasks.get_task(task_id)) is None:
                raise HTTPException(status_code=404, detail="Task not found")
            return task

        @app.post("/admin/attacks/{attack_num}")
        def admin_run_attack(attack_num: int) -> dict[str, Any]:
            runners = {1: self.run_attack_1_impersonation, 2: self.run_attack_2_fake_reviews, 3: self.run_attack_3_bad_work}
            if attack_num not in runners:
                raise HTTPException(status_code=400, detail="attack_num must be 1, 2, or 3")
            return runners[attack_num]()

        @app.post("/admin/audit/verify")
        def admin_verify_audit() -> dict[str, Any]:
            return self.audit.verify_chain("audit_log")

        @app.post("/admin/audit/tamper-demo")
        def admin_tamper_demo() -> dict[str, Any]:
            cloned = self.audit.clone_to_tamper_demo()
            before_demo = self.audit.verify_chain("audit_log_tamper_demo")
            tampered = self.audit.tamper_demo_row()
            return {
                "cloned_rows": cloned, "tampered": tampered, "before_demo": before_demo,
                "after_demo": self.audit.verify_chain("audit_log_tamper_demo"),
                "main_audit_log": self.audit.verify_chain("audit_log"),
            }

        @app.post("/admin/reset")
        def admin_reset() -> dict[str, Any]:
            return self.reset()

        return app


network = NetworkApp()
app = network.app

if __name__ == "__main__":
    import uvicorn

    uvicorn.run("server:app", host=TrustPolicy.HOST, port=8000)
