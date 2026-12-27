"""Local network regression tests. Each instance owns its database and keystore."""
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import pytest
from fastapi import HTTPException

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents import ExtractorAgent, VerifierAgent
from config import TrustPolicy
from models import to_money
from server import NetworkApp, RunTaskRequest, SAMPLE_INVOICES, StatusUpdateRequest
from tasks import parse_raw_invoice_anchors

CLEAN = SAMPLE_INVOICES["clean_5k"]
PRIME, STANDARD, JUNIOR = "extractor_prime", "extractor_standard", "extractor_junior"
COORD, SHIELD = "coordinator_alpha", "verifier_shield"
BAD = ("5,00,0", "50,00.00", "1,2345.00", "5,,000.00", "5000.", "abc", "1.2.3")


@pytest.fixture
def net(tmp_path):
    app = NetworkApp(db_path=tmp_path / "network.db")
    try:
        assert app.keystore_path.parent == tmp_path
        yield app
    finally:
        app.db.close()


def endpoint(net, path, method="POST"):
    return next(r.endpoint for r in net.app.routes if r.path == path and method in r.methods)


def run(net, raw=CLEAN):
    return net.coordinator.process_invoice(raw, net.agents)


def scores(net):
    return {p.agent_id: (p.trust_score, p.status.value) for p in net.registry.list_agents()}


def status(net, agent, value="paused", reason="maintenance"):
    update = StatusUpdateRequest(status=value, reason=reason)
    return endpoint(net, "/admin/agents/{agent_id}/status")(agent, update)


def assign(net, tid=None):
    tid = tid or net.tasks.intake_invoice(CLEAN)["task_id"]
    a = net.tasks.assign_next(tid, "extractor", "extract_fields", "can_extract", Decimal("5000"))
    return tid, a["attempt_id"], net.agents[a["agent_id"]]


def extraction(net):
    tid, aid, worker = assign(net)
    assert worker.agent_id == PRIME
    ok, invoice, _ = worker.extract(CLEAN)
    assert ok
    return worker.build_submission_envelope(tid, aid, invoice)


# Money and intake
@pytest.mark.parametrize("amount", ["5000.00", "5,000.00"])
def test_matching_totals(net, amount):
    def stats():
        p = net.registry.get_agent(PRIME)
        return p.trust_score, p.completed_tasks

    assert stats() == (92, 14)
    result = run(net, CLEAN.replace("5000.00", amount))
    assert result["final_verdict"] == "OK"
    assert result["task"]["current_extractor_id"] == PRIME
    assert stats() == (95, 15)


def test_decimal_rounding():
    raw = CLEAN.replace("400.00", "400.005").replace("5000.00", "5000.005")
    anchors = parse_raw_invoice_anchors(raw)
    assert anchors["line_items"][0]["unit_price"] == Decimal("400.01")
    assert anchors["total"] == Decimal("5000.01")
    assert to_money("0.105") == Decimal("0.11")


@pytest.mark.parametrize("field", ["DECLARED_AMOUNT", "TOTAL"])
@pytest.mark.parametrize("value", (*BAD, "-1", "missing", "duplicate", "5000.01"))
def test_bad_or_conflicting_totals(net, field, value):
    line = f"\n{field}: 5000.00"
    replacement = {"missing": "", "duplicate": line * 2}.get(value, f"\n{field}: {value}")
    if value in BAD:
        with pytest.raises(ValueError):
            to_money(value)
    before = scores(net)
    assert [before[a] for a in (PRIME, STANDARD, JUNIOR)] == [(92, "active"), (90, "active"), (61, "active")]
    result = run(net, CLEAN.replace(line, replacement))
    assert result["status"] == "manual_triage"
    task = net.tasks.get_task(result["task_id"])
    assert task["attempts"] == [] and scores(net) == before
    if value == "5000.01":
        assert all(v in task["reason"] for v in ("5000.00", "5000.01"))


@pytest.mark.parametrize("raw", ["", " \t\n"])
def test_blank_invoice(net, raw):
    with pytest.raises(HTTPException) as err:
        endpoint(net, "/admin/tasks/run")(RunTaskRequest(raw_invoice=raw))
    assert err.value.status_code == 400


@pytest.mark.parametrize("raw,check", [
    (SAMPLE_INVOICES["fraud_5k"], "vendor_match"),
    (CLEAN.replace("Acme Supplies Ltd", "Unknown supplier"), "vendor_known"),
    (CLEAN.replace("TAX: 0.00", "TAX: 1.00"), "math_ok"),
])
def test_honest_flags(net, raw, check):
    result = run(net, raw)
    assert result["final_verdict"] == "FLAGGED"
    assert result["task"]["verification"][check] is False
    assert scores(net)[PRIME] == (95, "active")


# Discovery and operator controls
def test_delegation(net):
    def decisions(amount):
        trace = net.registry.discover("extract_fields", "can_extract", Decimal(amount))
        return {d["agent_id"]: (d["decision"], d["reason"]) for d in trace["decisions"]}

    net._enroll_local(ExtractorAgent("limited", "org_a"), ["extract_fields"], ["can_extract"], "100000", 70)
    net._enroll_local(ExtractorAgent("denied", "org_b"), ["extract_fields"], [], "100000", 97)
    assert net.registry.get_agent(PRIME).permanent_max_amount_scope == Decimal(50000)
    assert net.registry.get_agent(STANDARD).permanent_max_amount_scope == Decimal(100000)
    assert decisions(5000)[STANDARD][0] == "backup"
    high = decisions(70000)
    assert high[PRIME] == ("skipped", "exceeds_permanent_scope")
    assert high[STANDARD][0] == "selected"
    assert high["limited"] == ("skipped", "exceeds_trust_limit")
    assert high["denied"] == ("skipped", "missing_permission")
    assert run(net, SAMPLE_INVOICES["clean_70k"])["task"]["current_extractor_id"] == STANDARD


def test_discovery_tiebreaks(net):
    for name, trust, done, day in [("z", 80, 4, 2), ("b", 80, 4, 1), ("a", 80, 4, 1),
                                    ("c", 80, 3, 1), ("d", 81, 0, 2)]:
        worker = ExtractorAgent(name, "org_doc_services")
        net.registry.enroll_agent(name, worker.owner_id, ["test"], ["read"], "1000",
                                  worker.public_key_b64, trust, done, created_at=f"2026-01-0{day}T00:00:00Z")
    found = net.registry.discover("test", "read", Decimal(10))
    assert [p.agent_id for p in found["eligible"]] == list("dabzc")


def test_pause_failover(net):
    status(net, PRIME)
    assert run(net)["task"]["current_extractor_id"] == STANDARD
    status(net, STANDARD)
    status(net, JUNIOR)
    assert run(net)["status"] == "escalated_no_agent"


def test_paused_coordinator(net):
    status(net, COORD)
    assert run(net)["status"] == "blocked"
    with pytest.raises(HTTPException) as err:
        endpoint(net, "/admin/tasks/run")(RunTaskRequest(sample_key="clean_5k", run_async=True))
    assert err.value.status_code == 409
    assert not net.tasks.list_tasks()


def test_revocation_and_assignment(net):
    old = extraction(net)
    assert status(net, PRIME)["revoked_attempts"] == 1
    status(net, PRIME, "active")
    submit = net.tasks.submit_extraction
    assert submit(old)["reason"] == "stale_or_unassigned_attempt"
    tid, aid, worker = assign(net, old.task_id)
    assert aid != old.attempt_id
    args = COORD, tid, aid, old.action, old.payload
    assert submit(net.agents[JUNIOR].sign(*args))["reason"] == "stale_or_unassigned_attempt"
    assert submit(worker.sign(*args))["accepted"]


# Identity, persistence and isolation
def test_expired_submission(net):
    env = extraction(net)
    past = datetime.now(timezone.utc) - timedelta(seconds=TrustPolicy.ENVELOPE_MAX_AGE_SECONDS + 10)
    signed = net.agents[PRIME].sign(COORD, env.task_id, env.attempt_id, env.action, env.payload,
                                    timestamp=past.isoformat())
    assert net.tasks.submit_extraction(signed)["reason"] == "stale_timestamp"
    assert scores(net)[PRIME] == (92, "active")


def test_private_material_stays_in_keystore(net):
    run(net)
    keys = json.loads(net.keystore_path.read_text(encoding="utf8"))
    assert set(keys) == set(net.agents)
    public = [endpoint(net, "/admin/state", "GET")(), net.audit.get_entries(),
              [p.model_dump(mode="json") for p in net.registry.list_agents()]]
    with net.db.read() as conn:
        surfaces = json.dumps(public, default=str) + "\n".join(conn.iterdump())
    assert "private_key" not in surfaces.lower()
    if any(secret in surfaces for secret in keys.values()):
        pytest.fail("Private signing material found outside keystore")


def nonces(net):
    with net.db.read() as conn:
        return set(map(tuple, conn.execute("SELECT agent_id, nonce FROM used_nonces")))


def test_restart_and_reset(net):
    run(net)
    env = extraction(net)
    assert net.tasks.submit_extraction(env)["accepted"]
    net._enroll_local(ExtractorAgent("extra", "org_extra"), ["extract_fields"], ["can_extract"], "500")

    def snapshot(app):
        ids = {k: v.public_key_b64 for k, v in app.agents.items()}
        return ids, scores(app), app.tasks.list_tasks(), app.audit.get_entries(), nonces(app)

    before = snapshot(net)
    assert (PRIME, env.nonce) in nonces(net)
    net.db.close()
    new = NetworkApp(db_path=net.db.db_path)
    try:
        assert snapshot(new) == before and new.audit.verify_chain()["valid"]
        assert new.tasks.submit_extraction(env)["reason"] == "replayed_nonce"
        assert run(new)["final_verdict"] == "OK"
        new.reset()
        assert set(new.agents) == {COORD, PRIME, STANDARD, JUNIOR, SHIELD, "verifier_backup"}
        assert scores(new)[PRIME] == (92, "active")
        assert not new.tasks.list_tasks() and not nonces(new)
    finally:
        new.db.close()


def test_import_is_lazy(tmp_path):
    code = f"import sys; sys.path.insert(0, {str(ROOT)!r}); import server"
    subprocess.run([sys.executable, "-B", "-c", code], cwd=tmp_path, check=True, timeout=30)
    data = tmp_path / "data"
    assert not list(data.glob("network.db*"))
    data.mkdir(exist_ok=True)
    db = data / "network.db"
    db.write_bytes(b"existing database sentinel")
    subprocess.run([sys.executable, "-B", "-c", code], cwd=tmp_path, check=True, timeout=30)
    assert db.read_bytes() == b"existing database sentinel"


# Fidelity and trust
@pytest.mark.parametrize("sample,account,verdict", [
    ("clean_5k", "ACCT-9999-9876", "OK"), ("fraud_5k", "ACCT-1001-4321", "FLAGGED"),
])
def test_bank_fidelity_and_failover(net, sample, account, verdict):
    class WrongBank(ExtractorAgent):
        def extract(self, *args, **kwargs):
            ok, invoice, reason = super().extract(*args, **kwargs)
            return ok, invoice.model_copy(update={"bank_account": account}), reason

    net._enroll_local(WrongBank("bad", "org_bad"), ["extract_fields"], ["can_extract"], "50000", 93)
    result = run(net, SAMPLE_INVOICES[sample])
    task = result["task"]
    assert task["attempts"][0]["status"] == "rejected"
    assert scores(net)["bad"][1] == "quarantined" and "bad" in task["excluded_agents"]
    assert task["current_extractor_id"] == PRIME and result["final_verdict"] == verdict


def test_wrong_total(net):
    env = extraction(net)
    payload = dict(env.payload, total="5000.01")
    signed = net.agents[PRIME].sign(COORD, env.task_id, env.attempt_id, env.action, payload)
    result = net.tasks.submit_extraction(signed)
    assert not result["accepted"] and "total" in result["reason"]
    assert scores(net)[PRIME][1] == "quarantined"


@pytest.mark.parametrize("field", ["math_ok", "vendor_match"])
def test_inconsistent_verdict(net, field):
    env = extraction(net)
    assert net.tasks.submit_extraction(env)["accepted"]
    a = net.tasks.assign_next(env.task_id, "verifier", "verify_invoice", "can_verify", Decimal(5000))
    payload = dict(verdict="OK", vendor_known=True, vendor_match=True, math_ok=True)
    payload[field] = False
    old = scores(net)[SHIELD][0]
    signed = net.agents[SHIELD].sign(COORD, env.task_id, a["attempt_id"], "submit_verification", payload)
    assert not net.tasks.submit_verification(signed)["accepted"]
    assert scores(net)[SHIELD][0] == old - 15


def test_format_penalty_and_retry_limit(net):
    tid = None
    excluded = set()
    for i in range(TrustPolicy.MAX_RETRIES + 1):
        tid, aid, worker = assign(net, tid)
        name = worker.agent_id
        assert name not in excluded
        excluded.add(name)
        old = scores(net)[name][0]
        result = net.tasks.submit_extraction(worker.sign(COORD, tid, aid, "submit_extraction", {}))
        assert not result["accepted"] and result["reason"].startswith("format_error")
        assert scores(net)[name][0] == old - 3
        assert set(net.tasks.get_task(tid)["excluded_agents"]) == excluded
        assert result["retryable"] == (i < TrustPolicy.MAX_RETRIES)
    assert len(excluded) == 3 and result["task_status"] == "escalated_max_retries"


@pytest.mark.parametrize("threshold,expected", [(40, "active"), (45, "quarantined")])
def test_minor_error_policy(net, monkeypatch, threshold, expected):
    monkeypatch.setattr(TrustPolicy, "QUARANTINE_THRESHOLD", threshold)
    report = net.run_attack_3_bad_work()
    assert report["passed"]
    case = report["scenarios"][-1]["response"]
    assert scores(net)["bad_extractor_minor"] == (41, expected)
    assert "bad_extractor_minor" in case["excluded"] and case["minor_status"] == expected
    if threshold == 45:
        assert TrustPolicy.is_quarantined_score(41)
        assert Decimal(case["effective_limit"]) == TrustPolicy.effective_limit(41, Decimal(10000)) == 0


# Signed reviews
def review(net, result, reviewer=SHIELD, target=PRIME, comment="", **changes):
    attempt = next(a for a in result["task"]["attempts"] if a["role"] == "extractor")
    token = result["review_tokens"]["verifier_to_extractor"]
    payload = dict(task_token=token, target_id=target, stars=5, comment=comment)
    payload.update(changes)
    env = net.agents[reviewer].sign(COORD, result["task_id"], attempt["attempt_id"], "submit_review", payload)
    return net.tasks.submit_review_envelope(env)


@pytest.mark.parametrize("reviewer,target,reason", [
    (SHIELD, SHIELD, "self_review"), (JUNIOR, PRIME, "same_owner_review"),
    (COORD, PRIME, "token_binding_mismatch"), (SHIELD, STANDARD, "token_binding_mismatch"),
])
def test_review_binding(net, reviewer, target, reason):
    result = run(net)
    reply = review(net, result, reviewer, target)
    assert not reply["accepted"] and reply["reason"] == reason


def test_missing_review_token(net):
    result = run(net)
    aid = result["task"]["attempts"][0]["attempt_id"]
    payload = {"target_id": PRIME, "stars": 5, "comment": "missing token"}
    env = net.agents[SHIELD].sign(COORD, result["task_id"], aid, "submit_review", payload)
    before = scores(net)[PRIME]
    reply = net.tasks.submit_review_envelope(env)
    assert not reply["accepted"] and reply["reason"].startswith("invalid_review_payload:")
    assert scores(net)[PRIME] == before


def test_cluster_threshold(net):
    result = run(net)
    net._enroll_local(ExtractorAgent("shady_extractor", "other"), ["extract_fields"], ["can_extract"], "500")
    for i in range(TrustPolicy.SYBIL_CLUSTER_MIN_COUNT):
        reviewer = ExtractorAgent(f"reviewer{i}", f"owner{i}")
        net._enroll_local(reviewer, ["review"], ["can_review"], "500")
        r = review(net, result, reviewer.agent_id, "shady_extractor", task_token=f"fake{i}" if i else "")
        assert not r["accepted"] and r["reason"] == "invalid_token" and r["weighted_delta"] == 0
        assert bool(r["cluster_alert"]) == (i + 1 == TrustPolicy.SYBIL_CLUSTER_MIN_COUNT)
    assert scores(net)["shady_extractor"] == (50, "active")


@pytest.mark.parametrize("newcomer", [False, True])
def test_review_weights_and_single_use(net, newcomer):
    name = "trainee" if newcomer else SHIELD
    if newcomer:
        net._enroll_local(VerifierAgent(name, "academy"), ["verify_invoice"], ["can_verify"], "50000", 99)
    for prior in range(2):
        result = run(net)
        p = net.registry.get_agent(name)
        if newcomer:
            assert 0 < p.completed_tasks < TrustPolicy.REVIEW_FULL_WEIGHT_TASKS
        weight = min(1, p.trust_score / 100) * min(1, p.completed_tasks / TrustPolicy.REVIEW_FULL_WEIGHT_TASKS)
        reply = review(net, result, name)
        assert reply["accepted"] and reply["pair_discount"] == 1 / (1 + prior)
        assert 0 < reply["weighted_delta"] == round(weight / (1 + prior), 4) <= 1
        if prior == 0:
            dup = review(net, result, name)
            assert not dup["accepted"] and dup["reason"] == "token_already_used"


# Audit, dashboard contracts and built-in scenarios
def test_audit_isolation(net):
    run(net)
    main = net.audit.verify_chain()
    assert main["valid"] and net.audit.clone_to_tamper_demo() == main["checked"]
    table = "audit_log_tamper_demo"
    assert net.audit.verify_chain(table)["valid"]
    seq = net.audit.tamper_demo_row()["seq"]
    check = net.audit.verify_chain(table)
    assert not check["valid"] and check["broken_seq"] == seq
    assert net.audit.verify_chain() == main
    with pytest.raises(ValueError):
        net.audit.verify_chain("unknown_table")


def test_agent_routes(net):
    routes = {r.path: r.endpoint for r in net.app.routes if r.path.startswith("/agent/")}
    assert set(routes) == {"/agent/submit-" + kind for kind in ("review", "extraction", "verification")}
    admin = {r.endpoint for r in net.app.routes if r.path.startswith("/admin/")}
    assert admin.isdisjoint(routes.values())
    assert all(fn.__name__.startswith("agent_submit_") for fn in routes.values())


@pytest.mark.parametrize("text", ["<img src=x onerror=alert(1)>", "<b>test</b>"])
def test_text_roundtrip(net, text):
    status(net, JUNIOR, reason=text)
    result = run(net, CLEAN.replace("Acme Supplies Ltd", text))
    assert result["final_verdict"] == "FLAGGED"
    assert review(net, result, comment=text)["accepted"]
    state = json.loads(json.dumps(endpoint(net, "/admin/state", "GET")()))
    assert state["tasks"][0]["extracted"]["vendor_name"] == text
    assert any(e["details"].get("reason") == text for e in state["audit"])
    with net.db.read() as conn:
        comment = conn.execute("SELECT comment FROM reviews").fetchone()[0]
    assert json.loads(json.dumps(comment)) == text


@pytest.mark.parametrize("method", [
    "run_attack_1_impersonation", "run_attack_2_fake_reviews", "run_attack_3_bad_work",
])
def test_scenario_reports(net, method):
    report = getattr(net, method)()
    assert report["passed"] and len(report["scenarios"]) >= 3
    for case in report["scenarios"]:
        assert case["passed"] and case["before"] and case["after"]
    if method == "run_attack_1_impersonation":
        forged, mismatch, replay = report["scenarios"]
        assert forged["response"]["reason"] == "invalid_signature"
        assert mismatch["response"]["reason"] == "identity_mismatch"
        for case in (forged, mismatch):
            assert case["before"][PRIME] == case["after"][PRIME]
        assert mismatch["before"]["impersonator_x"]["trust_score"] == 50
        assert scores(net)["impersonator_x"] == (30, "quarantined")
        assert any(e["event_type"] == "ADMIN_REVIEW_FLAGGED" for e in net.audit.get_entries())
        assert replay["response"]["reason"] == "replayed_nonce"
