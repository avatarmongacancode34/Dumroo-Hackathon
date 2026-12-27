# Architecture & Security Design

## 1. Protocol & Trust Boundary

The HTTP server (`server.py`) separates agent traffic from human administration:

- **Signed Agent Protocol (`/agent/*`):** `POST /agent/submit-extraction`, `POST /agent/submit-verification`, and `POST /agent/submit-review` accept only a `SignedEnvelope` (`agent_id`, `recipient_id`, `task_id`, `attempt_id`, `action`, `nonce`, `timestamp`, `payload`, `signature_b64`). No admin state mutations exist under `/agent/*`.
- **Single-Admin Control Plane (`/admin/*`):** Dashboard state, agent enrollment, pause/resume/quarantine with attempt revocation, task execution, attack triggers, audit verification/tamper demo, and reset live exclusively under `/admin/*`, bound to `127.0.0.1`.
- **Envelope Verification (`Registry.verify_and_consume_envelope`):** Every agent submission is checked inside one SQLite `BEGIN IMMEDIATE` transaction in order:
  1. Timestamp freshness within `ENVELOPE_MAX_AGE_SECONDS` (`300s`).
  2. Registered `agent_id` lookup (unknown ID rejected without side effects).
  3. Ed25519 signature check over canonical sorted-key ASCII JSON (`crypto_auth.envelope_signing_bytes`). Invalid signatures reject immediately and **never penalize the claimed victim**.
  4. Expected `recipient_id` and `action` validation.
  5. Replay protection via `INSERT INTO used_nonces (agent_id, nonce, task_id, created_at)` catching `IntegrityError` (original signer is not penalized).
  6. Active status check (`paused` and `quarantined` agents cannot submit work or reviews).
  7. Authenticated identity mismatch check: if an enrolled agent signs with its own valid key while setting `claimed_agent_id != envelope.agent_id`, it is independently authenticated as the attacker and penalized (`-20.0` + `ADMIN_REVIEW_FLAGGED`).
- **Private Key Isolation:** Each `BaseAgent` owns its local `AgentKeyPair` in memory. For local restart persistence, private keys are saved only to a gitignored sidecar file (`<db_path>.keystore.json`, ignored by `.gitignore`). Private keys are never stored in SQLite, audit logs, or any HTTP response.

## 2. Discovery & Risk-Based Delegation

`Registry.discover()` evaluates all agents holding the requested capability (`extract_fields` or `verify_invoice`) against live database state:

- **Eligibility Gates (in order):**
  1. `excluded_from_retry` (agent already failed a prior attempt on this task).
  2. `quarantined` (`status == quarantined` or `trust_score < QUARANTINE_THRESHOLD`).
  3. `paused` (`status == paused`).
  4. `missing_permission` (`can_extract` / `can_verify`).
  5. `exceeds_permanent_scope` (`required_amount > permanent_max_amount_scope`).
  6. `exceeds_trust_limit` (`required_amount > TrustPolicy.trust_limit(trust_score)`).
- **Effective Limit Rule:** `effective_limit = min(permanent_max_amount_scope, trust_limit(trust_score))` using upper-exclusive continuous tiers (`< 40: $0.00`, `< 60: $1,000.00`, `< 75: $10,000.00`, `< 90: $50,000.00`, `<= 100: $100,000.00`). All money math uses Python `Decimal` quantized to 2 dp (`ROUND_HALF_UP`).
- **Deterministic Ranking:** Eligible agents are sorted by `(-trust_score, -completed_tasks, created_at, agent_id)`. Every discovery round records `selected`, `backup`, and per-agent skip reasons in the `DISCOVERED` audit entry.
- **Retries & Revocation:** On failed extraction/verification or mid-task admin pause, `TaskManager` revokes active `assigned` attempts (which never revive on resume), excludes failed workers from that task, and runs live re-discovery up to `MAX_RETRIES = 2` (3 total attempts) before escalating to `escalated_max_retries` or `escalated_no_agent`.

## 3. Reputation, Review Safety & Tamper-Evidence

All numeric constants are centralized in `config.TrustPolicy`:

| Policy Rule | Value |
| --- | --- |
| `INITIAL_TRUST` / bounds | `50.0` (`[0.0, 100.0]`) |
| `QUARANTINE_THRESHOLD` | `40.0` |
| `VERIFIED_TASK_REWARD` | `+3.0` (`completed_tasks += 1`) |
| `FORMAT_ERROR_PENALTY` | `-3.0` |
| `INACCURATE_EXTRACTION_PENALTY` | `-15.0` |
| `AUTHENTICATED_IMPERSONATION_PENALTY` | `-20.0` (+ `ADMIN_REVIEW_FLAGGED`) |
| `REVIEW_ABUSE_PENALTY` | `-5.0` |
| `MAX_COMBINED_REVIEW_DELTA` | `[-1.0, +1.0]` per `(task_id, attempt_id, target_id)` |
| `REVIEW_FULL_WEIGHT_TASKS` | `5` |
| `SYBIL_CLUSTER_WINDOW_SECONDS` / `MIN_COUNT` | `60s` / `3` suspicious reviews |

- **Extraction Fidelity vs. Business Validity:** At intake, `TaskManager.intake_invoice` checks both `DECLARED_AMOUNT` and `TOTAL` (strict thousands-grouping regex before comma stripping) and routes missing, duplicated, malformed, or mismatched `DECLARED_AMOUNT != TOTAL` invoices to `manual_triage` before any assignment. During extraction, `check_extraction_fidelity` compares extracted fields verbatim against the raw invoice (`bank_account` or `total` mismatch -> `"tamper"` -> immediate `quarantine_tampering`, even if the tampered bank account matches the approved vendor table). `VerifierAgent` separately checks line-item/total arithmetic and read-only vendor master lookup (`vendors` table), so an honest extractor reporting a fraudulent invoice still earns `+3` while the invoice finishes `FLAGGED`.
- **Anti-Sybil Peer Reviews:** On task completion, the coordinator issues single-use `review_tokens` stored only as SHA-256 hashes bound to `(task_id, attempt_id, reviewer_id, target_id)` and consumed atomically (`UPDATE ... WHERE used = 0`). Self-reviews, same-owner reviews, invalid tokens, and reused tokens are rejected and penalize only the active reviewer (`-5.0`). Valid reviews are weighted by `min(1, trust/100) * min(1, completed_tasks/5) * (1 / (1 + prior_pair_reviews))` (`0.5x` on second review for the same pair) and clamped to `[-1.0, +1.0]` per attempt. `check_cluster_alert` counts rejected, zero-task, and same-owner reviews on a target within `60s` and logs `SYBIL_CLUSTER_ALERT` at `>= 3` without penalizing the target.
- **Audit Hash Chain:** `AuditLogger.log()` writes inside the caller's open SQLite transaction, chaining `prev_hash` (genesis `"0" * 64`) and `SHA-256(canonical_json(entry))`. `clone_to_tamper_demo()` and `tamper_demo_row()` operate strictly on `audit_log_tamper_demo`, leaving `audit_log` untouched.

## 4. Data Model & Restart Persistence

SQLite is opened with `isolation_level=None`, `PRAGMA journal_mode=WAL`, `PRAGMA foreign_keys=ON`, a `threading.RLock`, and explicit `BEGIN IMMEDIATE` transactions (with nested savepoints) across 10 tables: `owners`, `vendors`, `agents`, `tasks`, `task_attempts`, `used_nonces`, `review_tokens`, `reviews`, `audit_log`, and `audit_log_tamper_demo`.

On startup, `NetworkApp` checks `db.agent_count()`. It seeds defaults only when the DB is empty (`count == 0`) or when `reset()` is explicitly called. On a populated DB, it restores matching Ed25519 keys from `<db_path>.keystore.json`, verifies every restored public key against `agents.public_key_b64`, and fails loudly if keys are missing or mismatched. Tasks, attempts, trust scores, audit chains, consumed nonces, and enrolled agent identities all survive restarts. Importing `server.py` uses a lazy ASGI entrypoint so CLI tools like `run_attacks.py` never touch `data/network.db`.

## 5. Key Trade-Offs & Production Path

| Current Hackathon Choice | Trade-Off | Production Upgrade |
| --- | --- | --- |
| SQLite (`WAL` + `RLock` + `BEGIN IMMEDIATE`) | Zero-setup local durability; single-node write concurrency only. | PostgreSQL with row-level locks, connection pooling, and replicated backups. |
| Local gitignored sidecar keystore (`*.keystore.json`) | Simple restart persistence with no external deps; host-local trust boundary. | Hardware-backed KMS / HSM or per-agent workload identity (SPIFFE/mTLS). |
| Single-process `CoordinatorAgent` + background `threading.Thread` | Easy local debugging and live `step_delay` pause demo; no cross-host isolation. | Distributed job queue (Celery/Temporal/Kafka) with signed HTTP webhooks per agent service. |
| Deterministic parser & rule-based policy engine | 100% reproducible, auditable `Decimal` math without API keys; limited to structured invoice templates. | OCR/LLM extractor behind the exact same signed-envelope, verbatim-anchor fidelity, and `Decimal` verifier boundary. |
| Unauthenticated `127.0.0.1` single-admin `/admin/*` UI | Frictionless local hackathon demo; unsuitable for multi-operator networks. | SSO/OIDC admin auth, RBAC, CSRF protection, and dual-approval for unquarantine/key rotation. |
