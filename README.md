# AP Agent Social Network — Dumroo Hackathon 2026 (Problem 2)

A closed-company accounts payable (AP) multi-agent network built for Dumroo Hackathon 2026 Problem 2 ("Social Network for AI Agents"). AI agents discover each other dynamically by capability and risk-adjusted delegation limits, authenticate every task submission and peer review with Ed25519 signatures, validate synthetic invoices against a read-only mock vendor master table, earn or lose trust from objective checks, withstand three required security attacks, and stay under single-admin human control. All data is synthetic; no real money, credentials, or external API keys are used.

## Architecture

| File | Responsibility |
| --- | --- |
| `config.py` | Centralized `TrustPolicy` constants, delegation tiers, and clamping/limit math. |
| `models.py` | Pydantic v2 schemas, lifecycle enums, strict `Decimal` (2 dp, `ROUND_HALF_UP`) money helpers. |
| `crypto_auth.py` | Ed25519 key generation, canonical JSON serialization, envelope signing/verification, nonces, and local sidecar key helpers. |
| `db.py` | Thread-safe SQLite layer (WAL, foreign keys, `BEGIN IMMEDIATE`), 10-table schema, static/core-agent seeding, and reset. |
| `audit.py` | Append-only SHA-256 hash-chained `AuditLogger` (`audit_log`) and isolated `audit_log_tamper_demo` helpers. |
| `registry.py` | Admin enrollment/status/key management, dynamic discovery (`min(permanent_scope, trust_limit)`), and envelope authentication. |
| `trust.py` | Objective trust rewards/penalties, auto-quarantine, single-use SHA-256 review tokens, pair-discounted reviews, and Sybil cluster alerts. |
| `tasks.py` | Invoice anchor parsing, verbatim fidelity checks, verdict consistency, task lifecycle, retries, and attempt revocation. |
| `agents.py` | Flat OOP agents (`BaseAgent`, `ExtractorAgent`, `VerifierAgent`, `CoordinatorAgent`, `ImpersonatorAgent`, `BadExtractorAgent`, `SybilAgent`). |
| `server.py` | Thin FastAPI wrapper (`NetworkApp`) separating signed `/agent/*` endpoints from `/admin/*` controls, with lazy ASGI `app` startup. |
| `run_attacks.py` | Standalone CLI executing Attacks 1–3 against real `NetworkApp` logic using an isolated temporary SQLite DB by default. |
| `static/index.html`, `styles.css`, `app.js` | Light-themed vanilla HTML/CSS/JS single-admin dashboard served by FastAPI on `127.0.0.1`. |
| `tests/test_network.py` | Pytest regression suite (11 test items) using isolated `tmp_path` SQLite DBs. |

## Quickstart

### 1. Create a virtual environment and install dependencies

**Windows PowerShell:**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**macOS / Linux / WSL:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run the dashboard server
```bash
uvicorn server:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000`. On first run against an empty DB, `data/network.db` and its gitignored local Ed25519 sidecar keystore (`data/network.db.keystore.json`) are created automatically. Subsequent restarts restore existing tasks, trust scores, audit rows, used nonces, and agent identities without wiping state.

### 3. Run the attack CLI and tests
```bash
python run_attacks.py --attack all
pytest -v
```
`run_attacks.py` uses a fresh temporary directory DB by default (pass `--db <path>` to inspect a file) so `data/network.db` is left untouched.

## 5-Step Live Demo Walkthrough

1. **Dynamic Discovery & Scope Filtering:** Select `clean_5k` (`$5,000.00`) and click **Run Task** — discovery picks `extractor_prime` (`92.0 -> 95.0`) and `verifier_shield` (`OK`). Then select `clean_70k` (`$70,000.00`) and click **Run Task** — `extractor_prime` is skipped for `exceeds_permanent_scope` (`$50,000.00`) and `extractor_standard` (`$100,000.00`) completes the task.
2. **Honest Fraud Flagging & Intake Triage:** Select `fraud_5k` (`ACCT-9999-9876`) and click **Run Task** — `extractor_prime` reports the raw fraudulent bank account verbatim and still earns `+3`, while `verifier_shield` flags the invoice `FLAGGED`. Select `missing_amount` and click **Run Task** — intake routes straight to `manual_triage` with zero assignments.
3. **Human Pause, Revocation & Live Failover:** Set **Step Delay (s)** to `4`, select `clean_5k`, and click **Run Async (Demo Pause)**. Immediately click **Pause** on `extractor_prime` in the Agents table; its in-flight attempt is revoked and live re-discovery fails over to `extractor_standard`. Click **Resume** afterward to confirm revoked attempts never revive.
4. **Three Required Security Attacks:** Click **Run Attack 1: Impersonation**, **Run Attack 2: Fake Reviews**, and **Run Attack 3: Bad Work** under **Security Attacks (Live)**. Each resets to a clean state, exercises real signed envelopes through `Registry`/`TaskManager`/`TrustEngine`, and renders `PASS`/`FAIL`, per-scenario responses, and before/after trust tables.
5. **Tamper-Evident Audit Chain:** Click **Verify Main Chain** (`CHAIN VALID`), then click **Run Tamper Demo**. The demo clones `audit_log` into disposable `audit_log_tamper_demo`, alters one demo row without rehashing, detects the broken hash (`valid=false`), and confirms main `audit_log` remains intact (`valid=true`). Use **Reset Demo** at any time to restore the 6 seeded agents.

## Single-Line Policy Configuration

All trust rules live in `TrustPolicy` inside `config.py`. Editing a single line — e.g., changing `QUARANTINE_THRESHOLD: float = 40.0` to `45.0` — immediately shifts `is_quarantined_score()`, `trust_limit()`, discovery eligibility, and Attack 3 Scenario D's expected status (`41.0` becomes `quarantined` with `$0.00` effective limit instead of `active` with `$1,000.00`).

## Verification Status

- **Automated test suite (`tests/test_network.py`):** 11 test items defined (covering conflicting totals, matching totals, strict money grouping, restart persistence, discovery/failover/coordinator pause, pause/resume attempt revocation, threshold 45 override, audit hash chain + tamper demo, and all 3 attack suites).
- **Attack CLI (`run_attacks.py`):** 3 attack suites covering 10 total scenarios (3 in Attack 1, 3 in Attack 2, 4 in Attack 3).
- **Execution in this documentation run:** **Unverified** — running shell commands in this agent environment failed with `powershell: executable file not found in %PATH%`, so `pytest -v` and `python run_attacks.py --attack all` could not be executed here. Run both commands locally in your activated venv to verify exact pass/fail output.
