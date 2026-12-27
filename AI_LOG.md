# AI Usage & Engineering Log

## 1. How AI Was Used vs. Human Engineering

- **AI-assisted work:** Scoped file-by-file scaffolding across the flat module layout (`config.py` through `tests/test_network.py` and vanilla `static/` UI), targeted refactors to trim boilerplate in `registry.py`, `trust.py`, `tasks.py`, `server.py`, and `static/app.js`, and drafting regression tests and documentation.
- **Human direction & verification:** Defined the fixed architecture, security invariants (key isolation, separation of extraction fidelity from vendor validity, victim non-penalization, single-use tokens), reviewed diffs between batches, directed adversarial QA passes, and enforced strict file/brevity boundaries.

## 2. Verified Bug-Catch Log

Every fix listed below was inspected directly in the current repository files:

1. **Startup DB reset wiping history and nonces on import/restart (`server.py`, `db.py`, `crypto_auth.py`, `.gitignore`) — Fixed.**
   - *Bug:* Earlier `NetworkApp.__init__` unconditionally called `self.reset()`, and importing `server.py` eagerly instantiated a module-level `NetworkApp()`, wiping `data/network.db` on restart or when `run_attacks.py` imported `NetworkApp`.
   - *Fix verified in repo:* `db.py` added `agent_count()`; `crypto_auth.py` added `keypair_to_private_b64` / `keypair_from_private_b64`; `server.py` now seeds only when `agent_count() == 0`, restores and verifies keys from `<db_path>.keystore.json` (gitignored in `.gitignore`) on populated DBs, and defers default app creation behind a lazy ASGI `app()` wrapper. Covered by `test_restart_persistence_preserves_state_keys_and_nonces` in `tests/test_network.py`.

2. **Malformed comma grouping accepted as valid currency (`models.py`, `tasks.py`) — Fixed.**
   - *Bug:* `tasks._parse_money_token` stripped all commas before `Decimal` conversion, causing malformed values like `5,00,0` to parse as `5000.00`.
   - *Fix verified in repo:* `models.to_money()` validates strings against `_VALID_MONEY_RE = re.compile(r"\A-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\Z")` before removing commas, and `tasks._parse_money_token()` strips at most one leading `$` and delegates directly to `to_money()`. Covered by `test_amount_parsing_grouping_edge_cases_and_empty_invoice`.

3. **Hardcoded `"active"` expectation in Attack 3 minor-error check & async/UI feedback gaps (`server.py`, `static/app.js`) — Fixed.**
   - *Bug:* Attack 3 Scenario D hardcoded `minor.status == AgentStatus.ACTIVE` (which would break if `TrustPolicy.QUARANTINE_THRESHOLD` changed from `40.0` to `45.0`), scenarios lacked per-scenario `before`/`after` snapshots, async task startup did not pre-validate coordinator status/empty invoices, polling silently stopped on errors, and the Tamper Demo UI badge was hardcoded.
   - *Fix verified in repo:* `server.py` computes Scenario D's expected status and `effective_limit` dynamically from `self.policy`, records `before`/`after` snapshots inside every scenario dict, and validates non-empty invoice (HTTP 400), active `coordinator_alpha` (HTTP 409), and `declared_amount` presence (HTTP 400) before starting async tasks. `static/app.js` blocks the "Started" message on failed/blocked runs, displays polling errors after HTTP failure or 3 retries, and derives Tamper Demo badges from `res.after_demo.valid` and `res.main_audit_log.valid`. Covered by `test_threshold_45_quarantines_score_41_with_zero_scope` and `test_all_attack_suites_pass`.

4. **Conflicting header totals (`DECLARED_AMOUNT: 5000.01` vs. `TOTAL: 5000.00`) penalizing honest extractors (`tasks.py`, `tests/test_network.py`) — Fixed in intake and tested.**
   - *Bug:* `parse_raw_invoice_anchors` did not track duplicate/missing/malformed `TOTAL` headers, and `TaskManager.intake_invoice` only checked `DECLARED_AMOUNT`. An invoice with `DECLARED_AMOUNT != TOTAL` passed intake, got assigned, and caused honest extractors to hit the `tamper` fidelity check (`-15` + quarantine) through retries.
   - *Fix verified in repo:* `tasks.py` now tracks `total_values` / `total_error` in `parse_raw_invoice_anchors` and routes missing/duplicate/malformed `TOTAL` or `anchors["declared_amount"] != anchors["total"]` straight to `manual_triage` (naming both values in `reason`) with zero assignments, while keeping `subtotal - discount + tax != total` for `VerifierAgent` and keeping the `check_extraction_fidelity` check as defense-in-depth. Covered by `test_conflicting_totals_route_to_manual_triage_without_touching_agents`.

## 3. Verification Performed & Remaining Limitations

- **Directly verified by file inspection in this run:** All 17 code/test/static/config files (`config.py`, `models.py`, `crypto_auth.py`, `db.py`, `audit.py`, `registry.py`, `trust.py`, `tasks.py`, `agents.py`, `server.py`, `run_attacks.py`, `static/index.html`, `static/styles.css`, `static/app.js`, `tests/test_network.py`, `requirements.txt`, `.gitignore`) were read and cross-checked for matching routes, schemas, constants, and fixes.
- **Unverified in this agent run (shell blocked):** Attempting `pytest -v` and `python run_attacks.py --attack all` via the agent terminal failed with `powershell: executable file not found in %PATH%`. Exact runtime pass/fail counts are therefore **not claimed from this run** and should be confirmed locally in PowerShell/bash with `pytest -v` and `python run_attacks.py --attack all`.
- **Known minor limitations:**
  - In `server.py` (`POST /admin/tasks/run` with `run_async=True`), the synchronous pre-check validates `anchors["declared_amount"] is None` (HTTP 400), while a `DECLARED_AMOUNT != TOTAL` conflict submitted asynchronously passes the pre-check and is caught immediately by `TaskManager.intake_invoice`, transitioning cleanly to `manual_triage` with zero assignments or penalties.
  - `data/network.db` is local demo state on disk; deleting `<db_path>.keystore.json` without resetting the DB intentionally raises `RuntimeError` rather than silently overwriting agent identities.
