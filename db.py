"""SQLite persistence layer with atomic transactions, schema setup, and seeding."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterator

from config import TrustPolicy
from crypto_auth import canonical_json
from models import AgentStatus, money_str, to_money

STATIC_SEED_TIMESTAMP = "2026-01-01T00:00:00Z"

DEFAULT_OWNERS: tuple[tuple[str, str], ...] = (
    ("org_operations", "Operations"),
    ("org_doc_services", "Document Services"),
    ("org_ap_ops", "AP Operations"),
    ("org_risk_audit", "Risk & Audit"),
    ("org_internal_audit", "Internal Audit"),
    ("org_external_test", "External Test"),
    ("org_shady", "Shady Org"),
    ("org_unknown", "Unknown Org"),
)

DEFAULT_VENDORS: tuple[tuple[str, str], ...] = (
    ("Acme Supplies Ltd", "ACCT-1001-4321"),
    ("Nordic Paper Co", "ACCT-2002-7788"),
    ("Metro Logistics Inc", "ACCT-3003-5544"),
)

DEFAULT_AGENTS: tuple[dict[str, Any], ...] = (
    {
        "agent_id": "coordinator_alpha",
        "owner_id": "org_operations",
        "capabilities": ["intake_and_route"],
        "permissions": ["can_discover", "can_delegate", "can_review"],
        "permanent_max_amount_scope": "100000.00",
        "trust_score": 90.0,
        "completed_tasks": 12,
        "created_at": "2026-01-01T00:00:01Z",
    },
    {
        "agent_id": "extractor_prime",
        "owner_id": "org_doc_services",
        "capabilities": ["extract_fields"],
        "permissions": ["can_extract"],
        "permanent_max_amount_scope": "50000.00",
        "trust_score": 92.0,
        "completed_tasks": 14,
        "created_at": "2026-01-01T00:00:02Z",
    },
    {
        "agent_id": "extractor_standard",
        "owner_id": "org_ap_ops",
        "capabilities": ["extract_fields"],
        "permissions": ["can_extract"],
        "permanent_max_amount_scope": "100000.00",
        "trust_score": 90.0,
        "completed_tasks": 8,
        "created_at": "2026-01-01T00:00:03Z",
    },
    {
        "agent_id": "extractor_junior",
        "owner_id": "org_doc_services",
        "capabilities": ["extract_fields"],
        "permissions": ["can_extract"],
        "permanent_max_amount_scope": "10000.00",
        "trust_score": 61.0,
        "completed_tasks": 2,
        "created_at": "2026-01-01T00:00:04Z",
    },
    {
        "agent_id": "verifier_shield",
        "owner_id": "org_risk_audit",
        "capabilities": ["verify_invoice"],
        "permissions": ["can_verify", "can_review"],
        "permanent_max_amount_scope": "100000.00",
        "trust_score": 90.0,
        "completed_tasks": 12,
        "created_at": "2026-01-01T00:00:05Z",
    },
    {
        "agent_id": "verifier_backup",
        "owner_id": "org_internal_audit",
        "capabilities": ["verify_invoice"],
        "permissions": ["can_verify", "can_review"],
        "permanent_max_amount_scope": "100000.00",
        "trust_score": 78.0,
        "completed_tasks": 4,
        "created_at": "2026-01-01T00:00:06Z",
    },
)

DEFAULT_AGENT_IDS: tuple[str, ...] = tuple(spec["agent_id"] for spec in DEFAULT_AGENTS)

_SCHEMA_SQL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS owners (
        owner_id TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS vendors (
        vendor_name TEXT PRIMARY KEY,
        approved_bank_account TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS agents (
        agent_id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL REFERENCES owners(owner_id),
        capabilities_json TEXT NOT NULL,
        permissions_json TEXT NOT NULL,
        permanent_max_amount_scope TEXT NOT NULL,
        status TEXT NOT NULL,
        public_key_b64 TEXT NOT NULL,
        trust_score REAL NOT NULL,
        completed_tasks INTEGER NOT NULL DEFAULT 0,
        quarantine_reason TEXT,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS tasks (
        task_id TEXT PRIMARY KEY,
        raw_invoice TEXT NOT NULL,
        declared_amount TEXT,
        status TEXT NOT NULL,
        current_extractor_id TEXT,
        current_verifier_id TEXT,
        current_attempt_id INTEGER NOT NULL DEFAULT 0,
        excluded_agents_json TEXT NOT NULL DEFAULT '[]',
        extracted_json TEXT,
        verification_json TEXT,
        final_verdict TEXT,
        reason TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS task_attempts (
        task_id TEXT NOT NULL REFERENCES tasks(task_id),
        attempt_id INTEGER NOT NULL,
        agent_id TEXT NOT NULL REFERENCES agents(agent_id),
        role TEXT NOT NULL,
        status TEXT NOT NULL,
        output_json TEXT,
        failure_reason TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (task_id, attempt_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS used_nonces (
        agent_id TEXT NOT NULL,
        nonce TEXT NOT NULL,
        task_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (agent_id, nonce)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS review_tokens (
        token_hash TEXT PRIMARY KEY,
        task_id TEXT NOT NULL,
        attempt_id INTEGER NOT NULL,
        reviewer_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS reviews (
        review_id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id TEXT NOT NULL,
        attempt_id INTEGER NOT NULL,
        reviewer_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        stars INTEGER NOT NULL,
        weighted_delta REAL NOT NULL,
        comment TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL,
        rejection_reason TEXT,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL,
        actor_id TEXT,
        task_id TEXT,
        details_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_log_tamper_demo (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL,
        actor_id TEXT,
        task_id TEXT,
        details_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
    )
    """,
)

_RESET_DELETE_ORDER: tuple[str, ...] = (
    "audit_log_tamper_demo",
    "audit_log",
    "reviews",
    "review_tokens",
    "used_nonces",
    "task_attempts",
    "tasks",
    "agents",
    "vendors",
    "owners",
)


class Database:
    """Thread-safe SQLite wrapper using WAL mode, foreign keys, and BEGIN IMMEDIATE."""

    def __init__(self, db_path: str | Path = TrustPolicy.DB_PATH) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:" and not self.db_path.startswith("file:"):
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._tx_depth = 0
        self._conn = sqlite3.connect(
            self.db_path,
            isolation_level=None,
            timeout=10.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self.init_schema()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        """Yield the SQLite connection under the re-entrant lock for read queries."""
        with self._lock:
            yield self._conn

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Alias for read() guarded by the database lock."""
        with self.read() as conn:
            yield conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Run an atomic BEGIN IMMEDIATE transaction (nested calls use savepoints)."""
        with self._lock:
            nested = self._tx_depth > 0
            savepoint = f"sp_{self._tx_depth}"
            if nested:
                self._conn.execute(f"SAVEPOINT {savepoint}")
            else:
                self._conn.execute("BEGIN IMMEDIATE")
            self._tx_depth += 1
            try:
                yield self._conn
            except BaseException:
                self._tx_depth -= 1
                if nested:
                    self._conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                    self._conn.execute(f"RELEASE SAVEPOINT {savepoint}")
                else:
                    self._conn.execute("ROLLBACK")
                raise
            else:
                self._tx_depth -= 1
                if nested:
                    self._conn.execute(f"RELEASE SAVEPOINT {savepoint}")
                else:
                    self._conn.execute("COMMIT")

    def init_schema(self) -> None:
        """Idempotently create all 10 relational tables."""
        with self.transaction() as conn:
            for statement in _SCHEMA_SQL:
                conn.execute(statement)

    def seed_static_data(self, conn: sqlite3.Connection) -> None:
        """Idempotently seed synthetic owners and the read-only mock vendor table."""
        conn.executemany(
            "INSERT OR IGNORE INTO owners (owner_id, display_name, created_at) VALUES (?, ?, ?)",
            [(owner_id, name, STATIC_SEED_TIMESTAMP) for owner_id, name in DEFAULT_OWNERS],
        )
        conn.executemany(
            "INSERT OR IGNORE INTO vendors (vendor_name, approved_bank_account, created_at) VALUES (?, ?, ?)",
            [(vendor, acct, STATIC_SEED_TIMESTAMP) for vendor, acct in DEFAULT_VENDORS],
        )

    def seed_default_agents(
        self,
        conn: sqlite3.Connection,
        public_keys: dict[str, str],
    ) -> None:
        """Idempotently seed the 6 core agents using caller-provided Ed25519 public keys."""
        missing = [
            spec["agent_id"]
            for spec in DEFAULT_AGENTS
            if not public_keys.get(spec["agent_id"])
        ]
        if missing:
            raise ValueError(
                f"Missing public_key_b64 for default agents: {', '.join(missing)}"
            )

        rows = [
            (
                spec["agent_id"],
                spec["owner_id"],
                canonical_json(spec["capabilities"]).decode("ascii"),
                canonical_json(spec["permissions"]).decode("ascii"),
                money_str(to_money(spec["permanent_max_amount_scope"])),
                AgentStatus.ACTIVE.value,
                public_keys[spec["agent_id"]],
                TrustPolicy.clamp_trust(spec["trust_score"]),
                int(spec["completed_tasks"]),
                None,
                spec["created_at"],
            )
            for spec in DEFAULT_AGENTS
        ]
        conn.executemany(
            """
            INSERT OR IGNORE INTO agents (
                agent_id,
                owner_id,
                capabilities_json,
                permissions_json,
                permanent_max_amount_scope,
                status,
                public_key_b64,
                trust_score,
                completed_tasks,
                quarantine_reason,
                created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )

    def agent_count(self) -> int:
        """Return the number of enrolled agents currently stored in SQLite."""
        with self.read() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM agents").fetchone()
            return int(row["cnt"])

    def reset_db(self, public_keys: dict[str, str] | None = None) -> None:
        """Atomically clear all tables, reset autoincrement counters, and re-seed."""
        with self.transaction() as conn:
            for table in _RESET_DELETE_ORDER:
                conn.execute(f"DELETE FROM {table}")
            has_seq = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'"
            ).fetchone()
            if has_seq is not None:
                conn.execute("DELETE FROM sqlite_sequence")
            self.seed_static_data(conn)
            if public_keys is not None:
                self.seed_default_agents(conn, public_keys)
