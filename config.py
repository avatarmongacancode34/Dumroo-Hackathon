"""Centralized trust policy, thresholds, delegation tiers, and runtime settings."""

from __future__ import annotations

from decimal import Decimal


class TrustPolicy:
    """Single source of truth for all trust rules, penalties, and delegation limits."""

    # Core trust bounds and quarantine rule
    INITIAL_TRUST: float = 50.0
    MIN_TRUST: float = 0.0
    MAX_TRUST: float = 100.0
    QUARANTINE_THRESHOLD: float = 40.0  # single line edit (e.g., 40 -> 45)

    # Objective task rewards and penalties
    VERIFIED_TASK_REWARD: float = 3.0
    FORMAT_ERROR_PENALTY: float = -3.0
    INACCURATE_EXTRACTION_PENALTY: float = -15.0
    AUTHENTICATED_IMPERSONATION_PENALTY: float = -20.0
    REVIEW_ABUSE_PENALTY: float = -5.0

    # Peer review bounds and weighting
    MAX_COMBINED_REVIEW_DELTA: float = 1.0  # clamped to [-1.0, +1.0] per task attempt
    REVIEW_FULL_WEIGHT_TASKS: int = 5

    # Task lifecycle, freshness, and Sybil detection
    MAX_RETRIES: int = 2  # 3 total attempts
    ENVELOPE_MAX_AGE_SECONDS: int = 300
    SYBIL_CLUSTER_WINDOW_SECONDS: int = 60
    SYBIL_CLUSTER_MIN_COUNT: int = 3

    # Demo and server defaults
    DEMO_STEP_DELAY_SECONDS: float = 0.0
    HOST: str = "127.0.0.1"
    DB_PATH: str = "data/network.db"

    # Continuous risk-based delegation tiers (upper-exclusive bounds; no fractional gaps)
    QUARANTINE_LIMIT: Decimal = Decimal("0.00")
    DELEGATION_TIERS: tuple[tuple[float, Decimal], ...] = (
        (60.0, Decimal("1000.00")),
        (75.0, Decimal("10000.00")),
        (90.0, Decimal("50000.00")),
    )
    MAX_DELEGATION_LIMIT: Decimal = Decimal("100000.00")

    @classmethod
    def clamp_trust(cls, score: float) -> float:
        """Clamp trust score to [MIN_TRUST, MAX_TRUST] rounded to 4 decimal places."""
        bounded = max(cls.MIN_TRUST, min(cls.MAX_TRUST, float(score)))
        return round(bounded, 4)

    @classmethod
    def is_quarantined_score(cls, score: float) -> bool:
        """Return True if a trust score falls below the quarantine threshold."""
        return float(score) < cls.QUARANTINE_THRESHOLD

    @classmethod
    def trust_limit(cls, score: float) -> Decimal:
        """Return the maximum invoice amount allowed for a given trust score."""
        if cls.is_quarantined_score(score):
            return cls.QUARANTINE_LIMIT
        for upper_exclusive, limit in cls.DELEGATION_TIERS:
            if float(score) < upper_exclusive:
                return limit
        return cls.MAX_DELEGATION_LIMIT

    @classmethod
    def effective_limit(
        cls,
        score: float,
        permanent_max_amount_scope: Decimal,
    ) -> Decimal:
        """Return the active delegation cap: min(permanent_scope, trust_limit)."""
        return min(permanent_max_amount_scope, cls.trust_limit(score))
