"""Domain models, enums, and exact Decimal money helpers."""

from __future__ import annotations

from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from enum import Enum
import re
from typing import Annotated, Any

from pydantic import BaseModel, BeforeValidator, Field, PlainSerializer, field_validator

MONEY_QUANT = Decimal("0.01")
_VALID_MONEY_RE = re.compile(r"\A-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\Z")


def to_money(value: Decimal | int | str | float) -> Decimal:
    """Convert a numeric or string value to a 2-dp Decimal using ROUND_HALF_UP."""
    if isinstance(value, bool):
        raise ValueError("Boolean is not a valid monetary amount")
    if isinstance(value, str):
        raw = value.strip()
        if not _VALID_MONEY_RE.fullmatch(raw):
            raise ValueError(f"Invalid monetary amount: {value!r}")
        dec = Decimal(raw.replace(",", ""))
    elif isinstance(value, Decimal):
        dec = value
    else:
        try:
            dec = Decimal(str(value).strip())
        except (InvalidOperation, ValueError) as exc:
            raise ValueError(f"Invalid monetary amount: {value!r}") from exc
    if not dec.is_finite():
        raise ValueError(f"Non-finite monetary amount: {value!r}")
    return dec.quantize(MONEY_QUANT, rounding=ROUND_HALF_UP)


def money_str(value: Decimal | int | str | float) -> str:
    """Format any money value as a fixed 2-dp decimal string."""
    return f"{to_money(value):.2f}"


def _to_decimal(value: Decimal | int | str | float) -> Decimal:
    """Convert a non-boolean numeric or string value to a finite Decimal."""
    if isinstance(value, bool):
        raise ValueError("Boolean is not a valid decimal value")
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value).strip())
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"Invalid decimal value: {value!r}") from exc
    if not dec.is_finite():
        raise ValueError(f"Non-finite decimal value: {value!r}")
    return dec


Money = Annotated[
    Decimal,
    BeforeValidator(to_money),
    PlainSerializer(money_str, return_type=str, when_used="json"),
]
Quantity = Annotated[Decimal, BeforeValidator(_to_decimal)]


class AgentStatus(str, Enum):
    ACTIVE = "active"
    PAUSED = "paused"
    QUARANTINED = "quarantined"


class TaskStatus(str, Enum):
    INTAKE = "intake"
    ASSIGNED = "assigned"
    EXTRACTED = "extracted"
    VERIFIED = "verified"
    DONE = "done"
    FAILED = "failed"
    MANUAL_TRIAGE = "manual_triage"
    ESCALATED_NO_AGENT = "escalated_no_agent"
    ESCALATED_MAX_RETRIES = "escalated_max_retries"


class AttemptStatus(str, Enum):
    ASSIGNED = "assigned"
    SUBMITTED = "submitted"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    REVOKED = "revoked"


class Verdict(str, Enum):
    OK = "OK"
    FLAGGED = "FLAGGED"


class AgentProfile(BaseModel):
    agent_id: str
    owner_id: str
    capabilities: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    permanent_max_amount_scope: Money
    status: AgentStatus = AgentStatus.ACTIVE
    public_key_b64: str
    trust_score: float
    completed_tasks: int = 0
    created_at: str
    quarantine_reason: str | None = None


class LineItem(BaseModel):
    description: str
    qty: Quantity
    unit_price: Money
    amount: Money


class ExtractedInvoice(BaseModel):
    vendor_name: str
    bank_account: str
    line_items: list[LineItem]
    subtotal: Money
    discount: Money = Decimal("0.00")
    tax: Money = Decimal("0.00")
    total: Money


class VerificationResult(BaseModel):
    math_ok: bool
    vendor_match: bool
    vendor_known: bool
    verdict: Verdict
    reasons: list[str] = Field(default_factory=list)


class SignedEnvelope(BaseModel):
    agent_id: str
    recipient_id: str
    task_id: str
    attempt_id: int
    action: str
    nonce: str
    timestamp: str
    payload: dict[str, Any] = Field(default_factory=dict)
    signature_b64: str


class ReviewSubmission(BaseModel):
    task_token: str
    target_id: str
    stars: int = Field(ge=1, le=5)
    comment: str = ""

    @field_validator("stars", mode="before")
    @classmethod
    def _reject_bool_stars(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("stars must be an integer between 1 and 5")
        return value
