"""Ed25519 key generation, canonical JSON serialization, and envelope authentication."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
import json
from typing import Any
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from pydantic import BaseModel

from models import SignedEnvelope, money_str

ENVELOPE_SIGNED_FIELDS: tuple[str, ...] = (
    "agent_id",
    "recipient_id",
    "task_id",
    "attempt_id",
    "action",
    "nonce",
    "timestamp",
    "payload",
)
_ED25519_PUBLIC_KEY_LEN = 32
_ED25519_SIGNATURE_LEN = 64


@dataclass(frozen=True, repr=False)
class AgentKeyPair:
    """In-memory Ed25519 key pair; private key is never serialized into registry models."""

    private_key: Ed25519PrivateKey
    public_key_b64: str

    def __repr__(self) -> str:
        return f"AgentKeyPair(public_key_b64={self.public_key_b64!r})"


def generate_keypair() -> AgentKeyPair:
    """Generate a fresh Ed25519 key pair with raw 32-byte base64 public key."""
    private_key = Ed25519PrivateKey.generate()
    raw_public = private_key.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    public_key_b64 = base64.b64encode(raw_public).decode("ascii")
    return AgentKeyPair(private_key=private_key, public_key_b64=public_key_b64)


def public_key_from_b64(b64_key: str) -> Ed25519PublicKey:
    """Decode a base64-encoded raw 32-byte Ed25519 public key."""
    raw = base64.b64decode(b64_key.encode("ascii"), validate=True)
    if len(raw) != _ED25519_PUBLIC_KEY_LEN:
        raise ValueError(f"Expected {_ED25519_PUBLIC_KEY_LEN}-byte Ed25519 public key")
    return Ed25519PublicKey.from_public_bytes(raw)


def keypair_to_private_b64(keypair: AgentKeyPair) -> str:
    """Serialize raw 32-byte Ed25519 private key to base64 for local sidecar keystore only."""
    raw_private = keypair.private_key.private_bytes(
        encoding=Encoding.Raw,
        format=PrivateFormat.Raw,
        encryption_algorithm=NoEncryption(),
    )
    return base64.b64encode(raw_private).decode("ascii")


def keypair_from_private_b64(b64_private_key: str) -> AgentKeyPair:
    """Reconstruct an AgentKeyPair from a base64-encoded raw 32-byte Ed25519 private key."""
    raw_private = base64.b64decode(b64_private_key.encode("ascii"), validate=True)
    if len(raw_private) != _ED25519_PUBLIC_KEY_LEN:
        raise ValueError(f"Expected {_ED25519_PUBLIC_KEY_LEN}-byte Ed25519 private key")
    private_key = Ed25519PrivateKey.from_private_bytes(raw_private)
    raw_public = private_key.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return AgentKeyPair(
        private_key=private_key,
        public_key_b64=base64.b64encode(raw_public).decode("ascii"),
    )


def _json_default(obj: Any) -> Any:
    if isinstance(obj, Decimal):
        return money_str(obj)
    if isinstance(obj, BaseModel):
        return obj.model_dump(mode="json")
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def canonical_json(data: Any) -> bytes:
    """Serialize data deterministically to UTF-8/ASCII canonical JSON bytes."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=_json_default,
    ).encode("ascii")


def envelope_signing_bytes(envelope: SignedEnvelope | dict[str, Any]) -> bytes:
    """Return canonical signing bytes for an envelope, excluding signature_b64."""
    if isinstance(envelope, SignedEnvelope):
        signing_doc = {field: getattr(envelope, field) for field in ENVELOPE_SIGNED_FIELDS}
    elif isinstance(envelope, dict):
        signing_doc = {field: envelope[field] for field in ENVELOPE_SIGNED_FIELDS}
    else:
        raise TypeError("envelope must be a SignedEnvelope or dict")
    return canonical_json(signing_doc)


def make_nonce() -> str:
    """Generate a unique per-message nonce."""
    return uuid.uuid4().hex


def utc_now_iso() -> str:
    """Return current UTC time as an ISO-8601 string with Z suffix."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def is_timestamp_fresh(timestamp_iso: str, max_age_seconds: int) -> bool:
    """Return True if timestamp_iso is a valid timezone-aware UTC timestamp within max_age_seconds."""
    if max_age_seconds < 0:
        return False
    try:
        normalized = timestamp_iso.strip()
        if normalized.endswith("Z"):
            normalized = f"{normalized[:-1]}+00:00"
        ts = datetime.fromisoformat(normalized)
    except (AttributeError, ValueError, TypeError):
        return False
    if ts.tzinfo is None:
        return False
    now = datetime.now(timezone.utc)
    delta_seconds = abs((now - ts.astimezone(timezone.utc)).total_seconds())
    return delta_seconds <= max_age_seconds


def sign_envelope(
    keypair: AgentKeyPair,
    agent_id: str,
    recipient_id: str,
    task_id: str,
    attempt_id: int,
    action: str,
    payload: dict[str, Any],
    nonce: str | None = None,
    timestamp: str | None = None,
) -> SignedEnvelope:
    """Build and Ed25519-sign a SignedEnvelope covering all header fields and payload."""
    actual_nonce = nonce if nonce is not None else make_nonce()
    actual_timestamp = timestamp if timestamp is not None else utc_now_iso()
    signing_doc = {
        "agent_id": agent_id,
        "recipient_id": recipient_id,
        "task_id": task_id,
        "attempt_id": attempt_id,
        "action": action,
        "nonce": actual_nonce,
        "timestamp": actual_timestamp,
        "payload": payload,
    }
    signature = keypair.private_key.sign(envelope_signing_bytes(signing_doc))
    signature_b64 = base64.b64encode(signature).decode("ascii")
    return SignedEnvelope(
        **signing_doc,
        signature_b64=signature_b64,
    )


def verify_envelope_signature(envelope: SignedEnvelope, public_key_b64: str) -> bool:
    """Verify an envelope's Ed25519 signature against a base64 public key."""
    try:
        public_key = public_key_from_b64(public_key_b64)
        signature = base64.b64decode(envelope.signature_b64.encode("ascii"), validate=True)
        if len(signature) != _ED25519_SIGNATURE_LEN:
            return False
        public_key.verify(signature, envelope_signing_bytes(envelope))
        return True
    except (InvalidSignature, ValueError, TypeError, binascii.Error, UnicodeEncodeError):
        return False
