"""Cryptographic exact-action permits for local developer integrations."""

from __future__ import annotations

import base64
import binascii
import hashlib
import time
import uuid
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import canonicalize
from .errors import InvalidPermit

_DOMAIN = b"ALEPH-APC-MCP-ACTION-BINDING-V1\x00"
_REQUIRED_PAYLOAD_FIELDS = {
    "version", "action", "resource", "parameters", "nonce", "issued_at", "expires_at",
}


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64decode(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise InvalidPermit("missing signature")
    try:
        padded = value + "=" * (-len(value) % 4)
        return base64.b64decode(padded, altchars=b"-_", validate=True)
    except (ValueError, TypeError, binascii.Error) as exc:
        raise InvalidPermit("malformed signature encoding") from exc


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate an ephemeral Ed25519 key pair for local development and tests."""
    private_key = Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def public_key_bytes(public_key: Ed25519PublicKey) -> bytes:
    """Export a raw 32-byte Ed25519 public key."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def load_public_key(value: str | bytes) -> Ed25519PublicKey:
    """Load a raw public key encoded as base64url or bytes."""
    if isinstance(value, str):
        try:
            padded = value + "=" * (-len(value) % 4)
            raw = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
        except (binascii.Error, UnicodeEncodeError, ValueError, TypeError) as exc:
            raise InvalidPermit("invalid public key encoding") from exc
    else:
        raw = value
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except (ValueError, TypeError) as exc:
        raise InvalidPermit("invalid Ed25519 public key") from exc


def build_payload(
    *,
    action: str,
    resource: str,
    parameters: Mapping[str, Any],
    ttl_seconds: int = 60,
    nonce: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Create a versioned permit payload binding an exact action and parameters."""
    if not action or not isinstance(action, str):
        raise ValueError("action must be a non-empty string")
    if not resource or not isinstance(resource, str):
        raise ValueError("resource must be a non-empty string")
    if not isinstance(parameters, Mapping):
        raise ValueError("parameters must be an object")
    if not 1 <= ttl_seconds <= 300:
        raise ValueError("ttl_seconds must be between 1 and 300")
    issued_at = int(time.time()) if now is None else int(now)
    payload = {
        "version": 1,
        "action": action,
        "resource": resource,
        "parameters": dict(parameters),
        "nonce": nonce or uuid.uuid4().hex,
        "issued_at": issued_at,
        "expires_at": issued_at + ttl_seconds,
    }
    canonicalize(payload)
    return payload


def sign_payload(
    private_key: Ed25519PrivateKey, payload: Mapping[str, Any]
) -> dict[str, Any]:
    """Sign a permit payload and return the portable permit envelope."""
    canonical_payload = canonicalize(dict(payload))
    signature = private_key.sign(_DOMAIN + canonical_payload)
    payload_digest = hashlib.sha256(_DOMAIN + canonical_payload).hexdigest()
    return {
        "payload": dict(payload),
        "signature": _b64encode(signature),
        "digest": payload_digest,
    }


def issue_permit(
    private_key: Ed25519PrivateKey,
    *,
    action: str,
    resource: str,
    parameters: Mapping[str, Any],
    ttl_seconds: int = 60,
    nonce: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Build and sign an exact-action permit."""
    payload = build_payload(
        action=action,
        resource=resource,
        parameters=parameters,
        ttl_seconds=ttl_seconds,
        nonce=nonce,
        now=now,
    )
    return sign_payload(private_key, payload)


def verify_permit(
    public_key: Ed25519PublicKey,
    permit: Mapping[str, Any],
    *,
    expected_action: str,
    expected_resource: str,
    expected_parameters: Mapping[str, Any],
    now: int | None = None,
) -> dict[str, Any]:
    """Verify signature, lifetime, and exact action/resource/parameter equality."""
    if not isinstance(permit, Mapping) or set(permit) != {"payload", "signature", "digest"}:
        raise InvalidPermit("permit must contain payload, signature, and digest")
    payload = permit.get("payload")
    if not isinstance(payload, Mapping) or set(payload) != _REQUIRED_PAYLOAD_FIELDS:
        raise InvalidPermit("permit payload has an invalid shape")
    if payload.get("version") != 1 or isinstance(payload.get("version"), bool):
        raise InvalidPermit("unsupported permit version")
    signature = _b64decode(permit.get("signature"))
    canonical_payload = canonicalize(dict(payload))
    expected_digest = hashlib.sha256(_DOMAIN + canonical_payload).hexdigest()
    if permit.get("digest") != expected_digest:
        raise InvalidPermit("permit digest does not match its payload")
    try:
        public_key.verify(signature, _DOMAIN + canonical_payload)
    except InvalidSignature as exc:
        raise InvalidPermit("signature verification failed") from exc
    current = int(time.time()) if now is None else int(now)
    issued_at, expires_at = payload.get("issued_at"), payload.get("expires_at")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise InvalidPermit("invalid issued_at")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise InvalidPermit("invalid expires_at")
    if expires_at <= issued_at or expires_at - issued_at > 300:
        raise InvalidPermit("invalid permit lifetime")
    if current < issued_at - 5 or current >= expires_at:
        raise InvalidPermit("permit is not currently valid")
    if payload.get("action") != expected_action:
        raise InvalidPermit("action does not match the signed permit")
    if payload.get("resource") != expected_resource:
        raise InvalidPermit("resource does not match the signed permit")
    if canonicalize(payload.get("parameters")) != canonicalize(dict(expected_parameters)):
        raise InvalidPermit("parameters do not match the signed permit")
    if not isinstance(payload.get("nonce"), str) or not payload["nonce"]:
        raise InvalidPermit("invalid nonce")
    return dict(payload)
