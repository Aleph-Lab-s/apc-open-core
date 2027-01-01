"""Fail-closed middleware that verifies a signed permit before a tool effect."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, TypeVar

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .binding import verify_permit
from .canonical import CanonicalizationError, canonicalize, strict_json_loads
from .errors import Denied, InvalidPermit, ReplayDetected
from .nonce import InMemoryNonceGuard

T = TypeVar("T")


def _json_snapshot(value: Mapping[str, Any], *, label: str) -> dict[str, Any]:
    """Create an independent JSON snapshot, rejecting values outside the permit model."""
    try:
        snapshot = strict_json_loads(canonicalize(dict(value)))
    except (CanonicalizationError, TypeError, ValueError) as exc:
        raise Denied(f"{label} must be a valid JSON object") from exc
    if not isinstance(snapshot, dict):
        raise Denied(f"{label} must be a valid JSON object")
    return snapshot


class ActionGuard:
    """Verify exact-action authority and single-use permit before calling a handler."""

    def __init__(
        self,
        public_key: Ed25519PublicKey,
        *,
        nonce_guard: InMemoryNonceGuard | None = None,
    ) -> None:
        self.public_key = public_key
        self.nonce_guard = nonce_guard or InMemoryNonceGuard()

    def execute(
        self,
        *,
        action: str,
        resource: str,
        parameters: Mapping[str, Any],
        permit: Mapping[str, Any],
        handler: Callable[[Mapping[str, Any]], T],
        now: int | None = None,
    ) -> T:
        """Verify and execute using the exact detached JSON snapshot that was authorized.

        The caller's mappings are never passed to the effect handler. This prevents
        caller-side mutation after verification from changing the values executed.
        """
        if not isinstance(parameters, Mapping) or not isinstance(permit, Mapping):
            raise Denied("authorization parameters and permit must be objects")

        parameters_snapshot = _json_snapshot(parameters, label="parameters")
        permit_snapshot = _json_snapshot(permit, label="permit")

        try:
            payload = verify_permit(
                self.public_key,
                permit_snapshot,
                expected_action=action,
                expected_resource=resource,
                expected_parameters=parameters_snapshot,
                now=now,
            )
            self.nonce_guard.consume(payload["nonce"], payload["expires_at"], now=now)
        except (InvalidPermit, ReplayDetected, TypeError, ValueError, KeyError) as exc:
            raise Denied(str(exc)) from exc
        except Exception as exc:
            raise Denied("authorization verification failed") from exc
        return handler(parameters_snapshot)
