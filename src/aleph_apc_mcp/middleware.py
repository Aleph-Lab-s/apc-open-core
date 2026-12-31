"""Fail-closed middleware that verifies a signed permit before a tool effect."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, TypeVar

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .binding import verify_permit
from .errors import Denied, InvalidPermit, ReplayDetected
from .nonce import InMemoryNonceGuard

T = TypeVar("T")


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
        """Run handler only when signature and exact action binding validate."""
        try:
            payload = verify_permit(
                self.public_key,
                permit,
                expected_action=action,
                expected_resource=resource,
                expected_parameters=parameters,
                now=now,
            )
            self.nonce_guard.consume(payload["nonce"], payload["expires_at"], now=now)
        except (InvalidPermit, ReplayDetected, TypeError, ValueError, KeyError) as exc:
            raise Denied(str(exc)) from exc
        except Exception as exc:
            raise Denied("authorization verification failed") from exc
        return handler(parameters)
