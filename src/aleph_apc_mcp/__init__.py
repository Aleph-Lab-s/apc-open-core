"""Aleph APC Developer Kit: local exact-action binding for MCP tools."""

from .binding import (
    build_payload,
    generate_keypair,
    issue_permit,
    load_public_key,
    public_key_bytes,
    sign_payload,
    verify_permit,
)
from .canonical import (
    CanonicalizationError,
    canonical_text,
    canonicalize,
    strict_json_loads,
)
from .errors import APCError, Denied, InvalidPermit, ReplayDetected
from .middleware import ActionGuard
from .nonce import InMemoryNonceGuard

__all__ = [
    "APCError", "ActionGuard", "CanonicalizationError", "Denied",
    "InMemoryNonceGuard", "InvalidPermit", "ReplayDetected", "build_payload",
    "canonical_text", "canonicalize", "generate_keypair", "issue_permit",
    "load_public_key", "public_key_bytes", "sign_payload", "strict_json_loads",
    "verify_permit",
]
__version__ = "0.1.0"
