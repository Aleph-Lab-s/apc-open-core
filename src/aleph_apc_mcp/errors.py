"""Public exception types for the Aleph APC Developer Kit."""

class APCError(Exception):
    """Base class for APC developer-kit errors."""

class Denied(APCError):
    """An action was denied because its authorization binding was invalid."""

class InvalidPermit(APCError):
    """A permit was malformed, expired, or had an invalid signature."""

class ReplayDetected(APCError):
    """A single-use permit nonce has already been consumed."""
