"""Thread-safe in-memory single-use nonce guard."""

from __future__ import annotations

import threading
import time

from .errors import ReplayDetected


class InMemoryNonceGuard:
    """Consume each permit nonce at most once within this process."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._consumed: dict[str, int] = {}

    def consume(self, nonce: str, expires_at: int, *, now: int | None = None) -> None:
        current = int(time.time()) if now is None else int(now)
        if not isinstance(nonce, str) or not nonce or expires_at <= current:
            raise ReplayDetected("nonce is missing or its permit has expired")
        with self._lock:
            expired = [key for key, expiry in self._consumed.items() if expiry <= current]
            for key in expired:
                del self._consumed[key]
            if nonce in self._consumed:
                raise ReplayDetected("permit nonce has already been consumed")
            self._consumed[nonce] = expires_at

    def __len__(self) -> int:
        with self._lock:
            return len(self._consumed)
