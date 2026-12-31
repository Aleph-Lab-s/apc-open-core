import pytest

from aleph_apc_mcp import InMemoryNonceGuard, ReplayDetected


def test_nonce_can_only_be_consumed_once():
    guard = InMemoryNonceGuard()
    guard.consume("n-1", 200, now=100)
    with pytest.raises(ReplayDetected):
        guard.consume("n-1", 200, now=100)


def test_expired_nonce_is_rejected_and_old_entries_are_pruned():
    guard = InMemoryNonceGuard()
    guard.consume("old", 101, now=100)
    with pytest.raises(ReplayDetected, match="expired"):
        guard.consume("new", 99, now=100)
    guard.consume("new", 200, now=102)
    assert len(guard) == 1
