"""Optional integration marker; skipped unless a disposable Postgres URL is configured."""

from __future__ import annotations

import os

import pytest

POSTGRES_CONFIGURED = bool(os.environ.get("APC_TEST_POSTGRES_URL"))


@pytest.mark.skipif(not POSTGRES_CONFIGURED, reason="APC_TEST_POSTGRES_URL is not configured")
def test_optional_external_store_contract_is_not_part_of_the_local_developer_kit() -> None:
    """Downstream integrations may use this marker; no database adapter ships here."""

    pytest.skip("No external-store adapter is shipped in aleph-apc-mcp")
