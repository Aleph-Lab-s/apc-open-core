"""GitHub Action entry point: verify an exact-action permit without performing effects."""

from __future__ import annotations

import os
import sys

from .binding import load_public_key, verify_permit
from .canonical import strict_json_loads
from .errors import APCError


def main() -> int:
    """Verify JSON inputs supplied by the composite GitHub Action."""
    try:
        public_key = load_public_key(os.environ["APC_TRUSTED_PUBLIC_KEY"])
        permit = strict_json_loads(os.environ["APC_PERMIT_JSON"])
        parameters = strict_json_loads(os.environ["APC_PARAMETERS_JSON"])
        if not isinstance(permit, dict) or not isinstance(parameters, dict):
            raise ValueError("permit and parameters must be JSON objects")
        payload = verify_permit(
            public_key,
            permit,
            expected_action=os.environ["APC_ACTION"],
            expected_resource=os.environ["APC_RESOURCE"],
            expected_parameters=parameters,
        )
        print(f"ALLOW: verified {payload['action']} on {payload['resource']}")
        return 0
    except (APCError, KeyError, ValueError, TypeError) as exc:
        print(f"DENY: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
