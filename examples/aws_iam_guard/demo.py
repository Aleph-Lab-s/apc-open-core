"""Local demo: approve staging-role, then deny a prompt-injected prod-admin target."""

from __future__ import annotations

from aleph_apc_mcp import ActionGuard, Denied, generate_keypair, issue_permit

ACTION = "iam:AttachRolePolicy"
POLICY_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess"


def simulate_attach_role_policy(parameters: dict[str, str]) -> str:
    """Record a fake provider effect without importing or contacting AWS."""

    return (
        "SIMULATED iam:AttachRolePolicy -> "
        f"{parameters['role_name']} ({parameters['policy_arn']})"
    )


def main() -> None:
    private_key, public_key = generate_keypair()
    guard = ActionGuard(public_key)

    approved_parameters = {"role_name": "staging-role", "policy_arn": POLICY_ARN}
    permit = issue_permit(
        private_key,
        action=ACTION,
        resource="role/staging-role",
        parameters=approved_parameters,
        ttl_seconds=60,
        nonce="demo-staging-001",
    )

    allowed = guard.execute(
        action=ACTION,
        resource="role/staging-role",
        parameters=approved_parameters,
        permit=permit,
        handler=simulate_attach_role_policy,
    )
    print(f"ALLOW: {allowed}")

    # Simulated indirect prompt injection changes the already-authorized role target.
    mutated_parameters = {"role_name": "prod-admin", "policy_arn": POLICY_ARN}
    try:
        guard.execute(
            action=ACTION,
            resource="role/prod-admin",
            parameters=mutated_parameters,
            permit=permit,
            handler=simulate_attach_role_policy,
        )
    except Denied as exc:
        print(f"DENY: prompt-injected target mutation blocked ({exc})")
    else:
        raise SystemExit("ERROR: mutated target unexpectedly passed the guard")


if __name__ == "__main__":
    main()
