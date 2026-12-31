from __future__ import annotations

import pytest

from aleph_apc_mcp import ActionGuard, Denied, generate_keypair, issue_permit

ACTION = "iam:AttachRolePolicy"
PARAMETERS = {
    "role_name": "staging-role",
    "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
}
NOW = 1_700_000_000


def make_permit(nonce: str = "permit-001"):
    private_key, public_key = generate_keypair()
    permit = issue_permit(
        private_key,
        action=ACTION,
        resource="role/staging-role",
        parameters=PARAMETERS,
        ttl_seconds=60,
        nonce=nonce,
        now=NOW,
    )
    return permit, public_key


def test_exact_signed_action_executes_once():
    permit, public_key = make_permit()
    result = ActionGuard(public_key).execute(
        action=ACTION,
        resource="role/staging-role",
        parameters=PARAMETERS,
        permit=permit,
        handler=lambda params: {"status": "ALLOW", "role": params["role_name"]},
        now=NOW + 1,
    )
    assert result == {"status": "ALLOW", "role": "staging-role"}


def test_resource_mutation_is_blocked_before_handler():
    permit, public_key = make_permit()
    called = False

    def handler(_params):
        nonlocal called
        called = True
        return "effect"

    with pytest.raises(Denied, match="resource does not match"):
        ActionGuard(public_key).execute(
            action=ACTION,
            resource="role/prod-admin",
            parameters={
                "role_name": "prod-admin",
                "policy_arn": PARAMETERS["policy_arn"],
            },
            permit=permit,
            handler=handler,
            now=NOW + 1,
        )
    assert called is False


def test_parameter_mutation_is_blocked():
    permit, public_key = make_permit()
    changed = {
        **PARAMETERS,
        "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
    }
    with pytest.raises(Denied, match="parameters do not match"):
        ActionGuard(public_key).execute(
            action=ACTION,
            resource="role/staging-role",
            parameters=changed,
            permit=permit,
            handler=lambda _params: pytest.fail("effect handler must not run"),
            now=NOW + 1,
        )


def test_action_name_mutation_is_blocked():
    permit, public_key = make_permit()
    with pytest.raises(Denied, match="action does not match"):
        ActionGuard(public_key).execute(
            action="iam:PutRolePolicy",
            resource="role/staging-role",
            parameters=PARAMETERS,
            permit=permit,
            handler=lambda _params: pytest.fail("effect handler must not run"),
            now=NOW + 1,
        )


def test_replay_is_blocked():
    permit, public_key = make_permit()
    guard = ActionGuard(public_key)
    kwargs = {
        "action": ACTION,
        "resource": "role/staging-role",
        "parameters": PARAMETERS,
        "permit": permit,
        "handler": lambda _params: "effect",
        "now": NOW + 1,
    }
    assert guard.execute(**kwargs) == "effect"
    with pytest.raises(Denied, match="already been consumed"):
        guard.execute(**kwargs)


def test_expired_and_tampered_permits_fail_closed():
    permit, public_key = make_permit()
    guard = ActionGuard(public_key)
    kwargs = {
        "action": ACTION,
        "resource": "role/staging-role",
        "parameters": PARAMETERS,
        "permit": permit,
        "handler": lambda _params: pytest.fail("effect handler must not run"),
    }
    with pytest.raises(Denied, match="not currently valid"):
        guard.execute(**kwargs, now=NOW + 100)
    permit["signature"] = "AAAA"
    with pytest.raises(Denied):
        guard.execute(**kwargs, now=NOW + 1)
