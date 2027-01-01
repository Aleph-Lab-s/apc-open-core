from __future__ import annotations

from aleph_apc_mcp import ActionGuard, generate_keypair, issue_permit
from aleph_apc_mcp import middleware as middleware_module


def test_handler_receives_detached_snapshot_if_caller_mutates_after_verification(monkeypatch):
    private_key, public_key = generate_keypair()
    caller_parameters = {"nested": {"items": ["authorized"]}}
    permit = issue_permit(
        private_key,
        action="demo:write",
        resource="record/1",
        parameters=caller_parameters,
        ttl_seconds=60,
        nonce="snapshot-test",
        now=100,
    )
    real_verify = middleware_module.verify_permit

    def verify_then_mutate(*args, **kwargs):
        verified = real_verify(*args, **kwargs)
        caller_parameters["nested"]["items"][0] = "mutated"
        return verified

    monkeypatch.setattr(middleware_module, "verify_permit", verify_then_mutate)
    observed = ActionGuard(public_key).execute(
        action="demo:write",
        resource="record/1",
        parameters=caller_parameters,
        permit=permit,
        handler=lambda values: values["nested"]["items"][0],
        now=101,
    )

    assert caller_parameters["nested"]["items"] == ["mutated"]
    assert observed == "authorized"


def test_handler_cannot_mutate_callers_nested_parameters():
    private_key, public_key = generate_keypair()
    caller_parameters = {"nested": {"items": ["authorized"]}}
    permit = issue_permit(
        private_key,
        action="demo:write",
        resource="record/2",
        parameters=caller_parameters,
        ttl_seconds=60,
        nonce="snapshot-test-2",
        now=100,
    )

    def handler(values):
        values["nested"]["items"][0] = "handler-mutated"
        return values["nested"]["items"][0]

    result = ActionGuard(public_key).execute(
        action="demo:write",
        resource="record/2",
        parameters=caller_parameters,
        permit=permit,
        handler=handler,
        now=101,
    )

    assert result == "handler-mutated"
    assert caller_parameters["nested"]["items"] == ["authorized"]
