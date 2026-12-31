from __future__ import annotations

import base64
import json

from aleph_apc_mcp import generate_keypair, issue_permit, public_key_bytes


def _env(monkeypatch, permit, parameters, public_key, resource):
    encoded_key = base64.urlsafe_b64encode(public_key_bytes(public_key)).decode().rstrip("=")
    monkeypatch.setenv("APC_TRUSTED_PUBLIC_KEY", encoded_key)
    monkeypatch.setenv("APC_PERMIT_JSON", json.dumps(permit))
    monkeypatch.setenv("APC_PARAMETERS_JSON", json.dumps(parameters))
    monkeypatch.setenv("APC_ACTION", "iam:AttachRolePolicy")
    monkeypatch.setenv("APC_RESOURCE", resource)


def test_action_module_verifies_exact_action(monkeypatch, capsys):
    from aleph_apc_mcp.action import main

    private_key, public_key = generate_keypair()
    parameters = {
        "role_name": "staging-role",
        "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
    }
    permit = issue_permit(
        private_key,
        action="iam:AttachRolePolicy",
        resource="role/staging-role",
        parameters=parameters,
    )
    _env(monkeypatch, permit, parameters, public_key, "role/staging-role")
    assert main() == 0
    assert "ALLOW:" in capsys.readouterr().out


def test_action_module_denies_resource_mutation(monkeypatch, capsys):
    from aleph_apc_mcp.action import main

    private_key, public_key = generate_keypair()
    parameters = {
        "role_name": "staging-role",
        "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
    }
    permit = issue_permit(
        private_key,
        action="iam:AttachRolePolicy",
        resource="role/staging-role",
        parameters=parameters,
    )
    _env(monkeypatch, permit, parameters, public_key, "role/prod-admin")
    assert main() == 1
    assert "DENY:" in capsys.readouterr().err
