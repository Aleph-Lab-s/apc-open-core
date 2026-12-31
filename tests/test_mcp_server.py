from __future__ import annotations

import base64

from aleph_apc_mcp import generate_keypair, issue_permit, public_key_bytes
from aleph_apc_mcp.server import MCPGuardServer, PROTOCOL_VERSION, TOOL_NAME


def test_mcp_tools_call_allows_valid_binding_and_denies_mutated_binding() -> None:
    private_key, public_key = generate_keypair()
    server = MCPGuardServer(public_key_bytes(public_key))
    parameters = {
        "role_name": "staging-role",
        "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
    }
    permit = issue_permit(
        private_key,
        action="iam:AttachRolePolicy",
        resource="role/staging-role",
        parameters=parameters,
        ttl_seconds=60,
    )
    allowed = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": TOOL_NAME, "arguments": {**parameters, "permit": permit}},
        }
    )
    assert allowed is not None
    assert allowed["result"]["isError"] is False
    assert allowed["result"]["structuredContent"]["status"] == "ALLOW"

    denied = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": TOOL_NAME,
                "arguments": {**parameters, "role_name": "prod-admin", "permit": permit},
            },
        }
    )
    assert denied is not None
    assert denied["result"]["isError"] is True
    assert denied["result"]["structuredContent"]["status"] == "DENY"
    assert len(server.applied_actions) == 1


def test_server_discovery_advertises_supported_protocol() -> None:
    _, public_key = generate_keypair()
    key = base64.urlsafe_b64encode(public_key_bytes(public_key)).decode().rstrip("=")
    server = MCPGuardServer(key)
    response = server.handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "server/discover"}
    )
    assert response is not None
    assert response["result"]["supportedVersions"] == [PROTOCOL_VERSION]
    tools = server.handle_message(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
    )
    assert tools is not None
    assert tools["result"]["tools"][0]["name"] == TOOL_NAME
