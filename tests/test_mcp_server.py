from __future__ import annotations

from aleph_apc_mcp import __version__, generate_keypair, issue_permit, public_key_bytes
from aleph_apc_mcp.server import (
    LEGACY_PROTOCOL_VERSIONS,
    PROTOCOL_VERSION,
    SERVER_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
    TOOL_NAME,
    MCPGuardServer,
)


def modern_meta(version: str = PROTOCOL_VERSION) -> dict:
    return {
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": version,
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "test-client", "version": "1.0"},
        }
    }


def start_legacy_session(server: MCPGuardServer) -> None:
    response = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": "init",
            "method": "initialize",
            "params": {
                "protocolVersion": LEGACY_PROTOCOL_VERSIONS[0],
                "capabilities": {},
                "clientInfo": {"name": "test-client", "version": "1.0"},
            },
        }
    )
    assert response is not None
    assert response["result"]["protocolVersion"] == LEGACY_PROTOCOL_VERSIONS[0]


def test_mcp_tools_call_allows_valid_binding_and_denies_mutated_binding() -> None:
    private_key, public_key = generate_keypair()
    server = MCPGuardServer(public_key_bytes(public_key))
    start_legacy_session(server)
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


def test_modern_discovery_and_tool_listing_advertise_supported_protocol() -> None:
    _, public_key = generate_keypair()
    server = MCPGuardServer(public_key_bytes(public_key))
    response = server.handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": modern_meta()}
    )
    assert response is not None
    assert response["result"]["supportedVersions"] == list(SUPPORTED_PROTOCOL_VERSIONS)
    assert response["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["version"] == (
        SERVER_VERSION
    )

    tools = server.handle_message(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": modern_meta()}
    )
    assert tools is not None
    tool = tools["result"]["tools"][0]
    assert tool["name"] == TOOL_NAME
    assert tool["inputSchema"]["properties"]["role_name"]["description"]
    assert tool["outputSchema"]["oneOf"]
    assert tool["annotations"]["openWorldHint"] is False


def test_modern_tool_call_requires_and_accepts_per_request_protocol_metadata() -> None:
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
    response = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                **modern_meta(),
                "name": TOOL_NAME,
                "arguments": {**parameters, "permit": permit},
            },
        }
    )
    assert response is not None
    assert response["result"]["structuredContent"]["status"] == "ALLOW"


def test_unsupported_modern_protocol_is_rejected_with_supported_versions() -> None:
    _, public_key = generate_keypair()
    server = MCPGuardServer(public_key_bytes(public_key))
    response = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/list",
            "params": modern_meta("2026-01-01"),
        }
    )
    assert response is not None
    assert response["error"]["code"] == -32022
    assert response["error"]["data"]["supported"] == [PROTOCOL_VERSION]


def test_legacy_initialize_negotiates_only_supported_legacy_versions() -> None:
    _, public_key = generate_keypair()
    server = MCPGuardServer(public_key_bytes(public_key))
    response = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "initialize",
            "params": {\n                "protocolVersion": PROTOCOL_VERSION,\n                "capabilities": {},\n                "clientInfo": {"name": "test-client", "version": "1.0"},\n            },
        }
    )
    assert response is not None
    assert response["error"]["code"] == -32022
    assert response["error"]["data"]["supported"] == list(LEGACY_PROTOCOL_VERSIONS)


def test_runtime_version_is_not_stale():
    assert SERVER_VERSION == __version__


def test_modern_missing_or_malformed_required_metadata_returns_invalid_params() -> None:
    _, public_key = generate_keypair()
    server = MCPGuardServer(public_key_bytes(public_key))

    cases = [
        {},
        {"_meta": {"io.modelcontextprotocol/clientCapabilities": {}}},
        {"_meta": {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION}},
        {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": None,
            }
        },
    ]
    for index, params in enumerate(cases, start=10):
        response = server.handle_message(
            {"jsonrpc": "2.0", "id": index, "method": "tools/list", "params": params}
        )
        assert response is not None
        assert response["error"]["code"] == -32602


def test_modern_unknown_well_formed_protocol_returns_unsupported_version() -> None:
    _, public_key = generate_keypair()
    server = MCPGuardServer(public_key_bytes(public_key))
    response = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/list",
            "params": modern_meta("2099-01-01"),
        }
    )
    assert response is not None
    assert response["error"]["code"] == -32022
    assert response["error"]["data"] == {
        "supported": [PROTOCOL_VERSION],
        "requested": "2099-01-01",
    }


def test_malformed_optional_modern_client_info_returns_invalid_params() -> None:
    _, public_key = generate_keypair()
    server = MCPGuardServer(public_key_bytes(public_key))
    params = modern_meta()
    params["_meta"]["io.modelcontextprotocol/clientInfo"] = {"name": "client"}
    response = server.handle_message(
        {"jsonrpc": "2.0", "id": 21, "method": "tools/list", "params": params}
    )
    assert response is not None
    assert response["error"]["code"] == -32602


def test_legacy_initialize_requires_capabilities_and_valid_client_info() -> None:
    _, public_key = generate_keypair()
    server = MCPGuardServer(public_key_bytes(public_key))
    cases = [
        {"protocolVersion": LEGACY_PROTOCOL_VERSIONS[0]},
        {
            "protocolVersion": LEGACY_PROTOCOL_VERSIONS[0],
            "capabilities": {},
            "clientInfo": {"name": "test-client"},
        },
        {
            "protocolVersion": LEGACY_PROTOCOL_VERSIONS[0],
            "capabilities": [],
            "clientInfo": {"name": "test-client", "version": "1.0"},
        },
    ]
    for index, params in enumerate(cases, start=30):
        response = server.handle_message(
            {"jsonrpc": "2.0", "id": index, "method": "initialize", "params": params}
        )
        assert response is not None
        assert response["error"]["code"] == -32602

def test_modern_ping_is_supported_without_legacy_initialize() -> None:
    _, public_key = generate_keypair()
    server = MCPGuardServer(public_key_bytes(public_key))
    response = server.handle_message(
        {"jsonrpc": "2.0", "id": 40, "method": "ping", "params": modern_meta()}
    )
    assert response is not None
    assert response["result"] == {
        "_meta": {
            "io.modelcontextprotocol/serverInfo": {
                "name": "aleph-apc-mcp-guard",
                "version": SERVER_VERSION,
            }
        }
    }


def test_discovery_advertises_only_modern_per_request_versions() -> None:
    _, public_key = generate_keypair()
    server = MCPGuardServer(public_key_bytes(public_key))
    response = server.handle_message(
        {"jsonrpc": "2.0", "id": 41, "method": "server/discover", "params": modern_meta()}
    )
    assert response is not None
    assert response["result"]["supportedVersions"] == [PROTOCOL_VERSION]
