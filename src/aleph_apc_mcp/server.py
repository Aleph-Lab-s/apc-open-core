"""Minimal MCP stdio server exposing a guarded local AWS IAM demonstration tool."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from typing import Any

from .binding import load_public_key
from .canonical import CanonicalizationError, strict_json_loads
from .errors import Denied
from .middleware import ActionGuard

PROTOCOL_VERSION = "2026-07-28"
SERVER_NAME = "aleph-apc-mcp-guard"
SERVER_VERSION = "0.4.0"
INSTRUCTIONS = "All protected tool calls require a valid, exact-action signed permit."
TOOL_NAME = "apc_guarded_iam_attach_role_policy"

TOOL_SPEC = {
    "name": TOOL_NAME,
    "title": "Guarded AWS IAM AttachRolePolicy (local simulation)",
    "description": (
        "Simulate iam:AttachRolePolicy after verifying an Ed25519 signed permit bound to "
        "the exact role and policy ARN. This is a local demonstration and makes no AWS calls."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "role_name": {"type": "string", "minLength": 1},
            "policy_arn": {"type": "string", "minLength": 1},
            "permit": {"type": "object"},
        },
        "required": ["role_name", "policy_arn", "permit"],
        "additionalProperties": False,
    },
}


class MCPGuardServer:
    """MCP JSON-RPC request handler for the local guarded IAM example."""

    def __init__(self, public_key: str | bytes) -> None:
        self.guard = ActionGuard(load_public_key(public_key))
        self.applied_actions: list[dict[str, str]] = []

    def _apply_local_simulation(self, parameters: Mapping[str, Any]) -> dict[str, Any]:
        record = {
            "role_name": str(parameters["role_name"]),
            "policy_arn": str(parameters["policy_arn"]),
        }
        self.applied_actions.append(record)
        return {"status": "ALLOW", "effect": "SIMULATED", **record}

    def _call_tool(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        if set(arguments) != {"role_name", "policy_arn", "permit"}:
            raise Denied("tool arguments contain missing or unexpected fields")
        role_name = arguments.get("role_name")
        policy_arn = arguments.get("policy_arn")
        if not isinstance(role_name, str) or not role_name or len(role_name) > 128:
            raise Denied("invalid role_name")
        if not isinstance(policy_arn, str) or not policy_arn or len(policy_arn) > 512:
            raise Denied("invalid policy_arn")
        parameters = {"role_name": role_name, "policy_arn": policy_arn}
        return self.guard.execute(
            action="iam:AttachRolePolicy",
            resource=f"role/{role_name}",
            parameters=parameters,
            permit=arguments.get("permit"),
            handler=self._apply_local_simulation,
        )

    def handle_message(self, message: Mapping[str, Any]) -> dict[str, Any] | None:
        request_id = message.get("id")
        method = message.get("method")
        params = message.get("params") or {}
        if message.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32600, "message": "invalid JSON-RPC request"},
            }
        if not isinstance(params, Mapping):
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32602, "message": "params must be an object"},
            }
        if method == "notifications/initialized":
            return None
        if method == "server/discover":
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "resultType": "complete",
                    "supportedVersions": [PROTOCOL_VERSION],
                    "capabilities": {"tools": {"listChanged": False}},
                    "_meta": {
                        "io.modelcontextprotocol/serverInfo": {
                            "name": SERVER_NAME,
                            "version": SERVER_VERSION,
                        }
                    },
                    "ttlMs": 0,
                    "cacheScope": "private",
                    "instructions": INSTRUCTIONS,
                },
            }
        # Legacy compatibility for clients that still use the 2025 initialize handshake.
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    "instructions": INSTRUCTIONS,
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": request_id, "result": {}}
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"tools": [TOOL_SPEC], "ttlMs": 0, "cacheScope": "private"},
            }
        if method == "tools/call":
            if params.get("name") != TOOL_NAME:
                return {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32602, "message": "unknown tool"},
                }
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, Mapping):
                return {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32602, "message": "arguments must be an object"},
                }
            try:
                result = self._call_tool(arguments)
                content = json.dumps(result, sort_keys=True, separators=(",", ":"))
                return {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "content": [{"type": "text", "text": content}],
                        "isError": False,
                        "structuredContent": result,
                    },
                }
            except Exception as exc:
                denied = {"status": "DENY", "reason": str(exc) or "authorization denied"}
                return {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "content": [
                            {"type": "text", "text": json.dumps(denied, sort_keys=True)}
                        ],
                        "isError": True,
                        "structuredContent": denied,
                    },
                }
        if request_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": "method not found"},
        }


def main() -> None:
    """Run MCP stdio transport; requires APC_TRUSTED_PUBLIC_KEY (base64url raw key)."""

    encoded_key = os.environ.get("APC_TRUSTED_PUBLIC_KEY")
    if not encoded_key:
        print(
            "APC_TRUSTED_PUBLIC_KEY is required; refusing to start without a trust anchor.",
            file=sys.stderr,
        )
        raise SystemExit(2)
    server = MCPGuardServer(encoded_key)
    for raw_line in sys.stdin:
        try:
            if len(raw_line) > 2_000_000:
                print("Ignoring oversized MCP input message.", file=sys.stderr)
                continue
            request = strict_json_loads(raw_line)
            if not isinstance(request, Mapping):
                continue
            response = server.handle_message(request)
            if response is not None:
                sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
                sys.stdout.flush()
        except (CanonicalizationError, json.JSONDecodeError, UnicodeDecodeError):
            continue


if __name__ == "__main__":
    main()
