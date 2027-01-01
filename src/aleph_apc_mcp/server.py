"""Minimal MCP stdio server exposing a guarded local AWS IAM demonstration tool."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from importlib.metadata import PackageNotFoundError, version
from typing import Any

from . import __version__ as PACKAGE_VERSION
from .binding import load_public_key
from .canonical import CanonicalizationError, strict_json_loads
from .errors import Denied
from .middleware import ActionGuard

PROTOCOL_VERSION = "2026-07-28"
LEGACY_PROTOCOL_VERSIONS = ("2025-11-25",)
SUPPORTED_PROTOCOL_VERSIONS = (PROTOCOL_VERSION,)
SERVER_NAME = "aleph-apc-mcp-guard"
try:
    SERVER_VERSION = version("aleph-apc-mcp")
except PackageNotFoundError:
    SERVER_VERSION = PACKAGE_VERSION
INSTRUCTIONS = "All protected tool calls require a valid, exact-action signed permit."
TOOL_NAME = "apc_guarded_iam_attach_role_policy"

SERVER_INFO_META = {
    "io.modelcontextprotocol/serverInfo": {
        "name": SERVER_NAME,
        "version": SERVER_VERSION,
    }
}

TOOL_SPEC = {
    "name": TOOL_NAME,
    "title": "Guarded AWS IAM AttachRolePolicy (local simulation)",
    "description": (
        "Simulate iam:AttachRolePolicy after verifying an Ed25519 signed permit bound to "
        "the exact role and policy ARN. This is a local demonstration and makes no AWS calls. "
        "The permit must authorize action iam:AttachRolePolicy, resource role/{role_name}, "
        "and the exact role_name and policy_arn values supplied here."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "role_name": {
                "type": "string",
                "minLength": 1,
                "maxLength": 128,
                "description": "Exact IAM role name bound into the signed permit.",
            },
            "policy_arn": {
                "type": "string",
                "minLength": 1,
                "maxLength": 512,
                "description": "Exact managed-policy ARN bound into the signed permit.",
            },
            "permit": {
                "type": "object",
                "description": (
                    "APC permit envelope containing payload, Ed25519 signature, and digest. "
                    "The signed payload must bind this action, role resource, and parameters."
                ),
                "properties": {
                    "payload": {"type": "object"},
                    "signature": {"type": "string"},
                    "digest": {"type": "string"},
                },
                "required": ["payload", "signature", "digest"],
                "additionalProperties": False,
            },
        },
        "required": ["role_name", "policy_arn", "permit"],
        "additionalProperties": False,
    },
    "outputSchema": {
        "type": "object",
        "oneOf": [
            {
                "type": "object",
                "properties": {
                    "status": {"const": "ALLOW"},
                    "effect": {"const": "SIMULATED"},
                    "role_name": {"type": "string"},
                    "policy_arn": {"type": "string"},
                },
                "required": ["status", "effect", "role_name", "policy_arn"],
                "additionalProperties": False,
            },
            {
                "type": "object",
                "properties": {
                    "status": {"const": "DENY"},
                    "reason": {"type": "string"},
                },
                "required": ["status", "reason"],
                "additionalProperties": False,
            },
        ]
    },
    "annotations": {
        "title": "Guarded AWS IAM policy attachment simulation",
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": False,
        "openWorldHint": False,
    },
}


class MCPGuardServer:
    """MCP JSON-RPC request handler for the local guarded IAM example."""

    def __init__(self, public_key: str | bytes) -> None:
        self.guard = ActionGuard(load_public_key(public_key))
        self.applied_actions: list[dict[str, str]] = []
        self._legacy_protocol_version: str | None = None

    @staticmethod
    def _error(
        request_id: Any, code: int, message: str, data: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        error: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            error["data"] = data
        return {"jsonrpc": "2.0", "id": request_id, "error": error}

    @staticmethod
    def _result(
        request_id: Any, result: dict[str, Any], *, include_server_info_meta: bool = True
    ) -> dict[str, Any]:
        if include_server_info_meta:
            result.setdefault("_meta", SERVER_INFO_META)
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    def _protocol_error(
        self, request_id: Any, method: str, params: Mapping[str, Any]
    ) -> dict[str, Any] | None:
        if method == "notifications/initialized":
            return None
        if self._legacy_protocol_version is not None and "_meta" not in params:
            return None

        metadata = params.get("_meta")
        if not isinstance(metadata, Mapping):
            return self._error(request_id, -32602, "required _meta object is missing")

        requested = metadata.get("io.modelcontextprotocol/protocolVersion")
        capabilities = metadata.get("io.modelcontextprotocol/clientCapabilities")
        if not isinstance(requested, str) or not isinstance(capabilities, Mapping):
            return self._error(
                request_id,
                -32602,
                "required protocolVersion and clientCapabilities metadata are malformed",
            )

        client_info = metadata.get("io.modelcontextprotocol/clientInfo")
        if client_info is not None and (
            not isinstance(client_info, Mapping)
            or not isinstance(client_info.get("name"), str)
            or not client_info.get("name")
            or not isinstance(client_info.get("version"), str)
            or not client_info.get("version")
        ):
            return self._error(request_id, -32602, "clientInfo metadata is malformed")

        if requested != PROTOCOL_VERSION:
            return self._error(
                request_id,
                -32022,
                "Unsupported protocol version",
                {"supported": [PROTOCOL_VERSION], "requested": requested},
            )
        return None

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
            return self._error(request_id, -32600, "invalid JSON-RPC request")
        if not isinstance(params, Mapping):
            return self._error(request_id, -32602, "params must be an object")

        if method == "initialize":
            requested = params.get("protocolVersion")
            capabilities = params.get("capabilities")
            client_info = params.get("clientInfo")
            if (
                not isinstance(requested, str)
                or not isinstance(capabilities, Mapping)
                or not isinstance(client_info, Mapping)
                or not isinstance(client_info.get("name"), str)
                or not client_info.get("name")
                or not isinstance(client_info.get("version"), str)
                or not client_info.get("version")
            ):
                return self._error(
                    request_id,
                    -32602,
                    "initialize requires protocolVersion, capabilities, and valid clientInfo",
                )
            if requested not in LEGACY_PROTOCOL_VERSIONS:
                return self._error(
                    request_id,
                    -32022,
                    "Unsupported protocol version",
                    {
                        "supported": list(LEGACY_PROTOCOL_VERSIONS),
                        "requested": requested,
                    },
                )
            self._legacy_protocol_version = requested
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocolVersion": requested,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    "instructions": INSTRUCTIONS,
                },
            }

        if method == "notifications/initialized":
            return None

        protocol_error = self._protocol_error(request_id, method, params)
        if protocol_error is not None:
            return protocol_error
        include_server_info_meta = not (
            self._legacy_protocol_version is not None and "_meta" not in params
        )

        if method == "server/discover":
            return self._result(
                request_id,
                {
                    "resultType": "complete",
                    "supportedVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
                    "capabilities": {"tools": {"listChanged": False}},
                    "_meta": SERVER_INFO_META,
                    "ttlMs": 0,
                    "cacheScope": "private",
                    "instructions": INSTRUCTIONS,
                },
            )
        if method == "ping":
            return self._result(request_id, {}, include_server_info_meta=include_server_info_meta)
        if method == "tools/list":
            return self._result(
                request_id,
                {
                    "resultType": "complete",
                    "tools": [TOOL_SPEC],
                    "ttlMs": 0,
                    "cacheScope": "private",
                },
                include_server_info_meta=include_server_info_meta,
            )
        if method == "tools/call":
            if params.get("name") != TOOL_NAME:
                return self._error(request_id, -32602, "unknown tool")
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, Mapping):
                return self._error(request_id, -32602, "arguments must be an object")
            try:
                result = self._call_tool(arguments)
                content = json.dumps(result, sort_keys=True, separators=(",", ":"))
                return self._result(
                    request_id,
                    {
                        "content": [{"type": "text", "text": content}],
                        "isError": False,
                        "structuredContent": result,
                    },
                    include_server_info_meta=include_server_info_meta,
                )
            except Denied as exc:
                denied = {"status": "DENY", "reason": str(exc)}
                return self._result(
                    request_id,
                    {
                        "content": [
                            {"type": "text", "text": json.dumps(denied, sort_keys=True)}
                        ],
                        "isError": True,
                        "structuredContent": denied,
                    },
                    include_server_info_meta=include_server_info_meta,
                )
            except Exception:
                return self._error(request_id, -32603, "protected handler execution failed")
        if request_id is None:
            return None
        return self._error(request_id, -32601, "method not found")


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
