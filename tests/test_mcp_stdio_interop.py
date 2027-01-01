from __future__ import annotations

import base64
import json
import os
import subprocess
import sys

from aleph_apc_mcp import generate_keypair, public_key_bytes
from aleph_apc_mcp.server import LEGACY_PROTOCOL_VERSIONS, PROTOCOL_VERSION


def _start_server() -> subprocess.Popen[str]:
    _, public_key = generate_keypair()
    encoded_key = base64.urlsafe_b64encode(public_key_bytes(public_key)).decode().rstrip("=")
    environment = {**os.environ, "APC_TRUSTED_PUBLIC_KEY": encoded_key}
    return subprocess.Popen(
        [sys.executable, "-m", "aleph_apc_mcp.server"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        env=environment,
    )


def _exchange(process: subprocess.Popen[str], request: dict) -> dict:
    assert process.stdin is not None
    assert process.stdout is not None
    process.stdin.write(json.dumps(request, separators=(",", ":")) + "\\n")
    process.stdin.flush()
    line = process.stdout.readline()
    assert line, "MCP server exited without a JSON-RPC response"
    return json.loads(line)


def test_independent_stdio_client_interoperates_with_modern_protocol() -> None:
    process = _start_server()
    metadata = {
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "apc-wire-client", "version": "1.0"},
        }
    }
    try:
        discovered = _exchange(
            process,
            {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": metadata},
        )
        assert discovered["result"]["supportedVersions"] == [PROTOCOL_VERSION]

        listed = _exchange(
            process,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": metadata},
        )
        assert listed["result"]["tools"][0]["name"] == "apc_guarded_iam_attach_role_policy"
        assert listed["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == (
            "aleph-apc-mcp-guard"
        )

        ping = _exchange(
            process, {"jsonrpc": "2.0", "id": 3, "method": "ping", "params": metadata}
        )
        assert ping["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["version"]

        malformed = _exchange(
            process, {"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}
        )
        assert malformed["error"]["code"] == -32602
    finally:
        process.terminate()
        process.wait(timeout=5)


def test_independent_stdio_client_interoperates_with_legacy_initialize() -> None:
    process = _start_server()
    try:
        initialized = _exchange(
            process,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": LEGACY_PROTOCOL_VERSIONS[0],
                    "capabilities": {},
                    "clientInfo": {"name": "apc-legacy-wire-client", "version": "1.0"},
                },
            },
        )
        assert initialized["result"]["protocolVersion"] == LEGACY_PROTOCOL_VERSIONS[0]

        listed = _exchange(
            process, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        )
        assert listed["result"]["tools"][0]["name"] == "apc_guarded_iam_attach_role_policy"
        assert "_meta" not in listed["result"]

        ping = _exchange(process, {"jsonrpc": "2.0", "id": 3, "method": "ping"})
        assert ping["result"] == {}
    finally:
        process.terminate()
        process.wait(timeout=5)
