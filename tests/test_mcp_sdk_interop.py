from __future__ import annotations

import base64
import sys

import anyio
from mcp import Client, StdioServerParameters

from aleph_apc_mcp import generate_keypair, public_key_bytes
from aleph_apc_mcp.server import LEGACY_PROTOCOL_VERSIONS, PROTOCOL_VERSION, TOOL_NAME


def _server_parameters() -> StdioServerParameters:
    _, public_key = generate_keypair()
    encoded_key = base64.urlsafe_b64encode(public_key_bytes(public_key)).decode().rstrip("=")
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "aleph_apc_mcp.server"],
        env={"APC_TRUSTED_PUBLIC_KEY": encoded_key},
    )


def test_official_mcp_sdk_auto_negotiates_modern_stdio_server() -> None:
    async def exercise() -> None:
        async with Client(_server_parameters()) as client:
            assert client.protocol_version == PROTOCOL_VERSION
            assert client.server_info is not None
            assert client.server_info.name == "aleph-apc-mcp-guard"
            listing = await client.list_tools()
            assert [tool.name for tool in listing.tools] == [TOOL_NAME]

    anyio.run(exercise)


def test_official_mcp_sdk_legacy_mode_interoperates_with_stdio_server() -> None:
    async def exercise() -> None:
        async with Client(_server_parameters(), mode="legacy") as client:
            assert client.protocol_version == LEGACY_PROTOCOL_VERSIONS[0]
            assert client.server_info is not None
            assert client.server_info.name == "aleph-apc-mcp-guard"
            listing = await client.list_tools()
            assert [tool.name for tool in listing.tools] == [TOOL_NAME]

    anyio.run(exercise)
