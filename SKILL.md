# Aleph APC MCP Guard Skill

Use this skill when adding an MCP tool or agent workflow that must preserve an approved action's exact operation, resource, and material parameters.

## Published versions

- PyPI distribution: `aleph-apc-mcp==0.4.2`
- MCP Registry server metadata: `io.github.Aleph-Lab-s/apc-mcp-guard@0.4.3`

These version numbers identify different artifacts. The Registry metadata version is 0.4.3, while its package entry resolves to the PyPI distribution at 0.4.2.

## Install

```bash
python -m pip install aleph-apc-mcp==0.4.2
```

For an MCP client, configure a local stdio server with `uvx aleph-apc-mcp` and set `APC_TRUSTED_PUBLIC_KEY` to the trusted authority's base64url-encoded raw Ed25519 public key. The signing private key must remain in the trusted authority, not in the agent or MCP server process.

## Integration pattern

1. Construct a permit for the exact action, resource, parameter object, nonce, and short validity window in a trusted authority.
2. Sign the canonical payload with Ed25519 using `issue_permit`.
3. Send the permit with the tool arguments to the protected boundary.
4. Wrap the effect handler with `ActionGuard.execute`.
5. On any signature, expiry, action, resource, parameter, or replay failure, deny without calling the effect handler.

## Supported API

`generate_keypair`, `issue_permit`, `verify_permit`, `ActionGuard`, `InMemoryNonceGuard`, `canonicalize`, and `strict_json_loads` are exported from `aleph_apc_mcp`.

## Agent tooling

Claude Code, Cursor, Codex, and OpenCode can discover this file as repository-level skill guidance. Follow `AGENTS.md` for project-specific coding and test rules.
