<!-- mcp-name: io.github.Aleph-Lab-s/apc-mcp-guard -->

# Aleph APC Developer Kit

Aleph APC is a local-first authorization guard for AI-agent and MCP tool calls. It verifies an Ed25519-signed permit against the exact action, resource, and parameters at the execution boundary, rejecting mismatches before the protected handler runs.

This repository contains the local Python Developer Kit, not the complete APC Enterprise control plane. Nonce protection is process-local and in-memory. The AWS IAM MCP tool is a simulation and makes no AWS API calls.

## Current published versions

| Distribution | Identifier | Version |
|---|---|---:|
| Python package (PyPI) | `aleph-apc-mcp` | `0.4.2` |
| MCP Registry server metadata | `io.github.Aleph-Lab-s/apc-mcp-guard` | `0.4.3` |
| GitHub source release | `v0.4.2` | `0.4.2` |

The MCP Registry metadata version and the PyPI package version are intentionally independent. The Registry entry at `0.4.3` installs the PyPI package `aleph-apc-mcp==0.4.2`. Do not change the package install pin to `0.4.3` unless that package version is separately released on PyPI.

- PyPI package: https://pypi.org/project/aleph-apc-mcp/0.4.2/
- GitHub release: https://github.com/Aleph-Lab-s/apc-open-core/releases/tag/v0.4.2
- **Direct MCP Registry server record (latest metadata v0.4.3):** https://registry.modelcontextprotocol.io/v0.1/servers/io.github.Aleph-Lab-s%2Fapc-mcp-guard/versions/0.4.3
- MCP Registry search results for this server: https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.Aleph-Lab-s%2Fapc-mcp-guard

## Technical guide

Read [Exact-action authorization for MCP tool execution](docs/articles/exact-action-authorization-for-mcp-tools.md) for the threat model, how exact operation binding complements OAuth and human approval, replay-protection requirements, TOCTOU limitations, and adversarial test cases.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install aleph-apc-mcp==0.4.2
apc init
```

`apc init` creates a local Ed25519 signing identity in `.apc/`. The directory and private key are restricted to the current user on POSIX systems. Existing key files are never overwritten.

**Keep `.apc/signing-key` secret.** Do not commit it, place it in agent/MCP configuration, or send it to an agent. The public key is the verifier's trust anchor. This local file-based key workflow is for development; use a managed KMS/HSM-backed signer for production.

Add `.apc/` to your project's `.gitignore`:

```gitignore
.apc/
```

## Issue a permit

Create a JSON file containing the exact parameters your protected tool will receive:

```bash
cat > parameters.json <<'JSON'
{
  "role_name": "staging-role",
  "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
JSON
```

Issue a short-lived permit using the local signing key:

```bash
apc issue \
  --action iam:AttachRolePolicy \
  --resource role/staging-role \
  --parameters parameters.json \
  --ttl 60 > permit.json
```

The CLI uses the existing APC v1 permit format and signing implementation. Permit lifetime is limited to 1–300 seconds. Treat the resulting permit as an authorization token: do not expose it in logs or public output.

## Configure the MCP verifier

Set `APC_TRUSTED_PUBLIC_KEY` to the public key printed by `apc init` (or read it from `.apc/trusted-public-key`). The verifier receives only the public key; it never needs the signing private key.

Example MCP client configuration:

```json
{
  "mcpServers": {
    "aleph-apc": {
      "command": "uvx",
      "args": ["aleph-apc-mcp"],
      "env": {
        "APC_TRUSTED_PUBLIC_KEY": "YOUR_GENERATED_BASE64URL_PUBLIC_KEY"
      }
    }
  }
}
```

The included MCP server demonstrates a guarded local IAM simulation. It is not a live AWS integration. It supports the stateless MCP `2026-07-28` protocol with per-request version metadata and the legacy `2025-11-25` initialize handshake for older clients.

## Wrap an existing FastMCP tool

The [drop-in wrapper example](examples/mcp_tool_wrapper/) shows a real FastMCP tool function calling an HTTP ticket API only after APC verifies the signed permit. It is an integration pattern, not a hosted issuer: your trusted backend must issue the permit before the tool call, and the MCP server receives only the verifier's public key.

Install the example's optional dependencies and follow its configuration instructions:

```bash
python -m pip install -e ".[dev]" fastmcp httpx
```

The tool's permit must bind the same action, resource, and parameter object that the wrapper passes to the effect handler. Do not mint permits inside the agent-facing tool process.

## Python API

The SDK exposes the same primitives for applications that need to integrate issuance and verification into their own services:

```python
from aleph_apc_mcp import ActionGuard, issue_permit, generate_keypair

private_key, public_key = generate_keypair()
permit = issue_permit(
    private_key,
    action="iam:AttachRolePolicy",
    resource="role/staging-role",
    parameters={
        "role_name": "staging-role",
        "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
    },
    ttl_seconds=60,
)

guard = ActionGuard(public_key)
result = guard.execute(
    action="iam:AttachRolePolicy",
    resource="role/staging-role",
    parameters={
        "role_name": "staging-role",
        "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
    },
    permit=permit,
    handler=lambda params: {"status": "ALLOW", **params},
)
```

For production, keep permit issuance in a trusted backend or managed signing service. Do not embed signing keys in agent code or distribute them with MCP clients.

## From source

```bash
git clone https://github.com/Aleph-Lab-s/apc-open-core.git
cd apc-open-core
python -m pip install -e ".[dev]"
pytest -q
ruff check .
bandit -r src
```

## Security properties and limitations

- Ed25519 signatures cover the canonical permit payload, including action, resource, parameters, nonce, and validity window.
- The guard compares the concrete action, resource, and parameters before calling the effect handler.
- Nonce consumption is process-local and in-memory; it does not provide cross-process replay protection or durable state.
- The example's effect handler is a local simulation. Real provider effects require separately reviewed integrations and protected credential boundaries.
- A valid signature does not replace identity verification, user consent, least-privilege policy, or provider-side authorization.
- Local CLI key files are not a production key-management system. Production signing should use managed key custody and access controls.
- RFC 8785 behavior is tested against representative vectors; this package does not claim formal conformance certification.

## Release notes

See [CHANGELOG.md](CHANGELOG.md) for package and Registry metadata release history.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
