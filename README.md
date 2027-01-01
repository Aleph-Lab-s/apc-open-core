# Aleph APC Developer Kit (`aleph-apc-mcp`)

**Aleph APC (Action Permission Control)** is an open-source, local-first authorization guard for AI agents and Model Context Protocol (MCP) tools. It verifies a cryptographically signed permit against the exact tool action, resource, and parameters at the execution boundary, and rejects mismatches before the protected handler runs.

The APC Developer Kit is for developers building safer AI agents, MCP servers, and tool integrations. It provides a Python SDK, an MCP stdio guard, Ed25519-signed permits, and exact-action/resource/parameter binding. It is designed to help mitigate tool misuse, prompt-injection-driven parameter changes, and unauthorized scope expansion.

**Important scope:** this repository contains the local Developer Kit, not the complete APC Enterprise control plane. Its nonce protection is process-local and in-memory; the AWS IAM example is simulation-only and does not call AWS APIs. See the security limitations below before using it in a production environment.

**Useful search terms:** AI agent security, MCP security, Model Context Protocol authorization, tool-call authorization, signed authorization permits, Ed25519, prompt injection defense, least-privilege agent tools, Python MCP server.

<!-- mcp-name: io.github.Aleph-Lab-s/apc-mcp-guard -->

# Aleph APC Developer Kit (`aleph-apc-mcp`)

A local Python SDK and MCP stdio guard that verifies a signed permit against the exact action, resource, and parameters presented at the tool boundary. A mismatch is denied before the protected handler runs.

This kit runs on one developer machine. It uses an in-memory, process-local single-use nonce guard; it does not require PostgreSQL, cloud hosting, or AWS credentials. The AWS IAM example is simulation-only and makes no AWS API calls.

## Quick start

Python 3.11+. After publishing, add this six-line configuration to your MCP client's `mcp.json`:

```json
{
  "mcpServers": {
    "aleph-apc": {"command": "uvx", "args": ["aleph-apc-mcp"], "env": {"APC_TRUSTED_PUBLIC_KEY": "<base64url-public-key>"}}
  }
}
```

The public key is the raw Ed25519 public key of the trusted permit issuer, encoded as base64url. Keep its private key outside the agent and MCP server process. The server refuses to start without a trust anchor.

From source:

```bash
git clone https://github.com/Aleph-Lab-s/apc-open-core.git
cd apc-open-core
python -m pip install -e .
python examples/aws_iam_guard/demo.py
```

## Local AWS IAM guard demonstration

The example approves `iam:AttachRolePolicy` for `staging-role`, then simulates prompt injection changing the target to `prod-admin` while reusing the original permit:

```text
ALLOW: SIMULATED iam:AttachRolePolicy -> staging-role (arn:aws:iam::aws:policy/ReadOnlyAccess)
DENY: prompt-injected target mutation blocked (resource does not match the signed permit)
```

This is a local simulation, not a live AWS integration or an AWS security certification.

## What is included

| Capability | `apc-open-core` Developer Kit | APC Enterprise |
|---|---|---|
| Local Python SDK | Included | Included |
| MCP Guard middleware | Included | Included |
| RFC 8785 JSON canonicalization and exact-act binding | Included | Included |
| In-memory single-use nonce guard | Included | Enterprise persistence/coordination |
| Multi-node PostgreSQL finality | — | Private Enterprise capability |
| KMS/HSM key custody | — | Private Enterprise capability |
| `UNKNOWN` reconciliation workers | — | Private Enterprise capability |
| Customer administration console | — | Private Enterprise capability |

## Security properties and limits

- Ed25519 signatures cover the canonical permit payload, including action, resource, parameters, nonce, and validity window.
- The guard compares the concrete action, resource, and parameters before calling the effect handler.
- Nonce consumption is process-local and in-memory; it does not provide cross-process replay protection or durable state.
- The example's effect handler is a local simulation. Real provider effects need a separately reviewed integration and protected credential boundary.
- A valid signature does not replace identity verification, user consent, least-privilege policy, or provider-side authorization.
- RFC 8785 behavior is tested against representative vectors; this package does not claim formal conformance certification.

## OWASP taxonomy alignment

The controls are relevant to OWASP Agentic Application risks ASI01 (Agent Goal Hijack), ASI02 (Tool Misuse and Exploitation), and ASI03 (Identity and Privilege Abuse), and OWASP MCP risks MCP02 (Privilege Escalation via Scope Creep) and MCP06 (Prompt Injection via Contextual Payloads). This mapping is informative, not an endorsement or compliance claim.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
