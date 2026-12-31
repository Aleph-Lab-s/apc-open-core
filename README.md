<!-- mcp-name: io.github.Aleph-Lab-s/apc-mcp-guard -->

# Aleph APC Developer Kit (`aleph-apc-mcp`)

Aleph APC is a local authorization guard for MCP tools and AI-agent workflows. It binds a signed permit to the exact action, resource, and parameters that reach a protected tool boundary. A changed target or parameter is denied before the handler runs.

The Developer Kit runs on a single developer machine. It uses Ed25519 permits and an in-memory single-use nonce guard. Its AWS IAM example is a simulation: it does not require AWS credentials and does not call AWS.

## Quick start

Python 3.11 or newer is required. After the package is published to PyPI, add this six-line configuration to your MCP client's `mcp.json`:

```json
{
  "mcpServers": {
    "aleph-apc": {"command": "uvx",
      "args": ["aleph-apc-mcp"], "env": {"APC_TRUSTED_PUBLIC_KEY": "<base64url-public-key>"}}
  }
}
```

`APC_TRUSTED_PUBLIC_KEY` must contain the raw Ed25519 public key of the authority that signs action permits. Keep the corresponding private key outside the MCP server process. The server refuses to start without a configured trust anchor and denies tool calls with invalid or missing permits.

For a source checkout:

```bash
git clone https://github.com/Aleph-Lab-s/apc-open-core.git
cd apc-open-core
python -m pip install -e .
PYTHONPATH=src python examples/aws_iam_guard/demo.py
```

## Local AWS IAM guard example

The example signs a permit for `iam:AttachRolePolicy` on `role/staging-role`. It then simulates an indirect prompt-injection mutation that changes the target to `prod-admin` while retaining the original permit.

```text
ALLOW: SIMULATED iam:AttachRolePolicy -> staging-role (arn:aws:iam::aws:policy/ReadOnlyAccess)
DENY: prompt-injected target mutation blocked (resource does not match the signed permit)
```

The effect handler is called only after Ed25519 signature verification, permit lifetime checks, exact action/resource/parameter comparison, and nonce consumption. This example demonstrates the boundary check; it is not an AWS adapter or an AWS security certification.

## What is included

| Capability | `apc-open-core` Developer Kit | APC Enterprise |
|---|---|---|
| Local Python SDK and MCP guard | **Included** | Included |
| RFC 8785 JSON canonicalization and exact-action binding | **Included** | Included |
| In-memory single-use nonce guard | **Included** | Enterprise persistence and coordination |
| Multi-node PostgreSQL finality | — | Private Enterprise capability |
| KMS/HSM key custody | — | Private Enterprise capability |
| `UNKNOWN` reconciliation workers | — | Private Enterprise capability |
| Customer administration console | — | Private Enterprise capability |

## Package contents

- `src/aleph_apc_mcp/` — canonicalization, Ed25519 permits, nonce guard, middleware, and MCP stdio server.
- `examples/aws_iam_guard/` — local `iam:AttachRolePolicy` mutation demonstration.
- `tests/` — canonicalization, binding, mutation, replay, fail-closed, and MCP protocol tests.

## Security properties and limits

- The permit signature covers the complete canonical payload, including action, resource, parameters, nonce, and validity window.
- The guard compares the actual action, resource, and parameters to the signed permit before invoking the effect handler.
- The nonce guard is in-memory and process-local. It does not provide cross-process or persistent replay prevention.
- The MCP sample uses a local simulation handler. Real provider effects require a separately reviewed integration and a protected authority boundary.
- A valid signature does not replace user consent, identity verification, least-privilege policy, or provider-side authorization.

## OWASP taxonomy alignment

The controls are relevant to OWASP Agentic Application risks ASI01 (Agent Goal Hijack), ASI02 (Tool Misuse and Exploitation), and ASI03 (Identity and Privilege Abuse), and OWASP MCP risks MCP02 (Privilege Escalation via Scope Creep) and MCP06 (Prompt Injection via Contextual Payloads). This is a threat-mapping aid, not an OWASP endorsement or compliance claim.

References: [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/top-10-for-agentic-applications-2026/) · [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
