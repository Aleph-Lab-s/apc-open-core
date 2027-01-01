# FastMCP tool wrapper

This example wraps an actual FastMCP tool that sends a ticket-creation request to an HTTP API. APC verifies the signed permit before the HTTP request is made.

## The 10-line wrapper

Assume `create_ticket_in_api` is your existing function that performs the real provider/API operation. The FastMCP wrapper is ten lines:

```python
@mcp.tool
def create_ticket(project_key: str, title: str, description: str, permit: dict) -> dict:
    parameters = {"project_key": project_key, "title": title, "description": description}
    return guard.execute(
        action="tickets:create",
        resource=f"project/{project_key}",
        parameters=parameters,
        permit=permit,
        handler=create_ticket_in_api,
    )
```

The complete runnable example, including the HTTPX implementation of `create_ticket_in_api`, is in [`server.py`](server.py).

## Install

From the repository root:

```bash
python -m pip install -e .
python -m pip install fastmcp httpx
```

## Configure

Set these environment variables in the server process:

- `APC_TRUSTED_PUBLIC_KEY`: base64url-encoded raw Ed25519 public key. This is the verifier key only.
- `TICKET_API_URL`: URL of your ticket API endpoint.
- `TICKET_API_TOKEN`: API credential for that service.

Run the server:

```bash
python examples/mcp_tool_wrapper/server.py
```

## Permit contract

Before the MCP tool is called, a trusted issuer must create a permit with:

- `action`: `tickets:create`
- `resource`: `project/{project_key}`
- `parameters`: the exact object containing `project_key`, `title`, and `description`

The permit is passed as the `permit` tool argument. The wrapper verifies it against the arguments it is about to send to the HTTP API. A changed title, description, project key, expired permit, invalid signature, or reused nonce is denied before the HTTP request.

## Important limits

This is a small integration example, not a production deployment recipe. The included nonce guard is in-memory and local to this process. For multi-worker deployments, use a shared atomic replay store; protect signing keys with a KMS/HSM-backed issuer; apply your own authentication, authorization, input validation, network controls, and provider-side least privilege. Never place the signing private key in this MCP server or expose the API token to the model.
