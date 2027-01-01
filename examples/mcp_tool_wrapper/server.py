import os

import httpx
from fastmcp import FastMCP

from aleph_apc_mcp import ActionGuard, load_public_key

mcp = FastMCP("apc-protected-tickets")
guard = ActionGuard(load_public_key(os.environ["APC_TRUSTED_PUBLIC_KEY"]))


def create_ticket_in_api(parameters: dict) -> dict:
    response = httpx.post(
        os.environ["TICKET_API_URL"],
        headers={"Authorization": f"Bearer {os.environ['TICKET_API_TOKEN']}"},
        json=parameters,
        timeout=10,
    )
    response.raise_for_status()
    return response.json()


@mcp.tool
def create_ticket(
    project_key: str, title: str, description: str, permit: dict
) -> dict:
    parameters = {
        "project_key": project_key,
        "title": title,
        "description": description,
    }
    return guard.execute(
        action="tickets:create",
        resource=f"project/{project_key}",
        parameters=parameters,
        permit=permit,
        handler=create_ticket_in_api,
    )


if __name__ == "__main__":
    mcp.run()
