import os
import httpx
from fastmcp import FastMCP
from aleph_apc_mcp import ActionGuard, load_public_key

mcp = FastMCP("apc-protected-tickets")
guard = ActionGuard(load_public_key(os.environ["APC_TRUSTED_PUBLIC_KEY"]))
@mcp.tool
def create_ticket(project_key: str, title: str, description: str, permit: dict) -> dict:
    params = {"project_key": project_key, "title": title, "description": description}
    return guard.execute(action="tickets:create", resource=f"project/{project_key}", parameters=params, permit=permit, handler=lambda p: (httpx.post(os.environ["TICKET_API_URL"], headers={"Authorization": f"Bearer {os.environ['TICKET_API_TOKEN']}"}, json=p, timeout=10).raise_for_status() or {"status": "created"}))
if __name__ == "__main__":
    mcp.run()
