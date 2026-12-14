import os
from agent_gateway import agent_gateway
import json
import hmac
import uvicorn
import urllib.request

from pathlib import Path
from contextlib import asynccontextmanager, AsyncExitStack
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

from server import (
    mcp, READ_ONLY,
    server_status, echo_message, add_numbers
)

cloud_token = Path("/run/cg-secrets/cloud.token").read_bytes().strip()
operator_token = Path("/run/cg-secrets/operator.token").read_text().strip()

assert len(cloud_token) >= 40
assert len(operator_token) >= 40

secure = MCPServer("CG Control")

for fn in (server_status, echo_message, add_numbers):
    secure.tool(annotations=READ_ONLY)(fn)

@secure.tool(annotations=READ_ONLY)
def list_devices() -> dict:
    """List registered computers and their availability."""
    request = urllib.request.Request(
        "http://cg-control:18789/v1/devices",
        headers={"Authorization": "Bearer " + operator_token}
    )
    with urllib.request.build_opener(
        urllib.request.ProxyHandler({})
    ).open(request, timeout=5) as response:
        return json.load(response)

from job_bridge import register_job_tools
register_job_tools(secure, operator_token, READ_ONLY)
from connection_mcp import register_connection_tools
register_connection_tools(secure, operator_token, READ_ONLY)
from portable_mcp import register_portable_tools
register_portable_tools(secure,operator_token,READ_ONLY)

# Explicit local opt-in. No caller-controlled database or permission paths.
if os.getenv("CG_PROJECT_GRAPH_ENABLED") == "1":
    from project_mcp import register_project_tools
    from scoped_access import load_policy
    project_db = Path("/project-data/graph.sqlite3")
    project_policy = Path("/run/cg-project-policy/scope.json")
    if not project_db.is_file() or project_db.is_symlink():
        raise RuntimeError("Approved project database required")
    load_policy(project_policy)
    register_project_tools(secure, project_db, project_policy)


memory_endpoint = None
if os.getenv("CG_CENTRAL_MEMORY_ENABLED") == "1":
    from memory_core import Core
    from memory_http import Endpoint,register_memory
    central_memory = Core("/memory-index/memory.sqlite3","/memory-index/scope-cg.json","/run/cg-memory/model-config.json")
    memory_endpoint = Endpoint(central_memory,"/run/cg-memory/clients.json")
    register_memory(secure,central_memory,READ_ONLY)

host = "mcp.example.invalid"

def make_app(server):
    return server.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        max_request_body_size=65536,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[
                host, host+":*",
                "localhost", "localhost:*",
                "127.0.0.1", "127.0.0.1:*"
            ],
            allowed_origins=[
                "https://"+host,
                "http://localhost:*",
                "http://127.0.0.1:*"
            ]
        )
    )

public_app = make_app(mcp)
secure_app = make_app(secure)
from dc_proxy import wrap_dc
dc_secure_app = wrap_dc(secure_app, operator_token)

@asynccontextmanager
async def lifespan(app):
    async with AsyncExitStack() as stack:
        for child in (public_app, secure_app):
            await stack.enter_async_context(
                child.router.lifespan_context(child)
            )
        yield

lifecycle = Starlette(lifespan=lifespan)

async def app(scope, receive, send):
    if scope["type"] != "http":
        return await lifecycle(scope, receive, send)

    if scope["path"].startswith("/agent/"):
        return await agent_gateway(scope, receive, send)

    if scope["path"].startswith("/memory/"):
        if memory_endpoint is not None:return await memory_endpoint(scope,receive,send)
        return await JSONResponse({"state":"UNAVAILABLE"},status_code=404)(scope,receive,send)

    headers = [
        v for k, v in scope["headers"]
        if k.lower() == b"authorization"
    ]

    if not headers:
        target = public_app
    elif len(headers) == 1 and hmac.compare_digest(
        headers[0], b"Bearer " + cloud_token
    ):
        target = secure_app
    else:
        return await JSONResponse(
            {"error": "unauthorized"}, status_code=401
        )(scope, receive, send)

    await (dc_secure_app if target is secure_app else target)(scope, receive, send)

if __name__ == "__main__":
    uvicorn.run(
        app,
        host=os.getenv("MCP_BIND", "0.0.0.0"),
        port=int(os.getenv("MCP_PORT", "18788"))
    )
