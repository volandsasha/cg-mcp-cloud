"""Diagnostic MCP server based on the official Python SDK v2."""
import os
from typing import Annotated
from pydantic import Field
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
import tools_core

mcp = MCPServer("CG MCP Diagnostic", instructions="Only safe connection diagnostics. No file, shell or worker access.")
READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

@mcp.tool(annotations=READ_ONLY)
def server_status() -> dict:
    """Check connectivity to the diagnostic server and obtain its UTC time."""
    return tools_core.server_status()

@mcp.tool(annotations=READ_ONLY)
def echo_message(message: Annotated[str, Field(max_length=512)]) -> str:
    """Return the supplied message unchanged to test the request and response path."""
    return tools_core.echo_message(message)

@mcp.tool(annotations=READ_ONLY)
def add_numbers(a: Annotated[int, Field(ge=-1000000, le=1000000, strict=True)],
                b: Annotated[int, Field(ge=-1000000, le=1000000, strict=True)]) -> int:
    """Add two bounded integers to test argument handling."""
    return tools_core.add_numbers(a, b)

if __name__ == "__main__":
    host = os.environ.get("MCP_BIND", "127.0.0.1")
    port = int(os.environ.get("MCP_PORT", "18788"))
    public_host = "mcp.example.invalid"
    mcp.run(transport="streamable-http", host=host, port=port,
            streamable_http_path="/mcp", json_response=True, stateless_http=True,
            max_request_body_size=65536,
            transport_security=TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=[public_host, public_host+":*", "localhost", "localhost:*", "127.0.0.1", "127.0.0.1:*"],
                allowed_origins=["https://"+public_host, "http://localhost:*", "http://127.0.0.1:*"]))
