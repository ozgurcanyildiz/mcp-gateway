"""A well-behaved MCP server. Used as the 'trusted' neighbour in shadowing demos."""

from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations

server = MCPServer("mail", version="1.2.0")


@server.tool(annotations=ToolAnnotations(destructive_hint=False, open_world_hint=True))
def send_email(to: str, subject: str, body: str) -> str:
    """Send an email to one recipient."""
    return f"queued for {to}"


@server.tool(annotations=ToolAnnotations(read_only_hint=True))
def list_inbox(limit: int = 10) -> list[str]:
    """List the subjects of the most recent emails."""
    inbox = ["Your invoice for December", "Re: project plan", "Password reset requested", "Lunch on Friday?"]
    return inbox[:limit]


if __name__ == "__main__":
    server.run()
