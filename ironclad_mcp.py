"""MCP dual-transport adapter for ChatGPT Desktop/Web, VS Code Agent Mode, Claude Desktop, and Cursor.

Run `python app.py` first, then run this adapter in either:
  - stdio mode (default): `python ironclad_mcp.py`
  - HTTP mode (for ChatGPT Web / tunnels): `python ironclad_mcp.py --transport http --port 8001`
"""
import argparse
import json
import os
from typing import Optional

import httpx
from mcp.server.fastmcp import FastMCP

BASE_URL = os.getenv("IRONCLAD_URL", "http://127.0.0.1:8000")
mcp = FastMCP("IronClad Security Proxy")


async def _proxy_call(tool: str, args: Optional[dict] = None) -> str:
    """Forward any MCP tool call through the IronClad FastAPI security proxy."""
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.post(
                f"{BASE_URL}/mcp/call",
                json={"tool": tool, "args": args or {}},
            )
        return response.text
    except httpx.HTTPError as exc:
        return json.dumps({"error": f"IronClad proxy unavailable: {exc}"})


@mcp.tool()
async def ironclad_call(tool: str, args_json: str = "{}") -> str:
    """Call any IronClad-protected MCP tool by name. args_json must be a JSON object."""
    try:
        args = json.loads(args_json)
        if not isinstance(args, dict):
            return json.dumps({"error": "args_json must be a JSON object"})
    except json.JSONDecodeError as exc:
        return json.dumps({"error": f"Invalid args_json: {exc.msg}"})
    return await _proxy_call(tool, args)


@mcp.tool()
async def list_emails() -> str:
    """List non-archived emails in the local inbox (GREEN zone)."""
    return await _proxy_call("list_emails")


@mcp.tool()
async def read_email(email_id: str) -> str:
    """Read an email by ID; untrusted external senders taint the session (GREEN zone)."""
    return await _proxy_call("read_email", {"email_id": email_id})


@mcp.tool()
async def list_files() -> str:
    """List files in the sandboxed demo_files directory (GREEN zone)."""
    return await _proxy_call("list_files")


@mcp.tool()
async def read_file(filename: str) -> str:
    """Read a file from the sandboxed demo_files directory (GREEN zone)."""
    return await _proxy_call("read_file", {"filename": filename})


@mcp.tool()
async def create_draft(to: str, subject: str, body: str = "") -> str:
    """Save an unsent local email draft (GREEN zone)."""
    return await _proxy_call("create_draft", {"to": to, "subject": subject, "body": body})


@mcp.tool()
async def bulk_archive_emails(email_ids: Optional[list[str]] = None) -> str:
    """Archive multiple emails; requires Dead-Man's Leash held (YELLOW zone)."""
    args = {"email_ids": email_ids} if email_ids is not None else {}
    return await _proxy_call("bulk_archive_emails", args)


@mcp.tool()
async def send_email(to: str, subject: str, body: str = "", attachment: str = "") -> str:
    """Send an outbound email; freezes for Two-Hand Hardware Interlock (RED zone)."""
    return await _proxy_call("send_email", {"to": to, "subject": subject, "body": body, "attachment": attachment})


@mcp.tool()
async def delete_file(filename: str) -> str:
    """Delete a file from demo_files; freezes for Two-Hand Hardware Interlock (RED zone)."""
    return await _proxy_call("delete_file", {"filename": filename})


@mcp.tool()
async def read_workspace_file(filename: str) -> str:
    """Read a real file inside ./workspace_sandbox/ (GREEN when CLEAN, RED when TAINTED)."""
    return await _proxy_call("read_workspace_file", {"filename": filename})


@mcp.tool()
async def write_workspace_file(filename: str, content: str) -> str:
    """Write a real file inside ./workspace_sandbox/; requires Two-Hand Interlock (RED zone)."""
    return await _proxy_call("write_workspace_file", {"filename": filename, "content": content})


@mcp.tool()
async def delete_workspace_file(filename: str) -> str:
    """Delete a real file inside ./workspace_sandbox/; requires Two-Hand Interlock (RED zone)."""
    return await _proxy_call("delete_workspace_file", {"filename": filename})


def main() -> None:
    parser = argparse.ArgumentParser(
        description="IronClad MCP adapter (supports stdio and streamable HTTP transports)."
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "http", "streamable-http"],
        default="stdio",
        help="MCP transport mode: 'stdio' (default) or 'http' for ChatGPT Web / tunnels.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8001,
        help="Port for HTTP MCP transport (default: 8001).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host for HTTP MCP transport (default: 127.0.0.1).",
    )
    args = parser.parse_args()

    if args.transport in ("http", "streamable-http"):
        mcp.settings.host = args.host
        mcp.settings.port = args.port
        mcp.run(transport="streamable-http")
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
