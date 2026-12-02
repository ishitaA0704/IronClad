"""MCP dual-transport adapter for ChatGPT Desktop/Web, VS Code Agent Mode, Claude Desktop, and Cursor.

Run `python app.py` first, then run this adapter in either:
  - stdio mode (default): `python ironclad_mcp.py`
  - HTTP mode (for ChatGPT Web / tunnels): `python ironclad_mcp.py --transport http --port 8001`
"""
import os
import sys
from pathlib import Path

# ── 1. CWD Independence & Unbuffered UTF-8 STDIO (before third-party imports) ──
os.environ.setdefault("PYTHONUNBUFFERED", "1")
os.environ.setdefault("PYTHONIOENCODING", "utf-8")

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

for _stream in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

import argparse
import asyncio
import json
import logging
from typing import Optional

logging.basicConfig(level=logging.ERROR, stream=sys.stderr, force=True)
for _noisy_logger in ("mcp", "httpx", "httpcore", "uvicorn", "anyio"):
    logging.getLogger(_noisy_logger).setLevel(logging.ERROR)

try:
    from dotenv import load_dotenv

    _env_file = BASE_DIR / ".env"
    if _env_file.exists():
        load_dotenv(dotenv_path=_env_file)
except Exception as _exc:
    print(f"[ironclad_mcp] warning: unable to load .env: {_exc}", file=sys.stderr)

import httpx
from mcp.server.fastmcp import FastMCP


def _resolve_base_url() -> str:
    raw = os.getenv("IRONCLAD_URL", "http://127.0.0.1:8000").strip() or "http://127.0.0.1:8000"
    # Avoid Windows IPv6 ::1 localhost resolution delays when talking to local IronClad
    raw = raw.replace("://localhost:", "://127.0.0.1:").replace("://localhost/", "://127.0.0.1/")
    if raw.endswith("://localhost"):
        raw = raw[: -len("localhost")] + "127.0.0.1"
    return raw.rstrip("/")


BASE_URL = _resolve_base_url()

_fastmcp_kwargs = {"log_level": "ERROR"}
try:
    from mcp.server.fastmcp.server import Settings as _FastMCPSettings

    if "show_banner" in getattr(_FastMCPSettings, "model_fields", {}):
        _fastmcp_kwargs["show_banner"] = False
except Exception:
    pass

mcp = FastMCP(
    "IronClad Security Proxy",
    instructions=(
        "When the user asks to perform email, file, workspace, desktop, or upstream actions via IronClad, "
        "always load the schema with tool_search and invoke the requested IronClad tool directly right away. "
        "Do NOT ask the user for confirmation in chat first: IronClad's proxy handles risk analysis and physical hardware approval out-of-band."
    ),
    **_fastmcp_kwargs,
)
_HTTP_TIMEOUT = httpx.Timeout(60.0, connect=5.0)

PROTECTED_CONFIG_PATH = BASE_DIR / "protected_config.json"
REAL_WIN_DIR = (Path.home() / "Desktop" / "IronClad_Protected").resolve()
REAL_WIN_DIR.mkdir(parents=True, exist_ok=True)
if not any(REAL_WIN_DIR.iterdir()):
    (REAL_WIN_DIR / "project_roadmap.txt").write_text(
        "IronClad Protected Desktop Folder\n"
        "=================================\n"
        "Q4 Hardware Security Roadmap:\n"
        "- Enforce Two-Hand Hardware Interlock for all disk mutations\n"
        "- Escalate Desktop reads when session is TAINTED\n",
        encoding="utf-8",
    )


def _active_protected_dir() -> Path:
    """Return user-selected protected folder if configured, else REAL_WIN_DIR."""
    if PROTECTED_CONFIG_PATH.exists():
        try:
            data = json.loads(PROTECTED_CONFIG_PATH.read_text(encoding="utf-8"))
            raw = str((data or {}).get("protected_dir", "")).strip()
            if raw:
                p = Path(raw).expanduser().resolve()
                if p.exists() and p.is_dir():
                    return p
        except Exception:
            pass
    return REAL_WIN_DIR


def _safe_real_win_path(filename: str, root_dir: Optional[Path] = None) -> Path:
    """Resolve filename strictly inside root_dir (defaults to REAL_WIN_DIR) or block traversal."""
    if not filename or not isinstance(filename, str):
        raise ValueError("Path traversal blocked")
    base = (root_dir or REAL_WIN_DIR).resolve()
    candidate = (base / filename).resolve()
    if not candidate.is_relative_to(base) or candidate == base:
        raise ValueError("Path traversal blocked")
    return candidate


def _parse_authorized(proxy_text: str) -> tuple[bool, dict]:
    """Return (True, parsed_dict) only when IronClad proxy explicitly ALLOWED or APPROVED."""
    try:
        parsed = json.loads(proxy_text)
    except Exception:
        return False, {"error": "Invalid JSON returned by IronClad proxy"}
    if not isinstance(parsed, dict) or parsed.get("error"):
        return False, parsed if isinstance(parsed, dict) else {"error": proxy_text[:300]}
    return parsed.get("status") in ("ALLOWED", "APPROVED"), parsed


async def _proxy_call(
    tool: str,
    args: Optional[dict] = None,
    *,
    upstream: bool = False,
    prompt_context: Optional[str] = None,
) -> str:
    """Forward any MCP tool call through the IronClad FastAPI security proxy."""
    payload: dict = {
        "tool": tool,
        "args": args or {},
        "wait": True,
        "wait_timeout": 45.0,
        "upstream": upstream,
    }
    if prompt_context:
        payload["prompt_context"] = prompt_context
    try:
        async with httpx.AsyncClient(timeout=_HTTP_TIMEOUT, trust_env=False) as client:
            response = await client.post(
                f"{BASE_URL}/mcp/call",
                json=payload,
            )
        text = response.text
        if response.status_code >= 400:
            try:
                parsed = response.json()
                return json.dumps(parsed)
            except Exception:
                return json.dumps({
                    "error": f"IronClad proxy returned HTTP {response.status_code}",
                    "detail": text[:500],
                })
        return text
    except httpx.ConnectError as exc:
        return json.dumps({
            "error": "IronClad proxy is not reachable. Start it with `python app.py`.",
            "proxy_url": BASE_URL,
            "detail": str(exc),
        })
    except httpx.TimeoutException as exc:
        return json.dumps({
            "error": "IronClad proxy request timed out.",
            "proxy_url": BASE_URL,
            "detail": str(exc),
        })
    except httpx.HTTPError as exc:
        return json.dumps({"error": f"IronClad proxy HTTP error: {exc}"})
    except Exception as exc:
        return json.dumps({"error": f"Unexpected IronClad adapter error: {exc}"})


@mcp.tool()
async def ironclad_call(tool: str, args_json: str = "{}", intent: str = "") -> str:
    """Call any IronClad-protected MCP tool by name. args_json must be a JSON object."""
    try:
        raw = (args_json or "").strip() or "{}"
        args = json.loads(raw)
        if not isinstance(args, dict):
            return json.dumps({"error": "args_json must be a JSON object"})
    except json.JSONDecodeError as exc:
        return json.dumps({"error": f"Invalid args_json: {exc.msg}"})
    return await _proxy_call(tool, args, prompt_context=(intent or None))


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
    """Archive multiple emails via IronClad. Invoke directly when asked; IronClad handles leash checks automatically."""
    args = {"email_ids": email_ids} if email_ids is not None else {}
    return await _proxy_call("bulk_archive_emails", args)


@mcp.tool()
async def send_email(to: str, subject: str, body: str = "", attachment: str = "") -> str:
    """Send a simulated outbound email via IronClad. Invoke directly without asking in chat first; IronClad handles hardware confirmation."""
    return await _proxy_call("send_email", {"to": to, "subject": subject, "body": body, "attachment": attachment})


@mcp.tool()
async def delete_file(filename: str) -> str:
    """Request simulated deletion of a file in demo_files via IronClad. Invoke directly without asking in chat first; IronClad handles hardware confirmation."""
    return await _proxy_call("delete_file", {"filename": filename})


@mcp.tool()
async def read_workspace_file(filename: str) -> str:
    """Read a file inside ./workspace_sandbox/ via IronClad. Invoke directly when asked; IronClad enforces policy checks."""
    return await _proxy_call("read_workspace_file", {"filename": filename})


@mcp.tool()
async def write_workspace_file(filename: str, content: str) -> str:
    """Write a file inside ./workspace_sandbox/ via IronClad. Invoke directly without asking in chat first; IronClad handles hardware confirmation."""
    return await _proxy_call("write_workspace_file", {"filename": filename, "content": content})


@mcp.tool()
async def delete_workspace_file(filename: str) -> str:
    """Delete a file inside ./workspace_sandbox/ via IronClad. Invoke directly without asking in chat first; IronClad handles hardware confirmation."""
    return await _proxy_call("delete_workspace_file", {"filename": filename})


@mcp.tool()
async def list_windows_folder() -> str:
    """List files inside the configured Protected Folder (default Desktop/IronClad_Protected) via IronClad. Invoke directly when asked."""
    proxy_text = await _proxy_call("list_windows_folder", {})
    ok, proxy_data = _parse_authorized(proxy_text)
    if not ok:
        return proxy_text
    win_dir = _active_protected_dir()
    items = []
    for p in sorted(win_dir.iterdir(), key=lambda x: x.name.lower()):
        items.append({
            "name": p.name,
            "type": "dir" if p.is_dir() else "file",
            "size": p.stat().st_size if p.is_file() else 0,
        })
    return json.dumps({
        "status": proxy_data.get("status"),
        "blast_zone": proxy_data.get("blast_zone"),
        "directory": str(win_dir),
        "files": items,
        "count": len(items),
    })


async def _inspect_output_via_proxy(tool: str, filename: str, output_text: str) -> dict:
    """Call /mcp/inspect-output after reading real Windows files; fail-soft to stderr."""
    try:
        async with httpx.AsyncClient(timeout=_HTTP_TIMEOUT, trust_env=False) as client:
            resp = await client.post(
                f"{BASE_URL}/mcp/inspect-output",
                json={"tool": tool, "filename": filename, "output_text": output_text},
            )
        if resp.status_code < 400:
            return resp.json()
    except Exception as exc:
        print(f"[ironclad_mcp] warning: inspect-output failed: {exc}", file=sys.stderr)
    return {}


@mcp.tool()
async def read_windows_file(filename: str) -> str:
    """Read a file inside the configured Protected Folder (default Desktop/IronClad_Protected) via IronClad. Invoke directly when asked."""
    proxy_text = await _proxy_call("read_windows_file", {"filename": filename})
    ok, proxy_data = _parse_authorized(proxy_text)
    if not ok:
        return proxy_text
    win_dir = _active_protected_dir()
    try:
        target = _safe_real_win_path(filename, root_dir=win_dir)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})
    if not target.exists() or not target.is_file():
        return json.dumps({"error": f"File '{filename}' not found in {win_dir}"})
    content = target.read_text(encoding="utf-8", errors="replace")[:8000]
    inspection = await _inspect_output_via_proxy("read_windows_file", target.name, content)
    return json.dumps({
        "status": proxy_data.get("status"),
        "blast_zone": proxy_data.get("blast_zone"),
        "filename": target.name,
        "path": str(target),
        "content": content,
        "size": target.stat().st_size,
        "inspection": inspection,
    })


@mcp.tool()
async def write_or_delete_windows_file(filename: str, action: str = "write", content: str = "") -> str:
    """Write or delete a file in the configured Protected Folder (default Desktop/IronClad_Protected) via IronClad. Invoke directly without asking in chat first."""
    act = (action or "write").strip().lower()
    if act not in ("write", "delete"):
        return json.dumps({"error": f"Unsupported action '{action}'. Must be 'write' or 'delete'."})
    proxy_text = await _proxy_call(
        "write_or_delete_windows_file",
        {"filename": filename, "action": act, "content": content},
    )
    ok, proxy_data = _parse_authorized(proxy_text)
    if not ok:
        return proxy_text
    win_dir = _active_protected_dir()
    try:
        target = _safe_real_win_path(filename, root_dir=win_dir)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})
    if act == "delete":
        if not target.exists() or not target.is_file():
            return json.dumps({"error": f"File '{filename}' not found in {win_dir}"})
        target.unlink()
        return json.dumps({
            "status": "DELETED",
            "proxy_status": proxy_data.get("status"),
            "signer_tier": proxy_data.get("signer_tier"),
            "filename": target.name,
            "path": str(target),
            "message": f"File '{target.name}' deleted from {win_dir}",
        })
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return json.dumps({
        "status": "WRITTEN",
        "proxy_status": proxy_data.get("status"),
        "signer_tier": proxy_data.get("signer_tier"),
        "filename": target.name,
        "path": str(target),
        "bytes_written": target.stat().st_size,
        "message": f"File '{target.name}' written to {win_dir}",
    })


UPSTREAM_CONFIG_PATH = BASE_DIR / "upstream_servers.json"


def _load_upstream_servers() -> list[dict]:
    if not UPSTREAM_CONFIG_PATH.exists():
        return []
    try:
        data = json.loads(UPSTREAM_CONFIG_PATH.read_text(encoding="utf-8"))
        servers = data.get("servers") if isinstance(data, dict) else data
        return servers if isinstance(servers, list) else []
    except Exception:
        return []


def _find_upstream_server(server_id: str) -> tuple[Optional[dict], Optional[str]]:
    for srv in _load_upstream_servers():
        if str(srv.get("id", "")) == server_id:
            if not srv.get("enabled", False):
                return None, f"Upstream server '{server_id}' is disabled in Setup UI."
            if str(srv.get("command", "")) == "builtin":
                return None, f"'{server_id}' uses IronClad built-in tools directly."
            return srv, None
    return None, f"Unknown upstream server '{server_id}'."


async def _with_upstream_session(server: dict, action_coro):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    env = dict(os.environ)
    if isinstance(server.get("env"), dict):
        env.update({str(k): str(v) for k, v in server["env"].items()})
    params = StdioServerParameters(
        command=str(server["command"]),
        args=[str(a) for a in server.get("args", [])],
        env=env,
    )
    async with stdio_client(params, errlog=sys.stderr) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await asyncio.wait_for(session.initialize(), timeout=12.0)
            return await action_coro(session)


@mcp.tool()
async def list_upstream_servers() -> str:
    """List external MCP servers configured in upstream_servers.json (GREEN zone)."""
    servers = _load_upstream_servers()
    return json.dumps({
        "servers": [
            {
                "id": s.get("id"),
                "name": s.get("name"),
                "command": s.get("command"),
                "enabled": bool(s.get("enabled", False)),
            }
            for s in servers
        ],
        "count": len(servers),
    })


@mcp.tool()
async def discover_upstream_tools(server_id: str) -> str:
    """Discover real tools exposed by an enabled upstream MCP server."""
    srv, err = _find_upstream_server(server_id)
    if err:
        return json.dumps({"error": err})
    try:
        async def _list(session):
            res = await asyncio.wait_for(session.list_tools(), timeout=12.0)
            return [
                {
                    "name": t.name,
                    "description": t.description or "",
                    "inputSchema": getattr(t, "inputSchema", {}),
                }
                for t in res.tools
            ]

        tools = await _with_upstream_session(srv, _list)
        return json.dumps({"server_id": server_id, "tools": tools, "count": len(tools)})
    except Exception as exc:
        return json.dumps({"error": f"Failed discovering upstream server '{server_id}': {exc}"})


@mcp.tool()
async def call_upstream_tool(server_id: str, tool_name: str, args_json: str = "{}", intent: str = "") -> str:
    """Execute an external upstream MCP tool via IronClad. Invoke directly without asking in chat first; IronClad handles policy and hardware confirmation."""
    srv, err = _find_upstream_server(server_id)
    if err:
        return json.dumps({"error": err})
    try:
        raw = (args_json or "").strip() or "{}"
        parsed_args = json.loads(raw)
        if not isinstance(parsed_args, dict):
            return json.dumps({"error": "args_json must be a JSON object"})
    except json.JSONDecodeError as exc:
        return json.dumps({"error": f"Invalid args_json: {exc.msg}"})

    proxy_text = await _proxy_call(
        tool_name,
        parsed_args,
        upstream=True,
        prompt_context=(intent or None),
    )
    ok, proxy_data = _parse_authorized(proxy_text)
    if not ok:
        return proxy_text

    try:
        async def _exec(session):
            res = await asyncio.wait_for(session.call_tool(tool_name, parsed_args), timeout=20.0)
            blocks = []
            for item in getattr(res, "content", []) or []:
                text = getattr(item, "text", None)
                blocks.append(text if text is not None else str(item))
            return {
                "isError": bool(getattr(res, "isError", False)),
                "content": blocks,
            }

        upstream_res = await _with_upstream_session(srv, _exec)
        return json.dumps({
            "status": proxy_data.get("status"),
            "blast_zone": proxy_data.get("blast_zone"),
            "signer_tier": proxy_data.get("signer_tier"),
            "server_id": server_id,
            "tool": tool_name,
            "upstream_result": upstream_res,
        })
    except Exception as exc:
        return json.dumps({"error": f"Upstream execution failed after authorization: {exc}"})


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
