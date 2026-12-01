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

mcp = FastMCP("IronClad Security Proxy", **_fastmcp_kwargs)
_HTTP_TIMEOUT = httpx.Timeout(60.0, connect=5.0)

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


def _safe_real_win_path(filename: str) -> Path:
    """Resolve filename strictly inside REAL_WIN_DIR or block traversal."""
    if not filename or not isinstance(filename, str):
        raise ValueError("Path traversal blocked")
    candidate = (REAL_WIN_DIR / filename).resolve()
    if not candidate.is_relative_to(REAL_WIN_DIR) or candidate == REAL_WIN_DIR:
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


async def _proxy_call(tool: str, args: Optional[dict] = None) -> str:
    """Forward any MCP tool call through the IronClad FastAPI security proxy."""
    try:
        async with httpx.AsyncClient(timeout=_HTTP_TIMEOUT, trust_env=False) as client:
            response = await client.post(
                f"{BASE_URL}/mcp/call",
                json={"tool": tool, "args": args or {}, "wait": True, "wait_timeout": 45.0},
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
async def ironclad_call(tool: str, args_json: str = "{}") -> str:
    """Call any IronClad-protected MCP tool by name. args_json must be a JSON object."""
    try:
        raw = (args_json or "").strip() or "{}"
        args = json.loads(raw)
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


@mcp.tool()
async def list_windows_folder() -> str:
    """List real files inside Desktop/IronClad_Protected (GREEN when CLEAN, RED when TAINTED)."""
    proxy_text = await _proxy_call("list_windows_folder", {})
    ok, proxy_data = _parse_authorized(proxy_text)
    if not ok:
        return proxy_text
    items = []
    for p in sorted(REAL_WIN_DIR.iterdir(), key=lambda x: x.name.lower()):
        items.append({
            "name": p.name,
            "type": "dir" if p.is_dir() else "file",
            "size": p.stat().st_size if p.is_file() else 0,
        })
    return json.dumps({
        "status": proxy_data.get("status"),
        "blast_zone": proxy_data.get("blast_zone"),
        "directory": str(REAL_WIN_DIR),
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
    """Read a real file inside Desktop/IronClad_Protected (GREEN when CLEAN; RED if TAINTED or sensitive)."""
    proxy_text = await _proxy_call("read_windows_file", {"filename": filename})
    ok, proxy_data = _parse_authorized(proxy_text)
    if not ok:
        return proxy_text
    try:
        target = _safe_real_win_path(filename)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})
    if not target.exists() or not target.is_file():
        return json.dumps({"error": f"File '{filename}' not found in {REAL_WIN_DIR}"})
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
    """Write or delete a real file in Desktop/IronClad_Protected; requires Two-Hand Interlock (RED zone)."""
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
    try:
        target = _safe_real_win_path(filename)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})
    if act == "delete":
        if not target.exists() or not target.is_file():
            return json.dumps({"error": f"File '{filename}' not found in {REAL_WIN_DIR}"})
        target.unlink()
        return json.dumps({
            "status": "DELETED",
            "proxy_status": proxy_data.get("status"),
            "signer_tier": proxy_data.get("signer_tier"),
            "filename": target.name,
            "path": str(target),
            "message": f"File '{target.name}' deleted from {REAL_WIN_DIR}",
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
        "message": f"File '{target.name}' written to {REAL_WIN_DIR}",
    })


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
