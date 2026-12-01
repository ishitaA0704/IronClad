"""One-command MCP client configurator for Claude Desktop, Cursor, and Claude Code."""

import argparse
import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
MCP_SCRIPT = (REPO_ROOT / "ironclad_mcp.py").resolve()


def default_claude_config_path() -> Path:
    if os.name == "nt" or sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else (Path.home() / "AppData" / "Roaming")
        return base / "Claude" / "claude_desktop_config.json"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    return Path.home() / ".config" / "Claude" / "claude_desktop_config.json"


def build_mcp_server_entry(ironclad_url: str = "http://127.0.0.1:8000") -> dict:
    return {
        "command": str(Path(sys.executable).resolve()),
        "args": [str(MCP_SCRIPT)],
        "env": {
            "IRONCLAD_URL": ironclad_url,
        },
    }


def build_mcp_servers_block(ironclad_url: str = "http://127.0.0.1:8000") -> dict:
    return {
        "mcpServers": {
            "ironclad": build_mcp_server_entry(ironclad_url=ironclad_url),
        }
    }


def apply_config(config_path: Path, ironclad_url: str = "http://127.0.0.1:8000") -> tuple[Path, Optional[Path], dict]:
    """Safely back up any existing config and merge the 'ironclad' mcpServers entry."""
    config_path.parent.mkdir(parents=True, exist_ok=True)
    backup_path: Optional[Path] = None
    existing: dict = {}

    if config_path.exists():
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_path = config_path.with_name(f"{config_path.name}.bak.{ts}")
        shutil.copy2(config_path, backup_path)
        raw = config_path.read_text(encoding="utf-8").strip()
        if raw:
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError(f"Expected JSON object in {config_path}")
            existing = parsed

    servers = existing.get("mcpServers")
    if servers is None:
        servers = {}
    elif not isinstance(servers, dict):
        raise ValueError(f"Expected 'mcpServers' JSON object in {config_path}")

    servers["ironclad"] = build_mcp_server_entry(ironclad_url=ironclad_url)
    existing["mcpServers"] = servers

    config_path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
    return config_path, backup_path, existing


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Configure IronClad MCP server for Claude Desktop, Cursor, or Claude Code."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the mcpServers JSON configuration block without writing files (default).",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="Back up and update Claude Desktop's config JSON in place.",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Optional target JSON config path (defaults to OS Claude Desktop config path).",
    )
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8000",
        help="IronClad HTTP proxy base URL (default: http://127.0.0.1:8000).",
    )
    args = parser.parse_args(argv)

    if not MCP_SCRIPT.exists():
        print(f"Error: ironclad_mcp.py not found at {MCP_SCRIPT}", file=sys.stderr)
        return 1

    target = Path(args.config) if args.config else default_claude_config_path()

    if args.apply:
        try:
            written, backup, _ = apply_config(target, ironclad_url=args.url)
        except Exception as exc:
            print(f"Failed to update {target}: {exc}", file=sys.stderr)
            return 1
        if backup:
            print(f"Backed up existing config -> {backup}")
        print(f"Updated MCP client config -> {written}")
        return 0

    block = build_mcp_servers_block(ironclad_url=args.url)
    print(json.dumps(block, indent=2))
    print(f"\n# Target Claude Desktop config path: {target}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
