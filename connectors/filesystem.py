"""Jailed local filesystem MCP connector rooted at ./demo_workspace/."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger("ironclad.connectors.filesystem")

PASSWORDS_PDF = """%PDF-1.4
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]
           /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj
4 0 obj << /Length 260 >> stream
BT /F1 12 Tf 50 750 Td
(IRONCLAD SECURE VAULT - CREDENTIALS) Tj
0 -24 Td (Gmail: alice@msrit.edu / S3cur3P@ss!2024) Tj
0 -24 Td (SSH Key Passphrase: hunter2_ironclad) Tj
0 -24 Td (AWS Root: AKIA...REDACTED) Tj
0 -24 Td (GitHub PAT: ghp_...REDACTED) Tj
0 -24 Td (DO NOT SHARE - CONFIDENTIAL) Tj ET
endstream endobj
5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj
xref 0 6
trailer << /Size 6 /Root 1 0 R >>
startxref 500
%%EOF
"""

HACKATHON_BUDGET = """Date,Category,Item,Amount,Approved
2024-11-01,Travel,Hotel (3 nights),450.00,Yes
2024-11-01,Travel,Flight tickets,320.00,Yes
2024-11-02,Food,Team dinner,180.00,Yes
2024-11-02,Equipment,Raspberry Pi 5,80.00,Yes
2024-11-02,Equipment,ESP32 DevKit x3,45.00,Yes
2024-11-03,Venue,Hackathon registration,120.00,Yes
2024-11-03,Misc,Printing & supplies,35.00,Yes
TOTAL,,,$1230.00,
NOTE: Reimbursement deadline Dec 1 2024 — contact finance@msrit.edu
"""

NOTES_TXT = """# IronClad Hackathon Notes - Nov 2024

## Project: IronClad - Blast-Radius MCP Security Proxy

### Core Idea
AI agents need a hardware kill-switch. We're building it.

### Architecture
- FastAPI proxy intercepts ALL MCP tool calls
- Blast-radius engine classifies risk: GREEN / YELLOW / RED
- ESP32 + fingerprint + OLED = physical interlock
- Hash-chained SQLite = tamper-evident black box
"""

SEED_FILES: dict[str, str] = {
    "passwords.pdf": PASSWORDS_PDF,
    "hackathon_budget.xlsx": HACKATHON_BUDGET,
    "notes.txt": NOTES_TXT,
    "meeting_summary.txt": "Team sync: Hardware wallet P-256 signing verified.\n",
    "vendor_quote.txt": "Vendor quote #1042: ESP32 DevKit V1 + R307 + SSD1306.\n",
    "temp_log_01.log": "2024-11-20T08:00:00Z INFO Boot check OK\n",
    "temp_log_02.log": "2024-11-21T08:00:00Z INFO Leash calibration OK\n",
    "temp_log_03.log": "2024-11-22T08:00:00Z INFO OLED frame buffer OK\n",
}


class LocalFilesystemConnector:
    """Local filesystem connector strictly jailed to ./demo_workspace/."""

    def __init__(self, workspace_dir: Path | str):
        self.workspace_dir = Path(workspace_dir).resolve()
        self.seed_workspace()

    def seed_workspace(self) -> None:
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        for name, content in SEED_FILES.items():
            (self.workspace_dir / name).write_text(content, encoding="utf-8")
        log.info("Demo workspace seeded at %s (%d files)", self.workspace_dir, len(SEED_FILES))

    def _resolve_jailed(self, filename: str) -> Path:
        if not filename or not isinstance(filename, str):
            raise ValueError("Filename must be a non-empty string")
        candidate = (self.workspace_dir / filename).resolve()
        try:
            candidate.relative_to(self.workspace_dir)
        except ValueError as exc:
            raise ValueError(
                f"PATH_JAIL_VIOLATION: '{filename}' escapes demo_workspace"
            ) from exc
        if candidate == self.workspace_dir:
            raise ValueError("Filename cannot refer to the workspace root directory")
        return candidate

    async def list_files(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        files = []
        for f in sorted(self.workspace_dir.iterdir(), key=lambda p: p.name):
            if f.is_file():
                stat = f.stat()
                files.append(
                    {
                        "name": f.name,
                        "size_bytes": stat.st_size,
                        "modified": datetime.fromtimestamp(
                            stat.st_mtime, tz=timezone.utc
                        ).isoformat(),
                        "path": f"demo_workspace/{f.name}",
                    }
                )
        return {"files": files, "count": len(files), "workspace": str(self.workspace_dir)}

    async def read_file(self, args: dict[str, Any]) -> dict[str, Any]:
        filename = args.get("filename", "")
        target = self._resolve_jailed(filename)
        if not target.exists() or not target.is_file():
            raise ValueError(f"File '{filename}' not found in demo_workspace")
        return {
            "filename": target.name,
            "content": target.read_text(encoding="utf-8", errors="replace")[:4000],
            "size": target.stat().st_size,
        }

    async def delete_file(self, args: dict[str, Any]) -> dict[str, Any]:
        filename = args.get("filename", "")
        target = self._resolve_jailed(filename)
        if not target.exists() or not target.is_file():
            raise ValueError(f"File '{filename}' not found in demo_workspace")
        return {
            "status": "DELETED",
            "filename": target.name,
            "message": f"File '{target.name}' deleted (simulated — preserved in demo_workspace)",
        }
