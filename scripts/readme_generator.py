#!/usr/bin/env python3
"""
wHACKiest Brownie Challenge 1 — Personalized README Generator
Inspects the hackathon problem statement, codebase structure, MCP tools,
hardware firmware, and recent wHACKiest commit history to generate a tailored,
non-generic README.md while preserving manual sections.
"""
import json
import os
import re
import subprocess
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README_PATH = ROOT / "README.md"
PROBLEM_PATH = ROOT / ".github" / "problem_statement.md"


def extract_preserved_blocks(existing_readme: str) -> str:
    blocks = re.findall(
        r"(<!-- PRESERVE:START -->.*?<!-- PRESERVE:END -->)", existing_readme, re.S
    )
    return "\n\n".join(blocks).strip()


def inspect_repository() -> dict:
    files = []
    for p in sorted(ROOT.rglob("*")):
        if p.is_file() and not any(
            part in {".git", "__pycache__", "node_modules", ".cursor", ".vscode"}
            for part in p.parts
        ):
            files.append(p.relative_to(ROOT).as_posix())

    problem_text = (
        PROBLEM_PATH.read_text(encoding="utf-8") if PROBLEM_PATH.exists() else ""
    )
    app_code = (
        (ROOT / "app.py").read_text(encoding="utf-8", errors="replace")
        if (ROOT / "app.py").exists()
        else ""
    )
    mcp_code = (
        (ROOT / "ironclad_mcp.py").read_text(encoding="utf-8", errors="replace")
        if (ROOT / "ironclad_mcp.py").exists()
        else ""
    )
    ino_code = (
        (ROOT / "firmware" / "ironclad_esp32.ino").read_text(
            encoding="utf-8", errors="replace"
        )
        if (ROOT / "firmware" / "ironclad_esp32.ino").exists()
        else ""
    )

    mcp_tools = re.findall(r"def\s+([a-zA-Z0-9_]+)\s*\(", mcp_code)
    mcp_tools = [t for t in mcp_tools if not t.startswith("_") and t != "main"]

    recent_commits = subprocess.run(
        ["git", "log", "-n", "8", "--pretty=format:- `%h` %s"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=ROOT,
    ).stdout.strip()

    tech_stack = []
    if "FastAPI" in app_code or "fastapi" in app_code:
        tech_stack.append("Python / FastAPI + WebSockets")
    if "FastMCP" in mcp_code:
        tech_stack.append("Model Context Protocol (FastMCP stdio proxy)")
    if "sqlite3" in app_code:
        tech_stack.append("SQLite + SHA-256 Hash Chain + ECDSA P-256")
    if ino_code:
        tech_stack.append("ESP32-WROOM-32 + R307 Optical Fingerprint + Hardware Leash")
    if (ROOT / "static" / "oled.html").exists():
        tech_stack.append("Out-of-Band WYSIWYS Display (`/oled`)")

    return {
        "files": files,
        "problem": problem_text,
        "mcp_tools": mcp_tools,
        "tech_stack": tech_stack,
        "recent_commits": recent_commits,
        "has_firmware": bool(ino_code),
    }


def build_deterministic_readme(ctx: dict, preserved: str) -> str:
    tools_md = "\n".join(f"- `{t}`" for t in ctx["mcp_tools"]) or "- `ironclad_call`"
    stack_md = "\n".join(f"- **{s}**" for s in ctx["tech_stack"])
    commits_md = ctx["recent_commits"] or "- Initial repository snapshot"

    sections = [
        "# IronClad — Hardware-Enforced Zero-Trust Proxy for MCP Agents",
        "",
        "> **Category:** AI Agent Security & Developer Tooling (Hardware-Software Enclave)  ",
        "> **Hackathon Track:** wHACKiest 2026 — Track 1: Make MCP Matter",
        "",
        "## Why IronClad Exists",
        ctx["problem"].strip()
        or "IronClad prevents prompt-injected AI agents from silently executing destructive or exfiltrating MCP tool calls by pairing cross-turn taint tracking with out-of-band WYSIWYS verification and physical hardware interlocks.",
        "",
        "## Detected Architecture & Stack",
        stack_md,
        "",
        "## Blast-Zone Policy & 3-Tier Failover",
        "| Blast Zone | Trigger Condition | Enforcement Gate |",
        "| :--- | :--- | :--- |",
        "| **GREEN** | Read-only sandboxed calls while `SESSION: CLEAN` | Executes silently with zero popup fatigue |",
        "| **YELLOW** | High-volume bulk operations (`bulk_archive_emails`) | Requires continuous **Dead-Man's Leash** hold (`<50 ms` release halt) |",
        "| **RED** | Irreversible writes, external sends, or **any call after `SESSION: TAINTED`** | Freezes mid-flight (`FROZEN_PENDING_INTERLOCK`), pushes unmasked target to `/oled`, speaks threat warning, and requires **Two-Hand Interlock** (Leash + R307 Biometric) |",
        "",
        "### Graceful 3-Tier Hardware Failover",
        "1. **Tier 1 (`ESP32 HARDWARE WALLET`):** On-chip `mbedtls` ECDSA P-256 signing + R307 optical fingerprint + physical leash/kill-switch over NDJSON serial (`--serial`).",
        "2. **Tier 2 (`HOST PASSKEY / VIRTUAL TWIN`):** Automatic degradation if USB hardware is unplugged mid-session—preserves taint freezes, `/oled` verification, and ECDSA signing without crashing.",
        "3. **Tier 3 (`VAULT ABSENT — FAIL-CLOSED`):** Blocks all Red-zone actions with HTTP `403` when no cryptographic signer is present.",
        "",
        "## Protected MCP Tool Surface",
        "Exposed via `ironclad_mcp.py` (`stdio` JSON-RPC) to Claude Desktop, Cursor, VS Code, and MCP Inspector:",
        tools_md,
        "",
        "## Quickstart & Commands",
        "```bash",
        "# 1. Start in Software + Virtual Twin mode",
        "python app.py",
        "",
        "# 2. Start with ESP32 Hardware Enclave over USB serial",
        "python app.py --serial",
        "",
        "# 3. Install wHACKiest intelligent pre-commit classifier",
        "python scripts/install_hooks.py",
        "```",
        "",
        "## Recent wHACKiest Engineering Activity",
        commits_md,
    ]
    if preserved:
        sections.extend(["", "## Team & Submission Notes", preserved])
    return "\n".join(sections).strip() + "\n"


def generate_with_gemini(ctx: dict, preserved: str, fallback_md: str) -> str:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return fallback_md

    prompt = (
        "You are generating a tailored, non-generic technical README.md for a hackathon repository. "
        "Adapt the structure strictly to this project's domain (AI Agent Security Proxy + MCP + Hardware Enclave). "
        "Include concrete file names, CLI commands, blast-zone security rules, MCP tools, and 3-tier failover details. "
        "Do NOT use generic boilerplate. Preserve any <!-- PRESERVE:START --> blocks verbatim.\n\n"
        f"Project Context JSON:\n{json.dumps(ctx, indent=2)}\n\n"
        f"Preserved Blocks:\n{preserved or 'None'}"
    )
    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={api_key}"
    body = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            md = data["candidates"][0]["content"]["parts"][0]["text"].strip()
            if md.startswith("```markdown"):
                md = md.removeprefix("```markdown").removesuffix("```").strip()
            if len(md) > 400 and "# " in md:
                return md + "\n"
    except Exception as exc:
        print(f"Gemini API fallback triggered: {exc}")
    return fallback_md


def main():
    existing = README_PATH.read_text(encoding="utf-8") if README_PATH.exists() else ""
    preserved = extract_preserved_blocks(existing)
    ctx = inspect_repository()
    fallback_md = build_deterministic_readme(ctx, preserved)
    final_md = generate_with_gemini(ctx, preserved, fallback_md)
    README_PATH.write_text(final_md, encoding="utf-8", newline="\n")
    print("Generated personalized README.md successfully.")


if __name__ == "__main__":
    main()
