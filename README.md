# IronClad — Hardware-Enforced Zero-Trust Proxy for MCP Agents

> **Category:** AI Agent Security & Developer Tooling (Hardware-Software Enclave)  
> **Hackathon Track:** wHACKiest 2026 — Track 1: Make MCP Matter

## Why IronClad Exists
# Track 1: Make MCP Matter — IronClad
Build a local-first security proxy and hardware-enforced approval enclave for Model Context Protocol (MCP) AI agents.
IronClad intercepts MCP JSON-RPC tool calls in real time, tracks cross-turn session taint from untrusted inputs (such as prompt-injected emails), classifies actions into GREEN, YELLOW, and RED blast zones, enforces out-of-band What-You-See-Is-What-You-Sign (WYSIWYS) verification on an external /oled display with spoken voice warnings, requires physical Dead-Man's Leash + R307 biometric Two-Hand Interlock approval (with 3-tier failover to host passkey/Virtual Twin), and logs every decision to a SHA-256 hash-chained, ECDSA P-256 signed SQLite Black Box.

## Detected Architecture & Stack
- **Python / FastAPI + WebSockets**
- **Model Context Protocol (FastMCP stdio proxy)**
- **SQLite + SHA-256 Hash Chain + ECDSA P-256**
- **Out-of-Band WYSIWYS Display (`/oled`)**

## Blast-Zone Policy & 3-Tier Failover
| Blast Zone | Trigger Condition | Enforcement Gate |
| :--- | :--- | :--- |
| **GREEN** | Read-only sandboxed calls while `SESSION: CLEAN` | Executes silently with zero popup fatigue |
| **YELLOW** | High-volume bulk operations (`bulk_archive_emails`) | Requires continuous **Dead-Man's Leash** hold (`<50 ms` release halt) |
| **RED** | Irreversible writes, external sends, or **any call after `SESSION: TAINTED`** | Freezes mid-flight (`FROZEN_PENDING_INTERLOCK`), pushes unmasked target to `/oled`, speaks threat warning, and requires **Two-Hand Interlock** (Leash + R307 Biometric) |

### Graceful 3-Tier Hardware Failover
1. **Tier 1 (`ESP32 HARDWARE WALLET`):** On-chip `mbedtls` ECDSA P-256 signing + R307 optical fingerprint + physical leash/kill-switch over NDJSON serial (`--serial`).
2. **Tier 2 (`HOST PASSKEY / VIRTUAL TWIN`):** Automatic degradation if USB hardware is unplugged mid-session—preserves taint freezes, `/oled` verification, and ECDSA signing without crashing.
3. **Tier 3 (`VAULT ABSENT — FAIL-CLOSED`):** Blocks all Red-zone actions with HTTP `403` when no cryptographic signer is present.

## Protected MCP Tool Surface
Exposed via `ironclad_mcp.py` (`stdio` JSON-RPC) to Claude Desktop, Cursor, VS Code, and MCP Inspector:
- `ironclad_call`
- `list_emails`
- `read_email`
- `list_files`
- `read_file`
- `create_draft`
- `bulk_archive_emails`
- `send_email`
- `delete_file`
- `read_workspace_file`
- `write_workspace_file`
- `delete_workspace_file`
- `list_windows_folder`
- `read_windows_file`
- `write_or_delete_windows_file`
- `list_upstream_servers`
- `discover_upstream_tools`
- `call_upstream_tool`

## Quickstart & Commands
```bash
# 1. Start in Software + Virtual Twin mode
python app.py

# 2. Start with ESP32 Hardware Enclave over USB serial
python app.py --serial

# 3. Install wHACKiest intelligent pre-commit classifier
python scripts/install_hooks.py
```

## Recent wHACKiest Engineering Activity
- `f7639d1` Merge branch 'main' of https://github.com/ishitaA0704/IronClad into feature/Sandeep
- `301423a` scribble: update personalized README [skip ci]
- `becf1ee` Merge pull request #9 from ishitaA0704/feature/browniec2
- `61e80b9` whack: add 13 files (settings.json)
- `9e7255e` new features Scoreboard, Proof Modal, Architecture card, System Readiness Check, and 10-Attack Stress Test.
- `853986d` Merge remote-tracking branch 'origin/main' into feature/Sandeep
- `95c7f3a` feat(hardware): finalize ESP32-C6 firmware and serial/wait fixes
- `a5a2639` feat(hardware): finalize ESP32-C6 firmware and serial/wait fixes
