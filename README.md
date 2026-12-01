# IronClad — Hardware-Enforced Zero-Trust Proxy for MCP Agents

> **Category:** AI Agent Security & Developer Tooling (Hardware-Software Enclave)  
> **Hackathon Track:** wHACKiest 2026 — Track 1: Make MCP Matter

IronClad is a local-first security proxy and hardware-enforced approval enclave for Model Context Protocol (MCP) AI agents. It intercepts JSON-RPC tool calls in real time, tracks cross-turn session taint from untrusted inputs (such as prompt-injected emails), classifies actions into **GREEN**, **YELLOW**, and **RED** blast zones, projects unmasked targets onto an out-of-band `/oled` WYSIWYS display with spoken voice warnings, enforces **Two-Hand Interlock** (Dead-Man's Leash + R307 fingerprint / Virtual Twin), protects a real Windows Desktop folder (`Desktop/IronClad_Protected`), and logs every decision to a SHA-256 hash-chained, ECDSA P-256 signed SQLite Black Box (`ironclad_blackbox.db`).

---

## End-to-End Architecture

```mermaid
flowchart LR
    LLM["AI Client<br/>(Claude / ChatGPT / VS Code / Cursor)"] -->|STDIO or Streamable HTTP JSON-RPC| MCP["ironclad_mcp.py<br/>15 Protected MCP Tools"]
    MCP -->|POST /mcp/call wait=true| PROXY["app.py FastAPI Proxy<br/>Taint Tracker + Blast-Zone Engine"]

    PROXY -->|GREEN while CLEAN| EXEC["Execute & Log<br/>Demo / Sandbox / Desktop/IronClad_Protected"]
    PROXY -->|YELLOW| LEASH["Dead-Man's Leash Gate<br/>&lt;50ms release abort"]
    PROXY -->|RED / TAINTED| FREEZE["FROZEN_PENDING_INTERLOCK<br/>Block until approved or killed"]

    FREEZE -->|NDJSON 115200 baud| ESP["ESP32-C6 Hardware Wallet<br/>Leash + R307 + Kill-Switch + mbedtls P-256"]
    FREEZE -->|WebSocket /ws| OLED["/oled External WYSIWYS Display<br/>Lenovo Tablet / Second Window + TTS"]
    FREEZE -->|Tier 2 Software Fallback| TWIN["Virtual Twin + Host P-256 Enclave"]

    EXEC --> BB[("SQLite Black Box<br/>ironclad_blackbox.db<br/>SHA-256 Chain + ECDSA P-256")]
    FREEZE -->|Approved + Signed| BB
    BB -->|Read-Only Audit| VERIFY["verify_audit_chain.py"]
```

---

## ESP32-C6 Hardware Pinout (`firmware/ironclad_esp32/ironclad_esp32.ino`)

| Subsystem | ESP32-C6 Pin | Connected Peripheral / Electrical Notes |
| :--- | :--- | :--- |
| **Dead-Man's Leash** | `GPIO 2` | Tactile pushbutton → `GND` (`INPUT_PULLUP`, active `LOW`, `25 ms` poll interval) |
| **R307 Fingerprint UART** | `GPIO 4` (RX), `GPIO 5` (TX) | `Serial1` @ `57600` baud to R307 optical sensor (`5V` power, common `GND`) |
| **Hardware Kill-Switch** | `GPIO 9` (BOOT), `GPIO 3` (Ext) | Onboard `BOOT` button (`GPIO 9`) + optional external tactile Kill-Switch (`GPIO 3` → `GND`, active `LOW`) |
| **CP2102 `/oled` Tablet Link** | `GPIO 20` (TX1) | `115200` baud UART1 → CP2102 `RXD` → Lenovo Tablet via USB-OTG + common `GND` |
| **Host Serial Bridge** | USB UART0 | `115200` baud NDJSON (`PING`, `LEASH`, `SIGN_REQ`, `SIGN_RES`, `KILL`, `oled_update`) |

---

## Blast-Zone Policy & 3-Tier Hardware Failover

| Blast Zone | Trigger Condition | Enforcement Gate |
| :--- | :--- | :--- |
| **GREEN** | Read-only demo/workspace/Desktop calls while `SESSION: CLEAN` | Executes immediately and logs to Black Box |
| **YELLOW** | Bulk operations (`bulk_archive_emails`) | Requires continuous **Dead-Man's Leash** hold (`<50 ms` watchdog halt on release) |
| **RED** | Destructive writes/deletes/sends, sensitive paths (`.env`, `.pem`, `secret`, `password`, `..`), or **any read after `SESSION: TAINTED`** | Freezes mid-flight (`FROZEN_PENDING_INTERLOCK`), drives `/oled` WYSIWYS + TTS warning, requires **Two-Hand Interlock** (`Leash` + `Biometric`) |

### Graceful 3-Tier Failover
1. **Tier 1 (`ESP32 HARDWARE WALLET`):** On-chip `mbedtls` ECDSA P-256 signing + R307 optical fingerprint + physical Leash/Kill-Switch (`python app.py --serial`).
2. **Tier 2 (`HOST PASSKEY / VIRTUAL TWIN`):** Software-only mode (`python app.py`) preserving taint freezes, `/oled` WYSIWYS verification, WebSocket/Spacebar leash, and host P-256 signing.
3. **Tier 3 (`VAULT ABSENT — FAIL-CLOSED`):** Rejects Red-Zone execution with HTTP `403 HARDWARE_VAULT_ABSENT` when hardware vault is toggled disconnected.

---

## Protected MCP Tool Surface (15 Tools)

Exposed via `ironclad_mcp.py` (`stdio` default, `--transport http` supported) to Claude Desktop, Cursor, VS Code, and MCP Inspector:
- **Core & Inbox:** `ironclad_call`, `list_emails`, `read_email`, `create_draft`, `bulk_archive_emails`, `send_email`
- **Sandboxed Demo & Workspace:** `list_files`, `read_file`, `delete_file`, `read_workspace_file`, `write_workspace_file`, `delete_workspace_file`
- **Protected Windows Desktop (`Desktop/IronClad_Protected`):**
  - `list_windows_folder` (`GREEN` when `CLEAN`, `RED` when `TAINTED`)
  - `read_windows_file` (`GREEN` when `CLEAN`, `RED` when `TAINTED` or sensitive filename/traversal)
  - `write_or_delete_windows_file` (unconditionally `RED` — requires Two-Hand Interlock before disk modification)

### Taint Recovery & Audit Export
- `POST /api/session/clear-taint` (and the **Clear Taint** button next to `SESSION: TAINTED` in the dashboard header): restores `SESSION: CLEAN` without wiping the Black Box, appends a signed `TAINT_CLEARED` entry to the hash chain, and broadcasts `taint_update` over `/ws`.
- **Export Audit JSON:** One-click client-side download (`ironclad_audit_report.json`) in the Black Box header capturing current audit entries, session taint state, and active hardware tier.

---

## Commands & Verification

```bash
# 1. Start the IronClad Proxy & Dashboard (http://localhost:8000, WYSIWYS display at /oled)
python app.py

# Or with ESP32-C6 Hardware Enclave over USB serial:
python app.py --serial

# 2. Start the MCP Adapter (stdio default for Claude Desktop / ChatGPT Desktop / VS Code)
python ironclad_mcp.py

# Or HTTP mode for tunnels:
python ironclad_mcp.py --transport http --port 8001

# Configure Claude Desktop / MCP clients automatically:
python scripts/install_client.py --dry-run
python scripts/install_client.py --apply

# 3. Run Automated Security Invariant Tests
pytest -v

# 4. Run Standalone Offline Black-Box Chain Verifier
python verify_audit_chain.py
# Custom DB path:
python verify_audit_chain.py --db ./ironclad_blackbox.db
```

---

## Recent wHACKiest Engineering Activity
- `de93977` whack: add native protected windows desktop folder tools
- `4930441` scribble: update personalized README [skip ci]
- `580c172` Merge branch 'main' of https://github.com/ishitaA0704/IronClad
- `b399b35` unbreak: untrack runtime sqlite audit database
- `460c040` scribble: update personalized README [skip ci]
- `e92c922` Merge pull request #7 from ishitaA0704/feature/Sandeep
- `1352bbf` Integrating hardware with software
- `f974ad6` scribble: update personalized README [skip ci]
