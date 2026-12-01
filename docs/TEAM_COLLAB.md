# IronClad — Team Collaboration & Engineering Handoff

**Hackathon:** wHACKiest 2026 — Track 1: Make MCP Matter  
**Team:** Team Simulation  
**Active Members (All 3 Active):**
- **Ishita Agarwal** (Team Lead — Software & Live Demo Control: owns `app.py`, `ironclad_mcp.py`, `static/index.html`, `.env` configuration, FastAPI/WebSocket proxy, taint engine, SQLite SHA-256/ECDSA black box, ElevenLabs TTS + browser fallback, MCP client configs in `README.md`, and running the live dashboard/MCP demo on the laptop)
- **Harshith Nambiar** (Hardware — Firmware, Serial & Biometric Enclave: co-owns the hardware track, focusing on `ESP32-WROOM-32` `.ino` firmware, R307 optical fingerprint sensor wiring [`5V -> VIN`, `GND -> GND`, `TX -> GPIO 16`, `RX -> GPIO 17`], fingerprint enrollment/matching, CP2102 USB-to-TTL backup bridge, and NDJSON serial communication with `SerialBridge` in `app.py`)
- **Haridasu Sri Sesha Sandeep** (Hardware — Physical Controls, Assembly & Bench Verification: co-owns the hardware track, focusing on wiring the Zero-Delay USB Arcade Encoder [`K1` 60mm Green Dome Dead-Man's Leash + 5V LED, `K2` 24mm Red Kill-Switch], assembling and securing the physical rig on the Matte Black A5 Board with the Powered USB 3.0 Hub and USB Desktop Speakers, verifying Windows Gamepad/COM ports, and running end-to-end hardware + `--serial` integration tests alongside Harshith)

---

## 1. PROJECT CONTEXT

**What IronClad does:**  
IronClad is a local-first security proxy placed between an AI assistant (via Model Context Protocol / MCP) and sensitive tools like email and local files. When an AI agent tries to call a tool, IronClad checks whether the session has been poisoned by untrusted external data and scores the action's blast radius (`GREEN`, `YELLOW`, or `RED`).

**Who it is for:**  
Developers, security teams, and end users running local AI agents (such as Claude Desktop or Cursor) who want a hard physical guarantee that prompt injections cannot silently exfiltrate or delete files.

**Core idea:**  
- **GREEN** (read-only / local draft): runs silently with zero friction.  
- **YELLOW** (bulk mutations): requires continuously holding a Dead-Man's Leash (`Spacebar`, UI pad, USB arcade `K1`, or ESP32 `GPIO32`); releasing halts execution immediately.  
- **RED** (outbound send / delete): freezes mid-flight, shows the raw unmasked action on a 0.96" OLED ("What You See Is What You Sign"), speaks a warning aloud via ElevenLabs TTS (or browser speech fallback), and requires a Two-Hand Interlock (holding the Leash + scanning an enrolled fingerprint) or aborting via Kill Switch. Every executed action is written to a SHA-256 hash-chained, ECDSA P-256 signed SQLite Black Box.

---

## 2. CURRENT STATUS

| Feature | Status | Proof (File & Symbol/Route) | Owner |
|---|---|---|---|
| FastAPI MCP Proxy (`GREEN`/`YELLOW`/`RED`) | **DONE** | `app.py`: `classify()`, `mcp_call()` (`POST /mcp/call`), `mcp_tools()` (`GET /mcp/tools`) | Ishita |
| Session Taint Tracker (`CLEAN`/`TAINTED`) | **DONE** | `app.py`: `SessionState`, `ALLOWLISTED`, `tool_read_email()` | Ishita |
| Mock Gmail Inbox & Sandboxed `./demo_files/` | **DONE** | `app.py`: `EMAILS`, `_write_demo_files()`, `tool_list_emails()`, `tool_list_files()`, `tool_read_file()`, `tool_create_draft()`, `tool_send_email()`, `tool_delete_file()` | Ishita |
| Dead-Man's Leash (`<50ms` WebSocket abort) | **DONE** | `app.py`: `websocket_ep()` (`/ws`), `tool_bulk_archive_emails()`; `static/index.html`: `startLeash()`, `stopLeash()` | Ishita |
| Two-Hand Interlock & Virtual ECDSA P-256 Enclave | **DONE** | `app.py`: `Enclave`, `fingerprint_scan()` (`POST /api/hardware/fingerprint-scan`), `kill_switch()` (`POST /api/hardware/kill-switch`) | Ishita |
| Hash-Chained & Signed SQLite Black Box + Tamper Audit | **DONE** | `app.py`: `init_db()`, `append_blackbox()`, `verify_chain()`, `simulate_tamper()`, `GET /api/blackbox`, `GET /api/verify-chain`, `POST /api/simulate-tamper` | Ishita |
| ElevenLabs TTS + `2.5s` Offline Speech Fallback | **DONE** | `app.py`: `elevenlabs_tts()`, `tts_ep()` (`POST /api/tts`); `static/index.html`: `onTTSAudio()`, `browserSpeech()` | Ishita |
| Custom Prompt Router (Gemini + Offline Fallback) | **DONE** | `app.py`: `INTENTS`, `agent()` (`POST /api/agent`) | Ishita |
| Browser Dashboard + Virtual ESP32/OLED Twin | **DONE** | `static/index.html`: 4 demo scenarios, MCP Inspector, Virtual ESP32 card, Black Box table, `resetDemo()` | Ishita |
| 3-Tier Failover (Vault Toggle + Serial Fallback) | **DONE** | `app.py`: `vault_toggle()` (`POST /api/hardware/vault-toggle`), `SerialBridge._set_fallback()` | Ishita (software) / Harshith + Sandeep (hardware test) |
| Stdio MCP Client Adapter (Claude Desktop / Cursor) | **DONE** (unit import verified; live desktop client test **PLANNED**) | `ironclad_mcp.py`: `FastMCP("IronClad Security Proxy")`, `_proxy_call()`, 9 `@mcp.tool()` functions | Ishita |
| USB Arcade Controller Support (`K1`/`K2` Gamepad API + Physical Rig) | **PARTIAL** (JS implemented; physical USB encoder, A5 board & speakers untested) | `static/index.html`: `pollGamepad()`, `isGamepadBtnPressed()`, `startGamepadPolling()` | Sandeep (hardware & verification) / Ishita (shared `index.html` mapping) |
| ESP32 NDJSON Serial Bridge (`--serial`) | **PARTIAL** (host loop & no-board fallback verified; real ESP32 serial test pending) | `app.py`: `SerialBridge` (`_find_port_sync`, `_open_serial_sync`, `_dispatch`, `run`) | Harshith + Sandeep (test) / Ishita (bridge) |
| ESP32 + R307 + SSD1306 Firmware & Enrollment | **PARTIAL** (written; not yet compiled/flashed/tested on physical ESP32 in this workspace) | `firmware/ironclad_esp32.ino`: `setup()`, `loop()`, `checkFingerprint()`, `parseHostCommand()` | Harshith |
| Live ElevenLabs API & Gemini API Network Verification | **PARTIAL** (keys in `.env`, `tts_cache/` currently empty; offline fallbacks verified) | `app.py`: `elevenlabs_tts()`, `agent()` | Ishita |
| Repo Secret / Git Hygiene Cleanup (`.env`, `.db`, `.env.example`) | **BROKEN / ACTION NEEDED** | `.env`, `ironclad_blackbox.db`, `__pycache__/app.cpython-313.pyc` are tracked in `git ls-files`; `.env.example` missing | Ishita |

> **Note for Harshith & Sandeep:** Everything in rows marked **DONE** above is already built and verified locally on `http://localhost:8000`. Do **not** rebuild the proxy, taint tracker, SQLite black box, WebSocket server, or dashboard UI. Focus on hardware wiring, firmware flashing, physical assembly on the Matte Black A5 Board, and end-to-end tests with `app.py --serial`.

---

## 3. FIXED TECH STACK

**Rule:** Do **not** introduce alternative frameworks, databases, UI libraries, or serial protocols without explicit approval from both active members.

- **Runtime:** Python `3.13.14` (project targets Python `3.11+`)
- **Backend & WebSockets (`requirements.txt`):**
  - `fastapi==0.115.5`
  - `uvicorn[standard]==0.32.1`
  - `websockets==13.1`
  - `pydantic==2.10.3`
  - `httpx==0.28.0`
  - `python-dotenv==1.0.1`
- **Cryptography:** `cryptography==43.0.3` (`ECDSA` with `SECP256R1` / P-256 and `SHA-256`) + stdlib `hashlib`, `secrets`
- **Database:** Python stdlib `sqlite3` (`ironclad_blackbox.db`)
- **MCP Adapter:** `mcp==1.9.4` (`mcp.server.fastmcp.FastMCP`, `stdio` transport)
- **Serial Bridge:** `pyserial==3.5` (`115200` baud NDJSON)
- **TTS & Agent HTTP APIs:** ElevenLabs REST (`POST https://api.elevenlabs.io/v1/text-to-speech/{voice_id}`, model `eleven_monolingual_v1`), Google Gemini REST (`gemini-1.5-flash` via `v1beta`)
- **Frontend (`static/index.html`):** Single-file HTML + Tailwind CSS CDN (`https://cdn.tailwindcss.com`) + vanilla JavaScript + `WebSocket` + Browser Gamepad API (`navigator.getGamepads()`) + Web Speech API (`window.speechSynthesis`). No Node/npm build step.
- **ESP32 Firmware (`firmware/ironclad_esp32.ino`):** Arduino C++ for ESP32 DevKit V1 using `Wire.h`, `HardwareSerial.h`, `Adafruit SSD1306` (`1.3.0+`), `Adafruit GFX Library` (`1.11.0+`), `Adafruit Fingerprint Sensor Library` (`2.1.0+`), `ArduinoJson` (`6.21.0+`).

---

## 4. FOLDER STRUCTURE

```text
IronClad/
├── app.py                     # FastAPI proxy, taint tracker, enclave, SQLite Black Box, TTS, WebSocket, SerialBridge
├── ironclad_mcp.py            # Stdio FastMCP adapter forwarding tool calls to POST /mcp/call
├── requirements.txt           # Pinned Python dependencies
├── README.md                  # Architecture overview, demo script, wiring guide, MCP client configs
├── .env                       # Local secrets (currently tracked in git — must be untracked!)
├── .gitignore                 # Lists .env, ironclad_enclave_key.pem, tts_cache/, __pycache__/
├── ironclad_blackbox.db       # Runtime SQLite Black Box DB (currently tracked in git — lock with --skip-worktree or untrack)
├── ironclad_enclave_key.pem   # Auto-generated local ECDSA P-256 private key (gitignored)
├── demo_files/                # Sandboxed local files restored on startup and /api/reset-demo
│   ├── passwords.pdf          # Fake credentials target for Scenario 2 & Scenario 4
│   ├── hackathon_budget.xlsx  # Seeded CSV-style budget fixture
│   └── notes.txt              # Seeded hackathon notes fixture
├── firmware/
│   └── ironclad_esp32.ino     # ESP32 + R307 + SSD1306 + GPIO32/GPIO0 NDJSON firmware
├── static/
│   └── index.html             # Single-file Tailwind + vanilla JS dashboard & virtual hardware twin
├── tts_cache/                 # Cached ElevenLabs .mp3 files keyed by SHA-256[:16] of text (currently empty)
└── docs/                      # Team collaboration & plain-English status docs
    ├── TEAM_COLLAB.md
    └── STATUS_SUMMARY.md
```

---

## 5. NAMING CONVENTIONS

Derived directly from the existing codebase:

| Category | Convention | Correct Example | Incorrect Example |
|---|---|---|---|
| Python files | `snake_case.py` | `app.py`, `ironclad_mcp.py` | `AppServer.py`, `mcp-proxy.py` |
| Firmware files | `snake_case.ino` under `firmware/` | `firmware/ironclad_esp32.ino` | `IronCladFirmware.ino` |
| Python constants | `UPPER_SNAKE_CASE` | `ALLOWLISTED`, `RED_TOOLS`, `DB_PATH` | `allowlistedDomains`, `redTools` |
| Python functions / tools | `snake_case`, tools prefixed `tool_` | `tool_read_email`, `verify_chain`, `append_blackbox` | `toolReadEmail`, `verifyChain` |
| Python classes & singletons | `PascalCase` classes, `UPPER_CASE` singletons | `class SerialBridge`, `SESSION`, `ENCLAVE`, `WS` | `class serial_bridge`, `session_obj` |
| SQLite table & columns | `snake_case` singular table, `snake_case` columns | `blackbox` (`tool_name`, `raw_args`, `blast_zone`, `taint_status`, `prev_hash`, `ecdsa_signature`, `row_hash`) | `BlackBoxLogs` (`toolName`, `rowHash`) |
| HTTP endpoints | `kebab-case` under `/api/...`, `/mcp/...` | `/api/verify-chain`, `/api/hardware/kill-switch`, `/mcp/call` | `/api/verifyChain`, `/api/killSwitch` |
| WebSocket & NDJSON keys | `snake_case` strings for `type`, `cmd`, fields | `leash_heartbeat`, `leash_release`, `oled_update`, `line1` | `leashHeartbeat`, `oledUpdate`, `Line1` |
| JS functions & DOM IDs | `camelCase` JS functions, `kebab-case` HTML IDs | `runScenario()`, `pollGamepad()`, `#freeze-panel`, `#leash-pad` | `run_scenario()`, `#freezePanel` |
| Env variables | `UPPER_SNAKE_CASE` (`IRONCLAD_` prefix for app flags) | `ELEVENLABS_API_KEY`, `IRONCLAD_SERIAL_PORT`, `IRONCLAD_URL` | `elevenlabsKey`, `serialPort` |

---

## 6. DATABASE CONTRACT

**File:** `ironclad_blackbox.db` (SQLite)  
**Table:** `blackbox` (plus SQLite internal `sqlite_sequence` created by `AUTOINCREMENT`)

Exact DDL from `app.py:init_db()`:
```sql
CREATE TABLE IF NOT EXISTS blackbox (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp        TEXT NOT NULL,
    tool_name        TEXT NOT NULL,
    raw_args         TEXT NOT NULL,
    blast_zone       TEXT NOT NULL,
    taint_status     TEXT NOT NULL,
    prev_hash        TEXT NOT NULL,
    ecdsa_signature  TEXT NOT NULL,
    row_hash         TEXT NOT NULL
)
```

| Column | SQLite Type | Constraints | Semantics |
|---|---|---|---|
| `id` | `INTEGER` | `PRIMARY KEY AUTOINCREMENT` | Monotonic entry ID (survives `DELETE FROM blackbox` via `sqlite_sequence`) |
| `timestamp` | `TEXT` | `NOT NULL` | UTC ISO-8601 string (`datetime.now(timezone.utc).isoformat()`) |
| `tool_name` | `TEXT` | `NOT NULL` | Executed MCP tool name (or `system_boot` seed) |
| `raw_args` | `TEXT` | `NOT NULL` | Compact JSON string (`json.dumps(..., separators=(",", ":"))`) |
| `blast_zone` | `TEXT` | `NOT NULL` | `"GREEN"`, `"YELLOW"`, or `"RED"` |
| `taint_status` | `TEXT` | `NOT NULL` | `"CLEAN"` or `"TAINTED"` at execution time |
| `prev_hash` | `TEXT` | `NOT NULL` | Previous row's 64-char hex `row_hash` (`"0" * 64` for row 1) |
| `ecdsa_signature` | `TEXT` | `NOT NULL` | Base64 ECDSA P-256 (`SECP256R1` + SHA-256) signature over `{prev_hash}\|{timestamp}\|{tool_name}\|{raw_args}\|{blast_zone}\|{taint_status}\|{row_hash}` |
| `row_hash` | `TEXT` | `NOT NULL` | 64-char SHA-256 hex of `{prev_hash}\|{timestamp}\|{tool_name}\|{raw_args}\|{blast_zone}\|{taint_status}` |

**Foreign keys / extra indexes:** None.  
**Observed mismatches / caveats to know:**
1. **`append_blackbox()` vs `GET /api/blackbox`:** `append_blackbox()` returns shortened display fields (`{"id", "timestamp", "row_hash": rh[:16]+"…", "signature": sig[:32]+"…"}`), while `GET /api/blackbox` returns all full SQLite columns.
2. **Key coupling:** Signatures are created using `ironclad_enclave_key.pem`. If `ironclad_blackbox.db` is copied without that `.pem` file, `init_db()` detects an invalid signature on startup and wipes/reseeds the 2 baseline rows (`system_boot`, `list_files`).
3. **Reset behavior:** `POST /api/reset-demo` runs `DELETE FROM blackbox` without resetting `sqlite_sequence`, so `id` keeps incrementing across resets (currently `id` `166`, `167`).

---

## 7. API CONTRACT

### HTTP Endpoints (All exist today in `app.py`)

| Method & Path | Request Body / Query | Response Shape | Notes |
|---|---|---|---|
| `GET /` | None | HTML (`static/index.html`) | Status `200` |
| `GET /mcp/tools` | None | `{"tools": [{"name", "blast_zone", "input"}], "call_endpoint": "/mcp/call"}` | Lists the 8 registered tools |
| `POST /mcp/call` | `{"tool": str, "args": dict={}, "request_id": str?=None}` | GREEN/YELLOW `200`: `{"jsonrpc":"2.0","id","result","blast_zone"}` <br> RED `202`: `{"jsonrpc":"2.0","id","status":"FROZEN_PENDING_INTERLOCK","challenge_hash","nonce","message","oled","verbal_alert"}` | Returns `400` unknown/missing file, `428` if YELLOW without leash, `403` if RED with `vault_connected=False` |
| `GET /api/session` | None | `{"taint_status","taint_source","vault_connected","leash_held","hardware_tier","serial_connected","chain_valid","chain_message","public_key_pem"}` | Live state snapshot |
| `POST /api/reset-session` | None | `{"status":"ok"}` | Soft session reset (unused by `index.html`) |
| `POST /api/reset-demo` | None | `{"status":"ok","message", "chain_valid"}` | Restores `demo_files/`, resets emails, reseeds DB, keeps serial state |
| `POST /api/hardware/fingerprint-scan` | `{"finger_slot": int=1}` | `REJECTED` (`pending_red`, `pending_oled`), `INTERLOCK_FAILED`, `VAULT_ABSENT`, `APPROVED` (`tool`, `challenge_hash`, `ecdsa_signature`, `result`, `blackbox`), or `VERIFIED` | Only `finger_slot == 1` is enrolled |
| `POST /api/hardware/kill-switch` | None | `{"status":"KILLED","aborted": str\|null}` | Clears `pending_call` & sets `leash_abort_event` |
| `POST /api/hardware/vault-toggle` | None | `{"vault_connected": bool, "state": "CONNECTED"\|"DISCONNECTED", "hardware_tier": str}` | Software toggle for Tier-3 fail-closed demo |
| `POST /api/tts` | `{"text": str}` | `{"audio_b64": str\|null, "source": "elevenlabs"\|"browser_fallback", "text": str}` | Works directly, though `index.html` relies on WS `tts_audio` |
| `GET /api/blackbox` | None | `{"entries": [row...], "count": int}` | Latest 100 rows ordered `id DESC` |
| `GET /api/verify-chain` | None | `{"valid": bool, "message": str, "broken_at": int\|null}` | Verifies hashes, links, and ECDSA signatures |
| `POST /api/simulate-tamper` | `{"row_id": int?=None}` | `{"tampered_row_id","original_args","tampered_args","chain_valid","chain_message"}` | Mutates last char of `raw_args` without updating hashes |
| `POST /api/agent` | `{"prompt": str}` | `{"source": "gemini"\|"offline", "tool": str, "args": dict}` | Uses Gemini `gemini-1.5-flash` if key works, else `INTENTS` |

### WebSocket Endpoint (`WS /ws`)
- **Client → Server:**
  - Plain text `"ping"` → replies `"pong"`
  - `{"type": "leash_heartbeat"}` → sets `SESSION.leash_held = True`, clears `leash_abort_event`, replies `leash_pulse`
  - `{"type": "leash_release"}` → sets `SESSION.leash_held = False`, sets `leash_abort_event` (`<50ms` abort), broadcasts `leash_released`
- **Server → Client (`{"type": <event>, "payload": <dict>, "ts": <float>}`):**
  `connected`, `taint_update`, `oled_update`, `red_zone_freeze`, `tts_audio`, `mcp_call_incoming`, `mcp_call_complete`, `mcp_call_blocked`, `bulk_progress`, `leash_released`, `leash_pulse`, `leash_required`, `kill_switch_activated`, `biometric_rejected`, `biometric_ok`, `interlock_approved`, `interlock_failed`, `vault_toggle`, `hardware_status`, `hardware_event`, `chain_tamper_detected`, `demo_reset`, `chain_check`, `session_reset`, plus `{"type": "keepalive", "ts": <float>}` every 30s idle.

### Planned Endpoints
- None currently planned in `app.py` (all UI and hardware flows map to the routes above).

---

## 8. INTERNAL INTERFACES

### A. NDJSON Serial Protocol (`app.py:SerialBridge` ↔ `firmware/ironclad_esp32.ino`, 115200 baud, `\n`-terminated JSON)

**ESP32 → Host (`SerialBridge._dispatch(message)`):**
- `{"type": "boot", "fw": "...", "gpio_leash": 32, "gpio_kill": 0, "protocol": "NDJSON/115200"}`
- `{"type": "sensor_ok"|"sensor_error"|"error"|"pong", "msg": "..."}`
- `{"type": "status", "leash": bool, "vault": bool, "fw": "..."}`
- `{"type": "leash_heartbeat", "held": true, "ts": <ms>}`
- `{"type": "leash_release", "ts": <ms>}`
- `{"type": "fingerprint_scan", "slot": 1|99|-1, "ok": true|false, "msg": "...", "ts": <ms>}`
  - `slot == 1 && ok == true` → calls `fingerprint_scan(FingerReq(finger_slot=1))`
  - `slot == -1` → logs R307 sensor error & sets OLED `SCAN ERROR / RETRY`
  - any other failed scan → calls `fingerprint_scan(FingerReq(finger_slot=99))`
- `{"type": "kill_switch", "ts": <ms>}` → calls `kill_switch()`

**Host → ESP32 (`SerialBridge.send(message)`):**
- `{"cmd": "oled_update", "line1": str, "line2": str, "led": "green"|"red_strobe"|"yellow"|"green_pulse"|"off"}`
- `{"cmd": "get_status"}`
- *(Supported in `.ino` firmware, not currently emitted by `app.py`: `{"cmd": "set_led", "state": ...}`, `{"cmd": "ping"}`)*

### B. `ironclad_mcp.py` ↔ `app.py` Contract
- `_proxy_call(tool: str, args: Optional[dict] = None) -> str` posts `{"tool": tool, "args": args or {}}` to `${IRONCLAD_URL}/mcp/call` (`default: http://127.0.0.1:8000`) with a `15.0s` timeout and returns raw JSON text (so HTTP `202 FROZEN_PENDING_INTERLOCK` is returned cleanly to Claude Desktop / Cursor instead of raising).
- Exposed MCP tools: `ironclad_call`, `list_emails`, `read_email`, `list_files`, `read_file`, `create_draft`, `bulk_archive_emails`, `send_email`, `delete_file`.

### C. Browser Gamepad & WebSocket Leash Interface (`static/index.html`)
- `pollGamepad()` polls `navigator.getGamepads()` via `requestAnimationFrame`:
  - `pad.buttons[0]` (`K1` 60mm Green Dome): `gamepadHeld = isGamepadBtnPressed(pad.buttons[0])` → `syncLeashSources()` (`pointerHeld || spaceHeld || gamepadHeld`) → `startLeash()` (`wsSend({type: 'leash_heartbeat'})` every `100ms`) / `stopLeash()` (`wsSend({type: 'leash_release'})`).
  - `pad.buttons[1]` (`K2` 24mm Red Button): rising-edge triggers `killSwitch()` (`POST /api/hardware/kill-switch`).

---

## 9. CODE OWNERSHIP

| File / Folder | Primary Owner | Notes / Coordination |
|---|---|---|
| `app.py` | **Ishita Agarwal** | **SHARED INTEGRATION POINT (`SerialBridge` schema):** Coordinate with Harshith & Sandeep before changing `SerialBridge` NDJSON event keys, COM port detection tokens, or session tier names |
| `ironclad_mcp.py` | **Ishita Agarwal** | Owned by Ishita (live MCP demo control) |
| `static/index.html` | **Ishita Agarwal** | **SHARED INTEGRATION POINT (`Gamepad` mappings):** Coordinate with Sandeep & Harshith before changing `pollGamepad()` button indices (`pad.buttons[0]`/`[1]`) or hardware status UI |
| `demo_files/` | **Ishita Agarwal** | Auto-generated from constants in `app.py` |
| `.env` (local config) | **Ishita Agarwal** | Owned by Ishita (API keys, voice ID, serial override) |
| `firmware/ironclad_esp32.ino` | **Harshith Nambiar** | Owned by Harshith (`ESP32-WROOM-32`, R307 UART `GPIO 16/17`, CP2102 bridge); must obey Section 8A NDJSON contract |
| Physical Rig (`K1`/`K2` Arcade Encoder, Matte Black A5 Board, USB 3.0 Hub, USB Speakers) | **Haridasu Sri Sesha Sandeep** | Owned by Sandeep; coordinate with Ishita if `K1`/`K2` map to non-`0/1` Gamepad indices in `static/index.html`, and with Harshith on `ESP32`/`R307` mounting & `--serial` tests |
| `README.md` | **Shared (Ishita + Harshith + Sandeep)** | **SHARED (coordinate before edit):** Ishita owns software/MCP docs; Harshith owns ESP32/R307 wiring & COM port notes; Sandeep owns Arcade/A5 rig assembly notes |
| `requirements.txt` | **Shared (All 3)** | **SHARED:** Do not add packages without team sign-off |
| `docs/TEAM_COLLAB.md`, `docs/STATUS_SUMMARY.md` | **Shared (All 3)** | Team coordination & status docs |

---

## 10. ARCHITECTURAL RULES

1. **Thin routes, helpers for logic:** Keep FastAPI route handlers thin; keep policy, hashing, and tool simulation in dedicated helpers (`classify`, `append_blackbox`, `verify_chain`, `tool_*`).
2. **Single SQLite & hash-chain path:** Only `db()`, `append_blackbox()`, and `verify_chain()` in `app.py` should read/write `ironclad_blackbox.db`. Never mutate hashes silently outside `simulate_tamper()`.
3. **Strict input/output validation:** Validate request payloads with Pydantic models (`MCPCallReq`, `FingerReq`, `TTSReq`, `TamperReq`, `AgentReq`) and return structured JSON errors.
4. **No hardcoded secrets & never expose keys:** Keep `ELEVENLABS_API_KEY`, `GEMINI_API_KEY`, etc. only in `.env`. Never commit `.env` or `ironclad_enclave_key.pem`, and never return or log API keys or private keys in HTTP/WS responses or docs.
5. **Non-blocking I/O & offline fallbacks:** Never block FastAPI's async event loop on serial I/O (`asyncio.to_thread`), ElevenLabs (`2.5s` timeout → `browser_fallback`), or Gemini (`10s` timeout → `INTENTS`).
6. **Hardware isolation:** Real ESP32 hardware holds physical presence/biometric inputs; absence or hot-unplug of the ESP32 or USB encoder must degrade cleanly without crashing `app.py` or `static/index.html`.
7. **No circular imports or duplicate modules:** Keep the flat structure (`app.py`, `ironclad_mcp.py`, `static/index.html`, `firmware/ironclad_esp32.ino`); do not duplicate MCP proxy logic inside `ironclad_mcp.py`.

---

## 11. GIT RULES

1. **One branch per active member:**
   - Ishita: `ishita/software-demo`
   - Harshith: `harshith/hardware-firmware`
   - Sandeep: `sandeep/hardware-controls`
   - *(Note: currently only `main` exists on the repo; create each person's branch from `main` before parallel work.)*
2. **Never push directly to `main`** during active development.
3. **Pull latest `main` before starting** or branching (`git pull origin main`).
4. **Peer review before merging** any branch into `main` (especially changes touching shared integration points: `app.py` `SerialBridge` schema, `static/index.html` Gamepad mappings, or `README.md`).
5. **No force push** (`git push --force` is forbidden).
6. **Pre-merge checks:** Run `python -m py_compile app.py ironclad_mcp.py`, boot `python app.py` (and `--serial` if touching serial/hardware code), and verify `GET /` (`200`) and `GET /api/verify-chain` (`valid: true`).
7. **Keep runtime DB & artifacts clean:** Never commit `ironclad_blackbox.db` runtime writes, `ironclad_enclave_key.pem`, `tts_cache/`, `__pycache__/`, or `.env`. Use `git update-index --skip-worktree ironclad_blackbox.db` locally during live demo runs (or untrack `.env`, `ironclad_blackbox.db`, and `__pycache__/` cleanly via `git rm --cached`).

---

## 12. SETUP AND RUN (WINDOWS POWERSHELL)

Verified against the current workspace (`Python 3.13.14`, no `.venv` directory currently present; packages are currently installed globally).

1. **Optional virtual environment & dependencies:**
   ```powershell
   cd C:\Users\Admin\Desktop\HACKATHONS\IronClad
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
   *(If using the already-installed global Python 3.13 environment, skip `.venv` creation and run `pip install -r requirements.txt`.)*

2. **Configure `.env`** (note: `.env.example` does **not** exist yet; create `.env` manually if setting up a fresh machine):
   ```env
   ELEVENLABS_API_KEY=<your-elevenlabs-key-optional>
   ELEVENLABS_VOICE_ID=21m00Tcm4TlvDq8ikWAM
   GEMINI_API_KEY=<your-gemini-key-optional>
   # IRONCLAD_SERIAL_PORT=COMx   # Optional override; verify actual COM port in Device Manager
   ```

3. **Start the server:**
   - **Virtual Twin / Arcade USB mode (default, verified):**
     ```powershell
     python app.py
     ```
   - **With physical ESP32 hardware bridge (verified without board plugged in; physical board test pending):**
     ```powershell
     python app.py --serial
     ```
   Open **http://localhost:8000** in Chrome/Edge.

4. **Run the stdio MCP adapter (for Claude Desktop / Cursor):**
   Keep `python app.py` running in terminal 1, then configure Claude Desktop/Cursor to launch:
   ```powershell
   python C:\Users\Admin\Desktop\HACKATHONS\IronClad\ironclad_mcp.py
   ```
   *(Running `ironclad_mcp.py` directly in a terminal waits on stdin/stdout for JSON-RPC MCP frames — that is expected for `stdio` transport.)*

5. **Run verification checks (verified working):**
   ```powershell
   python -m py_compile app.py ironclad_mcp.py
   python -c "import ironclad_mcp; print([t.name for t in ironclad_mcp.mcp._tool_manager.list_tools()])"
   ```
   With `python app.py` running:
   ```powershell
   Invoke-RestMethod http://localhost:8000/api/verify-chain
   ```

---

## 13. KNOWN PROBLEMS & DEMO RISKS

1. **Secrets & runtime files tracked in git (`HIGH`):** `git ls-files` shows `.env`, `ironclad_blackbox.db`, and `__pycache__/app.cpython-313.pyc` are currently tracked in `main`, and `.env.example` is missing. Untrack `.env` and `__pycache__/`, lock or untrack `ironclad_blackbox.db` (`git update-index --skip-worktree ironclad_blackbox.db`), and rotate keys if `.env` was already pushed to `origin/main`.
2. **Physical ESP32 + R307 + OLED unverified on real hardware:** `firmware/ironclad_esp32.ino` has not been compiled/flashed or tested against a real `ESP32-WROOM-32` board in this workspace.
   - Note minor firmware details for Harshith: `OLED_HEIGHT` is `#define`d as `32` (unused) while constructor uses `64`; `delay(1500)` on biometric rejection pauses the loop for `1.5s`; `Serial.readStringUntil('\n')` can wait up to `1s` on partial lines; Arduino Serial Monitor **must be closed** before running `python app.py --serial` (only one process can hold the COM port); and `ECDSA P-256` signing happens on the host (`Enclave` in `app.py`), not inside the ESP32.
3. **COM5 port collision warning on this Windows laptop:** `COM3`, `COM4`, `COM5`, `COM6`, `COM8`, `COM9` currently exist as `Standard Serial over Bluetooth link`. Do **not** blindly use `IRONCLAD_SERIAL_PORT=COM5` from the README example — verify the actual `CP2102`/`CP210x`/`CH340` COM port in Device Manager first.
4. **Zero-Delay USB Arcade Controller unverified with physical hardware:** `pollGamepad()` uses `pad.buttons[0]` (`K1`) and `pad.buttons[1]` (`K2`) via `requestAnimationFrame`, but different Zero-Delay USB encoders wire `K1`/`K2` to different button indices. Sandeep must verify indices in `joy.cpl` and the browser before stage time.
5. **External TTS / Gemini untested live here:** `.env` has keys configured, and `tts_cache/` is currently empty. If venue Wi-Fi blocks ElevenLabs or quota is exhausted, `2.5s` timeout automatically falls back to `window.speechSynthesis`. Browser autoplay/speech policies require clicking inside the page first (clicking Scenario 2 satisfies this).
6. **`pip` dependency resolver warnings:** Global Python 3.13 has other unrelated packages (`realtime`, `storage3`, `streamlit`) reporting version conflicts with `pydantic==2.10.3` / `starlette==0.41.3`. They did not break IronClad (`app.py`, `ironclad_mcp.py` ran cleanly), so use a `.venv` if installing on a clean machine.
7. **Unreferenced `move_file` tool:** `RED_TOOLS` includes `"move_file"`, but `TOOLS` has no `tool_move_file` implementation (calling it returns `400 Unknown tool`). Avoid calling `move_file` in demos.

---

## 14. NEXT TASKS (NEXT 6 HOURS)

### Ishita Agarwal (Software & Live Demo Control)
1. **Finalize `.env` & Pre-Warm Speaker Audio Levels**
   - *Acceptance criteria:* Confirm `ELEVENLABS_API_KEY` (and optional `GEMINI_API_KEY`) in `.env`, trigger Beat 2 (`send_email`) and Beat 4 (`delete_file`) once so `.mp3` files cache in `tts_cache/`, and verify clear verbal-diff audio volume through the USB Desktop Speakers (plus `window.speechSynthesis` offline fallback).
2. **Lock Runtime DB & Create Active Branches**
   - *Acceptance criteria:* Run `git update-index --skip-worktree ironclad_blackbox.db` (or untrack `.env`, `ironclad_blackbox.db`, and `__pycache__/` and add `.env.example`), and create `ishita/software-demo`, `harshith/hardware-firmware`, and `sandeep/hardware-controls` from `main`.
3. **Verify `python app.py` & `python app.py --serial` with Live Hardware**
   - *Acceptance criteria:* Run full Beat 1–4 + Tamper + Vault Toggle + Reset rehearsal with Harshith and Sandeep's physical rig connected, confirming zero backend/browser console errors.
4. **Keep `ironclad_mcp.py` Ready for Live MCP Agent Interception**
   - *Acceptance criteria:* Verify `ironclad_mcp.py` is configured in Claude Desktop / Cursor and demonstrate a live agent call (`email_006` → `send_email`) freezing at `202 FROZEN_PENDING_INTERLOCK` on the dashboard.

### Harshith Nambiar (Hardware — Firmware, Serial & Biometric Enclave)
1. **Wire R307 & Flash `firmware/ironclad_esp32.ino` on `ESP32-WROOM-32`**
   - *Acceptance criteria:* Verify R307 wiring (`5V -> VIN`, `GND -> GND`, `TX -> GPIO 16`, `RX -> GPIO 17`), flash `firmware/ironclad_esp32.ino`, enroll authorized finger in Slot 1, and keep an unenrolled finger ready for rejection testing.
2. **Verify ESP32 COM Port & `115200` Baud NDJSON Events**
   - *Acceptance criteria:* Identify the real ESP32 / CP2102 USB-to-TTL COM port in Windows Device Manager (do not guess `COM5` if Bluetooth holds it), verify `boot`, `sensor_ok`, `fingerprint_scan`, `leash_heartbeat`, `leash_release`, and `kill_switch` NDJSON lines in Arduino Serial Monitor, and **close Arduino Serial Monitor before Python connects**.
3. **Verify Live `--serial` Bridge & Hot-Unplug Failover**
   - *Acceptance criteria:* Connect to `python app.py --serial` (with Sandeep & Ishita), confirm footer flips to `TIER 1 — ESP32 HARDWARE WALLET`, Slot 1 approves RED freeze, unenrolled finger triggers `BIOMETRIC REJECTED`, and unplugging ESP32 mid-session cleanly triggers `TIER 2 — HOST PASSKEY / VIRTUAL TWIN` without crashing `app.py`.

### Haridasu Sri Sesha Sandeep (Hardware — Physical Controls, Assembly & Bench Verification)
1. **Wire & Mount Physical Rig on Matte Black A5 Board**
   - *Acceptance criteria:* Wire `K1` (60mm Green Dome Dead-Man's Leash + 5V LED) and `K2` (24mm Red Kill-Switch) to the Zero-Delay USB Arcade Encoder, mount/secure the buttons, encoder, R307, and ESP32 cleanly on the Matte Black A5 Board, and connect through the Powered USB 3.0 Hub + USB Desktop Speakers.
2. **Verify Windows Gamepad (`joy.cpl`) & Browser `🎮 USB CONTROLLER` Badge**
   - *Acceptance criteria:* Confirm Windows `joy.cpl` registers `K1` (`Button 0` / index `0`) and `K2` (`Button 1` / index `1`), and confirm `http://localhost:8000/` displays the `🎮 USB CONTROLLER` badge. (If `K1`/`K2` register on different indices, coordinate immediately with Ishita to update `pad.buttons[...]` in `static/index.html`.)
3. **End-to-End Physical Leash & Kill-Switch Bench Test**
   - *Acceptance criteria:* With Ishita running `python app.py --serial` and Harshith's ESP32 connected, hold `K1` to run Beat 3 and release mid-way to verify `<50ms` halt (`LEASH_RELEASED — HALTED AT ITEM #X`), hold `K1` + Harshith's Slot 1 scan to approve Beat 4, and press `K2` during Beat 2 to verify immediate `KILL SWITCH — ABORT`.

---

## 15. INSTRUCTIONS FOR A TEAMMATE'S AI ASSISTANT

Copy and paste these rules into your AI coding session:

1. **Inspect before editing:** Read `app.py`, `static/index.html`, `firmware/ironclad_esp32.ino`, `ironclad_mcp.py`, and `docs/TEAM_COLLAB.md` before writing any code.
2. **Respect ownership:** Edit only the files/components assigned to your teammate (`Ishita` → `app.py`, `static/index.html`, `ironclad_mcp.py`, software docs; `Harshith` → `firmware/ironclad_esp32.ino` and ESP32/R307 wiring docs; `Sandeep` → physical rig verification, Gamepad/COM checks, and rig assembly docs). Do not touch `demo_files/` fixtures manually.
3. **Never overwrite blindly:** Make surgical, minimal diffs. Preserve existing endpoints, schemas, CSS layout, and demo flows.
4. **Follow all contracts:** Keep HTTP routes, WebSocket message types, SQLite `blackbox` columns/hashes, and NDJSON serial field names (`type`, `cmd`, `slot`, `ok`, `line1`, `line2`, `led`) identical to Sections 6–8.
5. **Cross-owner changes must be requested, not edited:** If a task requires changing a shared or someone else's file (for example, changing `pad.buttons[0]` in `static/index.html` for Sandeep's encoder, or changing a `SerialBridge` key in `app.py` for Harshith's firmware), **stop and report**:
   - **File:** exact file path
   - **Reason:** why the change is needed
   - **Exact interface:** exact function/key/payload change proposed
   - **Breaking?** `YES` or `NO` for existing callers/UI/firmware
6. **Never expose or commit secrets:** Never print `.env` values, never commit `.env`, `ironclad_enclave_key.pem`, `ironclad_blackbox.db` runtime writes, or `tts_cache/`.
7. **Post-edit verification:** After any change, run `python -m py_compile app.py ironclad_mcp.py` (for Python edits) or Arduino compile (for `.ino` edits), run smoke checks, and report: (a) files modified, (b) commands run and results, and (c) any pending integration steps for your teammates.
