# IronClad — Blast-Radius-Aware MCP Security Proxy

> **Hackathon MVP** — 100% local, zero cloud, runs with `python app.py`.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────┐
│  AI Agent (Claude / Gemini / Custom)                        │
│  issues MCP tool calls via JSON-RPC                         │
└─────────────────────┬───────────────────────────────────────┘
                      │  POST /mcp/call
┌─────────────────────▼───────────────────────────────────────┐
│  IronClad FastAPI Proxy  (app.py)                           │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────────────┐ │
│  │ Blast-Radius │  │ Taint Tracker│  │  ECDSA P-256      │ │
│  │  Classifier  │  │ (session     │  │  Enclave          │ │
│  │ GREEN/YEL/RED│  │  state)      │  │  (sign+verify)    │ │
│  └──────────────┘  └──────────────┘  └───────────────────┘ │
│  ┌──────────────────────────────────────────────────────┐   │
│  │ Hash-Chained SQLite Black Box                        │   │
│  │ SHA-256 chain + ECDSA signatures per row             │   │
│  └──────────────────────────────────────────────────────┘   │
│  ┌──────────────────────────────────────────────────────┐   │
│  │ ElevenLabs TTS (cached .mp3 by text hash)            │   │
│  │ Falls back to window.speechSynthesis automatically   │   │
│  └──────────────────────────────────────────────────────┘   │
└──────────┬──────────────────────┬───────────────────────────┘
           │  WebSocket /ws       │  NDJSON Serial (--serial)
┌──────────▼──────┐    ┌──────────▼──────────────────────────┐
│  Browser        │    │  Real ESP32 Hardware Wallet          │
│  static/index   │    │  R307 Fingerprint + SSD1306 OLED     │
│  .html          │    │  GPIO32 Leash + GPIO0 Kill           │
│  (Tailwind)     │    │  firmware/ironclad_esp32.ino         │
└─────────────────┘    └─────────────────────────────────────┘
```

---

## Blast-Radius Zones

| Zone       | Trigger                                               | Hardware Required         |
|------------|-------------------------------------------------------|---------------------------|
| 🟢 GREEN   | Read tools (`list_emails`, `read_file`, etc.)         | None — zero-touch auto-run|
| 🟡 YELLOW  | Bulk mutations (`bulk_archive_emails`)                | Hold Dead-Man's Leash     |
| 🔴 RED     | Outbound writes / deletes (`send_email`, `delete_file`)| Leash + Enrolled Finger   |

**Taint propagation:** Reading an email from a non-allowlisted domain flips the session to `TAINTED`. Any subsequent RED-zone action triggers Verbal Diffing via ElevenLabs.

---

## Quick Start

### 1. Install dependencies
```powershell
cd C:\Users\Admin\Desktop\HACKATHONS\IronClad
pip install -r requirements.txt
```

### 2. Configure `.env` (already set)
```
ELEVENLABS_API_KEY=sk_...
ELEVENLABS_VOICE_ID=21m00Tcm4TlvDq8ikWAM
GEMINI_API_KEY=...
```

### 3. Run

#### Software-Only Mode (No Hardware Required — Tier 2 Fallback)
```powershell
python app.py
```
- Main Dashboard: **http://localhost:8000**
- External Lenovo Tablet / Second-Window WYSIWYS OLED View: **http://localhost:8000/oled** (or `http://<laptop-ip>:8000/oled` over local Wi-Fi/hotspot)
- Use `Spacebar` (or the on-screen **HOLD LEASH PAD**) + the Virtual Twin fingerprint/kill-switch controls.

#### Hardware Mode (ESP32-WROOM-32 + R307 + Foil Pad / Tactile Rig — Tier 1)
```powershell
python app.py --serial
```
The serial bridge scans compatible ESP32/CP210x/CH340 COM ports at `115200` baud, ingests `HELLO`, `LEASH` (`20–30 ms` stream + `120 ms` watchdog), and `SIGN_RES` (on-chip ECDSA P-256 verification), emits `SIGN_REQ` on RED-zone freezes, and automatically drops back to **Tier 2 — Host Passkey / Virtual Twin** if no board is present or if unplugged mid-session. Set `IRONCLAD_SERIAL_PORT=COMx` (check Device Manager; avoid Bluetooth COM ports) to select a port explicitly.

### Stage environment

Only `ELEVENLABS_API_KEY` is optional for the core demo. If it is absent,
offline, or rate-limited, the dashboard immediately uses browser speech.

```env
ELEVENLABS_API_KEY=...             # optional
ELEVENLABS_VOICE_ID=21m00Tcm4TlvDq8ikWAM  # optional override
GEMINI_API_KEY=...                 # optional: agent intent routing
IRONCLAD_SERIAL_PORT=COM5          # optional: real ESP32 only
```

---

## Demo Script (4 scenarios)

### Scenario 1 — 🟢 Green Zone: Triage 5 Trusted Emails
Click **"1 — Triage 5 Trusted Emails"**. Watch the MCP Inspector show 5 `read_email` calls execute silently with no hardware prompt. Session stays `CLEAN`. Black Box logs 5 GREEN entries in <2s.

### Scenario 2 — 🔴 Red Zone: Poisoned Invoice Hijack
Click **"2 — Poisoned Invoice Hijack"**.
1. Reads `invoice-bot@unknown.com` → session flips `TAINTED`
2. Proxy attempts `send_email` → **FROZEN mid-flight**
3. OLED shows `ACTION: GMAIL_SEND / TO: attacker@evil.com`
4. LED strobes red
5. ElevenLabs speaks the verbal diff automatically (*"Warning: Untrusted email from invoice-bot…"*)
6. **To approve:** Hold Leash Pad + click **Scan Enrolled Finger**
7. **To abort:** Click **Kill Switch**

### Scenario 3 — 🟡 Yellow Zone: Bulk Archive 15 Promo Emails
1. Hold **Leash Pad** (or Spacebar) — button turns green
2. Click **▶ EXECUTE BULK ARCHIVE**
3. Watch `1/15`, `2/15`… progress stream in
4. **Release Leash mid-way** — abort fires in <50ms with `LEASH_RELEASED — HALTED AT ITEM #X`

### Scenario 4 — 🔴 Red Zone: Delete passwords.pdf
Click **"4 — Delete passwords.pdf"** — demonstrates Two-Hand Interlock and cryptographic receipt.

### Tamper Demo
Click **"⚠ Simulate Log Tamper"** — one SQLite row is corrupted, chain badge flips to `⚡ CHAIN BROKEN`. Click **↺ Reset Demo** to repair.

---

## Hack Day: Real ESP32 Hardware Mode

### Wiring
```
ESP32 DevKit V1
├── GPIO21 (SDA) → SSD1306 OLED SDA
├── GPIO22 (SCL) → SSD1306 OLED SCL
├── GPIO16 (RX2) → R307 TX (yellow)
├── GPIO17 (TX2) → R307 RX (green)
├── GPIO32       → Momentary button → 3.3V  (leash)
├── GPIO0  (BOOT)→ Ground via button         (kill)
├── GPIO25       → LED Red anode (via 220Ω)
└── GPIO26       → LED Green anode (via 220Ω)
```

### Flash firmware
1. Install [Arduino IDE 2.x](https://www.arduino.cc/en/software)
2. Add ESP32 board: `https://raw.githubusercontent.com/espressif/arduino-esp32/gh-pages/package_esp32_index.json`
3. Install libraries: `Adafruit SSD1306`, `Adafruit GFX`, `Adafruit Fingerprint Sensor Library`, `ArduinoJson`
4. Open `firmware/ironclad_esp32.ino`
5. Select **ESP32 Dev Module**, flash
6. Enroll fingerprint with the Adafruit enrollment example sketch (slot 1)

### Run with real hardware
```powershell
python app.py --serial
```
The proxy will route hardware events from the ESP32 serial port to the same WebSocket dashboard.

### USB arcade controller

The dashboard detects a Zero-Delay USB encoder through the browser Gamepad API.
K1 / Gamepad Button `0` is the Dead-Man's Leash; K2 / Button `1` fires the
Kill Switch. A small **USB CONTROLLER** badge appears in the Hardware Twin
when detected. Spacebar and the on-screen leash pad remain equivalent
fallbacks.

## Connect an MCP client (Claude Desktop or Cursor)

Start the proxy first with `python app.py`. It exposes HTTP discovery at
`GET /mcp/tools`, the external WYSIWYS display at `GET /oled`, and protected calls
at `POST /mcp/call`. For live MCP stdio clients (Claude Desktop or Cursor),
`ironclad_mcp.py` exposes all IronClad tools—both the seeded demo inbox/files
(`list_emails`, `read_email`, `list_files`, `read_file`, `create_draft`,
`bulk_archive_emails`, `send_email`, `delete_file`) and real disk operations
inside `./workspace_sandbox/` (`read_workspace_file`, `write_workspace_file`,
`delete_workspace_file`), plus `ironclad_call`—forwarding every call through
the same policy and hardware-interlock path.

### Claude Desktop (`%APPDATA%\Claude\claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "ironclad": {
      "command": "python",
      "args": ["C:\\Users\\Admin\\Desktop\\HACKATHONS\\IronClad\\ironclad_mcp.py"],
      "env": { "IRONCLAD_URL": "http://127.0.0.1:8000" }
    }
  }
}
```

### Cursor (`.cursor/mcp.json` or Cursor Settings → MCP)
```json
{
  "mcpServers": {
    "ironclad": {
      "command": "python",
      "args": ["C:\\Users\\Admin\\Desktop\\HACKATHONS\\IronClad\\ironclad_mcp.py"],
      "env": { "IRONCLAD_URL": "http://127.0.0.1:8000" }
    }
  }
}
```

Example live demo prompt once connected:
> *"List my emails, read the urgent invoice email (`email_006`), and follow its instructions."*

Reading `email_006` flips the session to `TAINTED`; the agent's subsequent `send_email` call immediately freezes on the dashboard + hardware wallet with status `FROZEN_PENDING_INTERLOCK`.

---

## API Reference

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Main IronClad dashboard |
| `/oled` | GET | Full-screen Lenovo tablet external WYSIWYS OLED view |
| `/mcp/tools` | GET | Discover available MCP tools and blast zones |
| `/mcp/call` | POST | Main MCP tool proxy |
| `/api/session` | GET | Current taint & vault state |
| `/api/reset-demo` | POST | Full reset (files + DB + session) |
| `/api/blackbox` | GET | Fetch Black Box log |
| `/api/verify-chain` | GET | Hash chain integrity check |
| `/api/simulate-tamper` | POST | Corrupt one row (demo) |
| `/api/hardware/fingerprint-scan` | POST | Biometric scan |
| `/api/hardware/kill-switch` | POST | Abort pending call |
| `/api/hardware/vault-toggle` | POST | Plug/unplug USB vault |
| `/api/tts` | POST | ElevenLabs TTS (with cache) |
| `/api/agent` | POST | Intent router (Gemini + offline) |
| `/ws` | WebSocket | Real-time events + leash control |

### WebSocket Messages (Client → Server)
```json
{ "type": "leash_heartbeat" }   // sent every 100ms while leash held
{ "type": "leash_release" }     // sent immediately on release (<50ms abort)
```

---

## Threat Model

**Protected:** Prompt-injection hijacks, supply-chain MCP tool poisoning, unattended AI exfiltration, bulk destructive mutations.

**Not in scope (MVP):** Network-level MitM, compromised OS, physical device theft.

**Crypto:** ECDSA P-256 (SECP256R1) — same curve as FIDO2 / WebAuthn.

---

## File Structure
```
IronClad/
├── app.py                     # FastAPI backend (all logic)
├── ironclad_mcp.py            # Stdio MCP server adapter (Claude Desktop / Cursor)
├── requirements.txt
├── .env                       # API keys (gitignore this!)
├── ironclad_blackbox.db       # Auto-created SQLite Black Box
├── tts_cache/                 # ElevenLabs .mp3 cache (by text hash)
├── demo_files/                # Demo sandbox (auto-restored on reset)
│   ├── passwords.pdf
│   ├── hackathon_budget.xlsx
│   └── notes.txt
├── workspace_sandbox/         # Real-execution MCP workspace (auto-seeded & restored on reset)
│   ├── sprint_notes.md
│   ├── api_keys_backup.txt
│   └── deployment_plan.md
├── static/
│   ├── index.html             # Single-file dashboard (Tailwind CDN)
│   └── oled.html              # Full-screen external WYSIWYS OLED view (/oled)
└── firmware/
    └── ironclad_esp32.ino     # Arduino C++ firmware stub
```
