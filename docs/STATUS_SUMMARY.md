# IronClad — Plain-English Status Summary (wHACKiest 2026)

**Team Simulation (All 3 Members Active):**
- **Ishita Agarwal (Team Lead — Software & Live Demo Control):** Owns the Python server, safety rules, database log, spoken alerts, dashboard webpage, and running the live laptop demo.
- **Harshith Nambiar (Hardware — Firmware, Serial & Fingerprint Sensor):** Owns the **ESP32-WROOM-32** *(the small programmable hardware microcontroller board)* code, the **R307 optical fingerprint sensor** *(the physical finger scanner)* wiring (`5V -> VIN`, `GND -> GND`, `TX -> GPIO 16`, `RX -> GPIO 17`), saving/testing fingerprints, the backup **CP2102 USB-to-TTL adapter** *(a backup USB-to-board data cable)*, and the USB data messages sent to Python.
- **Haridasu Sri Sesha Sandeep (Hardware — Physical Buttons, Rig Assembly & Testing):** Owns wiring the **Zero-Delay USB Arcade Encoder** *(a plug-and-play USB board that turns arcade buttons into game-controller buttons)* with the 60mm Green Dome **Dead-Man's Leash** (`K1`) + 5V light and 24mm Red **Kill-Switch** (`K2`), mounting everything cleanly on the Matte Black A5 Board with the Powered USB 3.0 Hub and USB Desktop Speakers, checking Windows controller/USB ports, and running full hardware tests with Harshith and Ishita.

---

## How IronClad Works End to End

Think of IronClad as a **hardware safety gate** between an AI assistant and your emails or files.

1. **The AI sends an action request** through **MCP** *(Model Context Protocol — a standard way AI assistants like Claude Desktop or Cursor ask to use tools such as reading emails or deleting files)*.
2. **IronClad checks who the AI just talked to** using **Session Taint Tracking** *(marking the chat as "dirty/untrusted" the moment the AI reads an email from an unknown outside sender, like `invoice-bot@unknown.com`, because attackers hide fake commands inside emails)*.
3. **IronClad scores the risk of the action** into three zones (**Blast-Radius Policy** — *deciding how much damage a mistake could cause*):
   - **Green Zone (Safe Reads & Drafts):** Reading trusted `@msrit.edu` emails or saving an unsent draft runs silently in under a second with no popups.
   - **Yellow Zone (Bulk Changes):** Archiving 15 emails at once requires holding down the **Dead-Man's Leash** *(the `K1` green dome button, `Spacebar`, or on-screen pad you must keep pressing down — the instant you let go, the action stops mid-way within milliseconds)*.
   - **Red Zone (Sending Emails Out or Deleting Files):** IronClad **freezes the action before it runs**, shows the real destination and filename on a small **OLED screen** *(a tiny 2-line display so the AI cannot trick you about what is actually being sent or deleted)*, **speaks a warning out loud** through the desktop speakers using **ElevenLabs TTS** *(Text-to-Speech voice alerts, with an automatic built-in browser voice backup if offline)*, and forces you to either:
     - **Approve with Two Hands:** hold the Leash (`K1`) AND scan an enrolled fingerprint on the R307 sensor, or
     - **Abort immediately:** press the **Kill Switch** (`K2` red button — *emergency stop*).
4. **Every action is recorded in a tamper-evident Black Box:** IronClad saves every approved or run action into **SQLite** *(a local database file)* locked with a **SHA-256 hash chain** *(each record includes a digital fingerprint of the previous record, so changing even 1 letter breaks the chain)* and an **ECDSA P-256 signature** *(a cryptographic seal proving IronClad's key approved it)*. If someone edits the log, the dashboard immediately flashes `CHAIN BROKEN`.
5. **3-Tier Failover (Graceful Backup):** If the physical ESP32 hardware wallet isn't plugged in, IronClad drops to Tier 2 (the on-screen Virtual Wallet + keyboard/USB arcade buttons). If the USB Vault itself is toggled off, IronClad locks down in Tier 3 so high-risk Red-Zone actions are blocked completely.

---

## What Ishita Has Built So Far (Working Today on `http://localhost:8000`)

- **Full Local Security Proxy (`app.py`):** Runs completely locally with no cloud database or risky **OAuth** *(external website login tokens)* setup, using a realistic pre-seeded inbox (5 trusted emails, 1 poisoned invoice email, 15 promo emails) and a safe local `./demo_files/` folder (`passwords.pdf`, `hackathon_budget.xlsx`, `notes.txt`).
- **Live Interactive Dashboard (`static/index.html`):** Includes 4 one-click demo scenarios, a custom AI prompt box (using Gemini when online or an offline intent router when not), a live **WebSocket** *(instant two-way browser connection)* inspector, a **Tamper Test** button, a **Reset Demo** button that cleanly restores files and database entries, and a **Virtual ESP32 Hardware Wallet**.
- **Spoken Warnings (`app.py` + `static/index.html`):** Automatically triggers ElevenLabs voice warnings on Red-Zone freezes with a strict 2.5-second timeout so offline demos never hang, falling back instantly to browser speech.
- **MCP Adapter for Real AI Apps (`ironclad_mcp.py`):** Ready-made bridge so Claude Desktop or Cursor can connect directly to IronClad's proxy.
- **Software Support for USB Arcade Buttons & ESP32:** Browser code (**Gamepad API** — *built-in browser reader for USB game controllers*) is wired for USB arcade buttons (`K1` leash, `K2` kill switch), and the host **NDJSON Serial Bridge** *(one-JSON-message-per-line USB cable protocol)* is built and tested in fallback mode.

---

## What Remains Before Judging (Split Across All 3 Teammates)

- **Ishita (Software & Live Demo Control):**
  - Finalize `.env` *(the local secret-keys file)* with `ELEVENLABS_API_KEY`, pre-warm voice files, and test speaker volume on the USB Desktop Speakers.
  - Lock `ironclad_blackbox.db` in git with `--skip-worktree` *(telling git to ignore local test-database edits)* and set up each teammate's git branch (`ishita/software-demo`, `harshith/hardware-firmware`, `sandeep/hardware-controls`).
  - Rehearse `python app.py`, `python app.py --serial` with live hardware inputs, and live **Claude Desktop / Cursor** interception using `ironclad_mcp.py`.
- **Harshith (Hardware — Firmware, Serial & Fingerprint Sensor):**
  - Verify R307 wiring (`5V -> VIN`, `GND -> GND`, `TX -> GPIO 16`, `RX -> GPIO 17`), flash `firmware/ironclad_esp32.ino`, and enroll an authorized finger (plus keep an unenrolled finger ready for rejection testing).
  - Find the real **COM port** *(the numbered Windows USB serial port)* at `115200` **baud** *(serial data speed)*, close Arduino Serial Monitor so Python can take over the port, and verify **hot-unplug failover** *(unplugging the board mid-run safely drops from Tier 1 to Tier 2 without crashing)*.
- **Sandeep (Hardware — Physical Controls, Rig Assembly & Bench Tests):**
  - Wire the 60mm Green Dome (`K1` + 5V LED) and 24mm Red Button (`K2`) into the Zero-Delay USB Arcade Encoder, and mount the arcade buttons, encoder, R307, and ESP32 cleanly onto the Matte Black A5 Board with the Powered USB 3.0 Hub and USB Desktop Speakers.
  - Check Windows **`joy.cpl`** *(the built-in Windows USB controller test screen)* and the browser **`🎮 USB CONTROLLER`** badge, then test holding/releasing `K1` (`<50ms` emergency halt) and pressing `K2` (instant Kill Switch abort) live with Ishita and Harshith.
