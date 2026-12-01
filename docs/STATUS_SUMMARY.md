# IronClad — Plain-English Status Summary (wHACKiest 2026)

**Team Simulation:** Ishita Agarwal (Lead / Software) & Harshith Nambiar (Hardware / Systems)  
*(Haridasu Sri Sesha Sandeep is unavailable for today's live build and demo.)*

---

## How IronClad Works End to End

Think of IronClad as a **hardware safety gate** between an AI assistant and your emails or files.

1. **The AI sends an action request** through **MCP** *(Model Context Protocol — a standard way AI assistants like Claude Desktop or Cursor ask to use tools such as reading emails or deleting files)*.
2. **IronClad checks who the AI just talked to** using **Session Taint Tracking** *(marking the chat as "dirty/untrusted" the moment the AI reads an email from an unknown outside sender, like `invoice-bot@unknown.com`, because attackers hide fake commands inside emails)*.
3. **IronClad scores the risk of the action** into three zones (**Blast-Radius Policy** — *deciding how much damage a mistake could cause*):
   - **Green Zone (Safe Reads & Drafts):** Reading trusted `@msrit.edu` emails or saving an unsent draft runs silently in under a second with no popups.
   - **Yellow Zone (Bulk Changes):** Archiving 15 emails at once requires holding down the **Dead-Man's Leash** *(a button or `Spacebar` you must keep pressing down — the instant you let go, the action stops mid-way within milliseconds)*.
   - **Red Zone (Sending Emails Out or Deleting Files):** IronClad **freezes the action before it runs**, shows the real destination and filename on a small **OLED screen** *(a tiny 2-line display so the AI cannot trick you about what is actually being sent or deleted)*, **speaks a warning out loud** using **ElevenLabs TTS** *(Text-to-Speech voice alerts, with an automatic built-in browser voice backup if offline)*, and forces you to either:
     - **Approve with Two Hands:** hold the Leash AND scan an enrolled fingerprint, or
     - **Abort immediately:** press the **Kill Switch** *(emergency stop button)*.
4. **Every action is recorded in a tamper-evident Black Box:** IronClad saves every approved or run action into **SQLite** *(a local database file)* locked with a **SHA-256 hash chain** *(each record includes a digital fingerprint of the previous record, so changing even 1 letter breaks the chain)* and an **ECDSA P-256 signature** *(a cryptographic seal proving IronClad's key approved it)*. If someone edits the log, the dashboard immediately flashes `CHAIN BROKEN`.
5. **3-Tier Failover (Graceful Backup):** If the physical ESP32 hardware wallet isn't plugged in, IronClad drops to Tier 2 (the on-screen Virtual Wallet + keyboard/USB arcade buttons). If the USB Vault itself is toggled off, IronClad locks down in Tier 3 so high-risk Red-Zone actions are blocked completely.

---

## What Ishita Has Built So Far (Working Today on `http://localhost:8000`)

- **Full Local Security Proxy (`app.py`):** Runs completely locally with no cloud database or risky OAuth setup, using a realistic pre-seeded inbox (5 trusted emails, 1 poisoned invoice email, 15 promo emails) and a safe local `./demo_files/` folder (`passwords.pdf`, `hackathon_budget.xlsx`, `notes.txt`).
- **Live Interactive Dashboard (`static/index.html`):** Includes 4 one-click demo scenarios, a custom AI prompt box (using Gemini when online or an offline intent router when not), a live **WebSocket** *(instant two-way browser connection)* inspector, a **Tamper Test** button, a **Reset Demo** button that cleanly restores files and database entries, and a **Virtual ESP32 Hardware Wallet**.
- **Spoken Warnings (`app.py` + `static/index.html`):** Automatically triggers ElevenLabs voice warnings on Red-Zone freezes with a strict 2.5-second timeout so offline demos never hang, falling back instantly to browser speech.
- **MCP Adapter for Real AI Apps (`ironclad_mcp.py`):** Ready-made bridge so Claude Desktop or Cursor can connect directly to IronClad's proxy.
- **Software Support for USB Arcade Buttons & ESP32:** Browser code (`Gamepad API`) is wired for USB arcade buttons (`K1` leash, `K2` kill switch), and the host **NDJSON Serial Bridge** *(one-JSON-message-per-line USB cable protocol)* is built and tested in fallback mode.

---

## What Remains for Hardware & Demo Readiness (Next 6 Hours)

- **Physical ESP32 Wiring & Firmware Test (Harshith):** Flash `firmware/ironclad_esp32.ino` onto the ESP32 DevKit V1 wired to the R307 fingerprint sensor and 0.96" OLED, enroll Finger Slot 1, and test live over `python app.py --serial` (including unplugging mid-demo).
- **Physical USB Arcade Controller Test (Harshith):** Plug in the Zero-Delay USB encoder and verify `K1` triggers the Leash and `K2` triggers the Kill Switch in the browser.
- **Live Client & Voice Pre-Warm (Ishita):** Run one Red-Zone freeze with internet on so ElevenLabs saves `.mp3` files into `tts_cache/` for instant offline playback on stage, and test Claude Desktop / Cursor calling `ironclad_mcp.py`.
- **Git Cleanup Before Sharing (Ishita):** Untrack `.env`, `ironclad_blackbox.db`, and `__pycache__` from git, add `.env.example`, and split active work onto `ishita/software-demo` and `harshith/hardware-serial` branches.
