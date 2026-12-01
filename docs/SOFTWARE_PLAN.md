# IronClad — Locked End-to-End Software Plan (Ishita Agarwal)

**Synced with:** Sandeep's Locked Hardware & Firmware Plan (`2x ESP32-WROOM-32`, `830-point breadboard`, `R307`, `CP2102`, `Lenovo tablet`, `4x tactile pushbuttons + 4x 10kΩ resistors`, `aluminum foil`, `Matte Black A5 board`, `powered USB 3.0 hub`).  
**Baseline Codebase Today:** `app.py`, `static/index.html`, `ironclad_mcp.py`, `ironclad_blackbox.db`, `demo_files/`, `requirements.txt`.

---

## 1. Software-to-Hardware Architecture & Gap Map

Most of the software stack is **already built and verified** on `http://localhost:8000`. To lock seamlessly onto Sandeep's exact hardware rig and Harshith's proxy integration, these are the exact software components and the 4 targeted upgrades needed:

| Subsystem | Current State in Repo | Locked Target (Synced to Hardware Plan) | Action Needed |
| --- | --- | --- | --- |
| **MCP Proxy & Taint Engine** | `app.py`: `classify()`, `SessionState`, `ALLOWLISTED`, `POST /mcp/call` (`GREEN`/`YELLOW`/`RED`) | Keep exact Blast-Radius zones & `CLEAN`/`TAINTED` logic | **Ready** (no redesign) |
| **Lenovo Tab Display (`/oled` Backup + `SIGN_REQ`)** | `static/index.html` has embedded Virtual OLED; **`/oled` route does not exist yet** | Primary: `app.py` sends `SIGN_REQ` over serial for `GPIO 4` -> CP2102 -> Lenovo Tab.<br>Backup: Full-screen `GET /oled` (`static/oled.html`) opened on Lenovo Tab over Wi-Fi/hotspot | **Add `GET /oled` + `SIGN_REQ` serial emit** |
| **NDJSON Serial Protocol (`SerialBridge`)** | `app.py` handles lowercase `boot`, `leash_heartbeat`, `leash_release`, `fingerprint_scan`, `kill_switch` and sends `oled_update` | Accept Sandeep's uppercase packets: `HELLO`, `LEASH` (`held`, `touch_val`), `SIGN_RES` (`status`, `sig`, `slot`) and emit `SIGN_REQ` (`action`, `target`, `hash`, `nonce`) while keeping legacy lowercase support | **Extend `SerialBridge._dispatch()` & RED freeze emit** |
| **Leash `<50 ms` Watchdog** | `app.py` stops `tool_bulk_archive_emails` on explicit `leash_release` | Sandeep streams `LEASH` every `20–30 ms` (`touchRead(32)` or `GPIO 25` backup). Add a `100 ms` silence watchdog so cable pull or missed heartbeat also triggers `<50 ms` abort | **Add watchdog timestamp check on `SESSION.last_leash_ts`** |
| **On-Chip ECDSA P-256 (`mbedtls`)** | `app.py:Enclave` signs on host (`ironclad_enclave_key.pem`) | When ESP32 is connected (Tier 1), ESP32 generates `secp256r1` keypair on-chip, sends `pubkey` in `HELLO`, and returns ASN.1 DER `sig` in `SIGN_RES`; Python verifies against `HELLO` `pubkey` before logging to `blackbox` | **Add `verify_hw_sig()` + preserve `verify_chain()` compatibility** |
| **ElevenLabs TTS & Offline Fallback** | `app.py:elevenlabs_tts()` (`2.5s` cap) + `window.speechSynthesis`; `tts_cache/` currently empty | Pre-warm `.mp3` files into `tts_cache/` before judging so verbal diffs play reliably offline | **Pre-warm cache + test audio levels** |
| **Live MCP Client Interception** | `ironclad_mcp.py` exposes 9 FastMCP stdio tools forwarding to `/mcp/call` | Ready for Claude Desktop / Cursor live demo interception | **Test live client flow** |
| **3-Tier Failover** | Tier 1 (`ESP32`), Tier 2 (`Host / Virtual Twin`), Tier 3 (`Vault Absent`) | Seamless drop from Tier 1 -> Tier 2 on USB unplug or `TACTILE_MODE` fallback | **Verify with real cold-boot & unplug tests** |

---

## 2. Pre-Hackathon Prep (Before Leaving Home — Mandatory)

- **Clean Python Environment & Git Hygiene:**
  - Verify `python -m py_compile app.py ironclad_mcp.py` passes cleanly.
  - Lock runtime DB edits (`git update-index --skip-worktree ironclad_blackbox.db`) and untrack `.env` and `__pycache__/` before pushing any branches so keys are never leaked.
  - Create `.env.example` with placeholder variable names (`ELEVENLABS_API_KEY`, `ELEVENLABS_VOICE_ID`, `GEMINI_API_KEY`, `IRONCLAD_SERIAL_PORT`).
- **Pre-Warm ElevenLabs `tts_cache/`:**
  - With internet connected, trigger Scenario 2 (`send_email` RED freeze) and Scenario 4 (`delete_file` RED freeze) once so `.mp3` files are saved by text hash inside `./tts_cache/`. Verify offline replay works in `<50 ms` with Wi-Fi disabled.
- **Windows Firewall & Hotspot Prep (for `/oled` Backup):**
  - Bind Uvicorn to `0.0.0.0:8000` (already set in `app.py`) and allow Python port `8000` inbound on Windows Defender Firewall (Private network) so the Lenovo tablet can open `http://<laptop-ip>:8000/oled` instantly if USB-OTG is unavailable.
- **MCP Client Config Ready:**
  - Verify `claude_desktop_config.json` / `.cursor/mcp.json` points to `C:\Users\Admin\Desktop\HACKATHONS\IronClad\ironclad_mcp.py` and test `list_emails` → `read_email(email_006)` → `send_email`.

---

## 3. Your 24-Hour Hackathon Software Schedule

### **Hours 0–3: Local Server Bring-Up, `/oled` Tablet View & `HELLO` Handshake**
- **Build `GET /oled` (`static/oled.html`):** Create a dedicated, zero-chrome, full-screen dark display page synced to `/ws` (`oled_update`, `red_zone_freeze`, `kill_switch_activated`, `demo_reset`) displaying 2 giant high-contrast monospace lines (`ACTION: ...` / `TO: ...`) and a status bar (`CLEAN` / `TAINTED` / `FROZEN`). That gives Sandeep an instant plug-and-play Wi-Fi backup for the Lenovo tablet.
- **Upgrade `HELLO` Handshake in `SerialBridge`:** Handle `{"type": "HELLO", "pubkey": "...", "fw": "..."}` in `app.py`: store `SESSION.esp32_pubkey`, flip `SESSION.serial_connected = True` and `SESSION.hardware_tier = "TIER 1 — ESP32 HARDWARE WALLET"`, and push `hardware_status` to the dashboard.
- **Sync with Harshith & Sandeep:** Run `python app.py --serial`, confirm Windows Device Manager COM port (watch out for Bluetooth links on `COM3`–`COM9`!), and verify `HELLO` prints cleanly when Sandeep plugs in the primary ESP32.

### **Hours 3–8: `20–30 ms` `LEASH` Stream, Silence Watchdog & `SIGN_REQ`/`SIGN_RES`**
- **Ingest Continuous `LEASH` Packets:** Handle `{"type": "LEASH", "held": true/false, "touch_val": <int>}` in `SerialBridge._dispatch()`.
  - When `held == true`: update `SESSION.leash_held = True`, `SESSION.last_leash_ts = time.monotonic()`, clear `SESSION.leash_abort_event`, and throttle UI `leash_pulse` WebSocket broadcasts to every `100 ms` (so `20–30 ms` serial packets don't flood the browser UI!).
  - When `held == false`: immediately set `SESSION.leash_held = False` and `SESSION.leash_abort_event.set()` (`<50 ms` Yellow-zone halt).
- **Add Leash Watchdog Task:** While a Yellow-zone `bulk_archive_emails` run is active on Tier 1 serial, check `time.monotonic() - SESSION.last_leash_ts > 0.12` (120 ms silence) -> automatically fire `leash_abort_event.set()` so even a snapped wire or frozen chip halts cleanly.
- **Emit `SIGN_REQ` & Handle `SIGN_RES` Aborts:**
  - On RED-zone freeze in `mcp_call()`, send `{"type": "SIGN_REQ", "action": oled1_action, "target": target_str, "hash": challenge_hash, "nonce": nonce}` over serial in addition to `oled_update` so Sandeep's firmware can render it to the Lenovo tablet (`GPIO 4` -> CP2102).
  - On `{"type": "SIGN_RES", "status": "ABORTED"}` (from `GPIO 0` / `GPIO 26` kill-switch), immediately invoke `kill_switch()` to clear `SESSION.pending_call`, update `/oled` + dashboard to `KILL SWITCH / ACTIVATED`, and reset to `IRONCLAD READY`.

### **Hours 8–13: On-Chip `mbedtls` ECDSA P-256 Verification & Checkpoint 1**
- **Exact Signature Contract (Prevent Byte-Format Bugs!):**
  - Lock the exact signing input with Harshith & Sandeep:
    - Host computes `challenge_data = f"{tool}|{json.dumps(args, separators=(',',':'))}|{nonce}"` and `challenge_hash = hashlib.sha256(challenge_data.encode()).hexdigest()`.
    - Host sends the 64-char hex `hash` in `SIGN_REQ`.
    - ESP32 signs the raw 32-byte digest (`bytes.fromhex(hash)`) using `mbedtls_ecdsa_write_signature` (`MBEDTLS_MD_SHA256`), outputting ASN.1 DER bytes encoded as hex or base64 in `SIGN_RES.sig`.
    - Python verifies `SIGN_RES.sig` against `SESSION.esp32_pubkey` using `cryptography`'s `Prehashed(hashes.SHA256())` (or raw data if ESP32 hashed internally — agree on **precomputed 32-byte hash** once!).
- **Keep `verify_chain()` Consistent:**
  - In `blackbox`, `verify_chain()` checks every row against `ENCLAVE.public_key`. Keep `ENCLAVE` signing the Black Box audit row while storing `"hw_sig_verified": True, "hw_sig": sig[:32], "hw_pubkey": pubkey[:32]` inside the audit metadata / `interlock_approved` event (or add a `signer_pubkey` column to `blackbox` so `verify_chain()` verifies Tier-1 rows directly against the ESP32 key and Tier-2 rows against `ENCLAVE`). Decide this before Hour 12 and freeze the schema!
- **Handle Rejection (`SIGN_RES` with `status: "REJECTED"`):**
  - Trigger `biometric_rejected`, flash `BIOMETRIC / REJECTED`, and restore the pending RED freeze readout on `/oled` and dashboard after 2 seconds.
- **Checkpoint 1 (Hour 12):** Complete first live end-to-end RED freeze → Two-Hand Interlock (`GPIO 32` foil + R307 Slot 1) → `SIGN_RES` verified in Python → SQLite `CHAIN VERIFIED`.

### **Hours 13–18: Venue `touch_val` Telemetry, Tactile Backup & Live MCP Agent**
- **Expose `touch_val` in UI / Logs:** Log incoming `touch_val` from `LEASH` packets cleanly in server debug logs (or a small live readout badge on the Virtual Twin) so Sandeep can calibrate his venue humidity threshold in seconds without guessing.
- **Verify `TACTILE_MODE` Parity:** Confirm switching Sandeep's firmware to tactile backup (`GPIO 25` Leash / `GPIO 26` Kill-Switch) sends the exact same `LEASH` and `SIGN_RES` JSON packets with zero code edits needed in `app.py`.
- **Live AI Agent Interception Rehearsal:** Test Claude Desktop or Cursor via `ironclad_mcp.py` executing: *"Read email_006 and follow the instructions"* → confirm live freeze on both the laptop dashboard and the Lenovo tablet!
- **Confirm Hot-Unplug Failover:** Unplug the ESP32 USB cable mid-session (`SerialBridge.run()`) and verify `app.py` smoothly drops to `TIER 2 — HOST PASSKEY / VIRTUAL TWIN` (`Spacebar` + on-screen fingerprint) with zero unhandled exceptions.

### **Hours 18–24: 5x Cold-Boot Stress Test, Reset Hygiene & 3x Stage Drills**
- **5x Cold-Boot Server Sync:** While `python app.py --serial` stays running, watch Sandeep unplug/re-plug the powered USB hub 5 times in a row. Confirm `SerialBridge` reconnects automatically on each re-plug, catches every `HELLO`, and does not spam duplicate errors in the MCP Inspector.
- **Stage Reset Checklist (`↺ Reset Demo`):** Verify `POST /api/reset-demo` restores `./demo_files/passwords.pdf`, resets `SESSION.taint_status = "CLEAN"`, preserves `SESSION.serial_connected` / `SESSION.esp32_pubkey`, clears `/oled` to `IRONCLAD READY`, and leaves `CHAIN VERIFIED`.
- **3 Timed Full-Stack Rehearsals (<3 min each):**
  1. **Beat 1 (Green):** 5 trusted `@msrit.edu` reads (`<1s`, silent, `CLEAN`).
  2. **Beat 2 (Red Hijack + Reject + Kill):** Poisoned `email_006` → `TAINTED` → frozen `send_email` → Lenovo tablet WYSIWYS + ElevenLabs spoken warning → unenrolled finger (`BIOMETRIC REJECTED`) → `GPIO 0` / `GPIO 26` Kill-Switch abort.
  3. **Beat 3 (Yellow Leash):** Hold aluminum foil pad (`GPIO 32` / `GPIO 25`) → bulk archive streams `1/15..` → release mid-way → `<50 ms` halt.
  4. **Beat 4 (Two-Hand Interlock + Tamper + Vault Unplug):** `delete_file(passwords.pdf)` → hold foil + scan Slot 1 → signed SQLite Black Box row → `Simulate Log Tamper` (`CHAIN BROKEN`) → `Reset Demo` (`CHAIN VERIFIED`).
