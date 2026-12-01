/*
 * IronClad - Production ESP32-C6 Firmware
 * Hardware Wallet for AI Agents (MCP Security Proxy)
 *
 * Locked ESP32-C6 Pinout:
 *   - USB Serial (UART0) : 115200 baud NDJSON <-> Python app.py --serial (USB CDC On Boot: Disabled)
 *   - R307 Fingerprint   : Serial1 (RX = GPIO 4 [Yellow], TX = GPIO 5 [Green], 57600 baud, 5V power)
 *   - Dead-Man's Leash   : GPIO 2 (Tactile pushbutton -> GND, INPUT_PULLUP, active LOW)
 *   - Kill-Switch        : GPIO 9 (Onboard BOOT button, INPUT_PULLUP, active LOW)
 *                          + GPIO 3 (Optional tactile Kill-Switch -> GND, INPUT_PULLUP, active LOW)
 *   - Lenovo Tab WYSIWYS : GPIO 20 (115200 baud HW Serial1 -> CP2102 RXD, GND -> GND)
 */

#include <Adafruit_Fingerprint.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/pk.h>
#include <mbedtls/ecp.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/md.h>
#include <mbedtls/version.h>

// ---------------- Pin & Protocol Configuration ----------------
#define FW_VERSION        "1.0"
#define DEVICE_NAME       "ESP32-C6"
#define SERIAL_BAUD       115200

#define R307_RX_PIN       4
#define R307_TX_PIN       5
#define R307_BAUD         57600
#define ALLOWED_SLOT_1    1
#define ALLOWED_SLOT_2    14

#define LEASH_BTN_PIN     2     // Tactile Dead-Man's Leash (active LOW)
#define KILL_BTN_PIN      3     // Optional tactile Kill-Switch (active LOW)
#define KILL_BOOT_PIN     9     // ESP32-C6 onboard BOOT button (active LOW)
#define TAB_TX_PIN        20    // 115200 baud HW Serial1 -> CP2102 RXD -> Lenovo Tab
#define TAB_RX_DUMMY      21    // Unused RX pin for UART1 tablet output
#define TAB_BAUD          115200

// ESP32-C6 has no capacitive touch peripheral, so tactile mode is always active.
// Kept configurable via MODE command for protocol parity with WROOM-32 builds.
#define TACTILE_MODE      true
static bool tactileMode = TACTILE_MODE;

static const unsigned long LEASH_INTERVAL_MS   = 25;    // <50ms Yellow-Zone cutoff requirement
static const unsigned long FINGER_POLL_MS      = 80;    // Non-blocking R307 poll interval during SIGN_REQ
static const unsigned long REJECT_COOLDOWN_MS  = 1500;  // Avoid spamming REJECTED on wrong finger
static const unsigned long KILL_DEBOUNCE_MS    = 250;

enum FingerCheckResult {
  FINGER_NONE = 0,
  FINGER_MATCH,
  FINGER_REJECTED
};

// ---------------- Globals ----------------
Adafruit_Fingerprint finger = Adafruit_Fingerprint(&Serial1);
static bool r307Ready = false;

static mbedtls_entropy_context  entropyCtx;
static mbedtls_ctr_drbg_context ctrDrbgCtx;
static mbedtls_pk_context       pkCtx;
static char pubkeyHex[131]; // 65 bytes uncompressed (04 || X || Y) -> 130 hex chars + null

static unsigned long lastLeashMs  = 0;
static unsigned long lastFingerMs = 0;
static unsigned long lastRejectMs = 0;
static unsigned long lastKillMs   = 0;
static bool killLatched           = false;

static String serialLineBuf       = "";

// Active Red-Zone Challenge State (supports app.py hash/nonce and standalone id mode)
static bool   signPending = false;
static String reqId       = "";
static String reqHashHex  = "";
static String reqNonce    = "";
static String reqAction   = "";
static String reqTarget   = "";

// ---------------- Lenovo Tab Hardware-UART1 TX (GPIO 20 @ 115200 baud) ----------------
static void tabBeginTx() {
  Serial1.flush();
  Serial1.end();
  Serial1.begin(TAB_BAUD, SERIAL_8N1, TAB_RX_DUMMY, TAB_TX_PIN);
  delay(5);
}

static void tabEndTx() {
  Serial1.flush();
  Serial1.end();
  // Hold GPIO 20 HIGH (UART idle) before returning Serial1 to R307 so CP2102 sees no glitch
  pinMode(TAB_TX_PIN, OUTPUT);
  digitalWrite(TAB_TX_PIN, HIGH);
  Serial1.begin(R307_BAUD, SERIAL_8N1, R307_RX_PIN, R307_TX_PIN);
  delay(5);
}

static void tabShowReady() {
  tabBeginTx();
  Serial1.println();
  Serial1.println(F("========================"));
  Serial1.println(F("    IRONCLAD READY      "));
  Serial1.println(F("========================"));
  tabEndTx();
}

static void tabPrintChallengeBody(const String& action, const String& target) {
  Serial1.println(F("!! RED ZONE CHALLENGE !!"));
  Serial1.print(F("ACT: "));
  Serial1.println(action);
  Serial1.print(F("TGT: "));
  Serial1.println(target);
  Serial1.println(F("HOLD LEASH + SCAN FINGER"));
  Serial1.println(F("OR PRESS BOOT TO ABORT"));
}

static void tabShowChallenge(const String& action, const String& target) {
  tabBeginTx();
  Serial1.println();
  tabPrintChallengeBody(action, target);
  tabEndTx();
}

static void tabShowRejected(const String& action, const String& target) {
  tabBeginTx();
  Serial1.println();
  Serial1.println(F("!! BIOMETRIC REJECTED !!"));
  tabPrintChallengeBody(action, target);
  tabEndTx();
}

static void tabShowStatus(const char* statusLine) {
  tabBeginTx();
  Serial1.println();
  Serial1.println(statusLine);
  Serial1.println(F("========================"));
  Serial1.println(F("    IRONCLAD READY      "));
  Serial1.println(F("========================"));
  tabEndTx();
}

// ---------------- Crypto Helpers (mbedTLS ECDSA P-256) ----------------
static void bytesToHex(const uint8_t* in, size_t len, char* out) {
  static const char hexChars[] = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    out[i * 2]     = hexChars[(in[i] >> 4) & 0x0F];
    out[i * 2 + 1] = hexChars[in[i] & 0x0F];
  }
  out[len * 2] = '\0';
}

static int hexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static bool hexToBytes32(const String& hex, uint8_t out[32]) {
  if (hex.length() != 64) return false;
  for (int i = 0; i < 32; i++) {
    int hi = hexNibble(hex.charAt(i * 2));
    int lo = hexNibble(hex.charAt(i * 2 + 1));
    if (hi < 0 || lo < 0) return false;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return true;
}

static bool initCryptoKeypair() {
  mbedtls_entropy_init(&entropyCtx);
  mbedtls_ctr_drbg_init(&ctrDrbgCtx);
  mbedtls_pk_init(&pkCtx);

  const char* pers = "ironclad_esp32c6_p256";
  if (mbedtls_ctr_drbg_seed(&ctrDrbgCtx, mbedtls_entropy_func, &entropyCtx,
                            (const unsigned char*)pers, strlen(pers)) != 0) {
    return false;
  }

  if (mbedtls_pk_setup(&pkCtx, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) != 0) {
    return false;
  }

  if (mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pkCtx),
                          mbedtls_ctr_drbg_random, &ctrDrbgCtx) != 0) {
    return false;
  }

  // Export SubjectPublicKeyInfo DER (last 65 bytes = uncompressed point 04 || X || Y)
  uint8_t derBuf[128];
  int derLen = mbedtls_pk_write_pubkey_der(&pkCtx, derBuf, sizeof(derBuf));
  if (derLen < 65) {
    return false;
  }

  const uint8_t* rawUncompressed = derBuf + sizeof(derBuf) - 65;
  if (rawUncompressed[0] != 0x04) {
    return false;
  }

  bytesToHex(rawUncompressed, 65, pubkeyHex);
  return true;
}

static bool signDigestDerHex(const uint8_t digest[32], char* sigHexOut, size_t sigHexOutSize) {
  uint8_t sigBuf[MBEDTLS_ECDSA_MAX_LEN];
  size_t sigLen = 0;

#if MBEDTLS_VERSION_MAJOR >= 3
  int ret = mbedtls_pk_sign(&pkCtx, MBEDTLS_MD_SHA256, digest, 32,
                            sigBuf, sizeof(sigBuf), &sigLen,
                            mbedtls_ctr_drbg_random, &ctrDrbgCtx);
#else
  int ret = mbedtls_pk_sign(&pkCtx, MBEDTLS_MD_SHA256, digest, 32,
                            sigBuf, &sigLen,
                            mbedtls_ctr_drbg_random, &ctrDrbgCtx);
#endif

  if (ret != 0 || (sigLen * 2 + 1) > sigHexOutSize) {
    return false;
  }

  bytesToHex(sigBuf, sigLen, sigHexOut);
  return true;
}

static bool signChallenge(char* sigHexOut, size_t sigHexOutSize) {
  uint8_t digest[32];

  // Preferred app.py mode: pre-hashed 32-byte SHA-256 challenge hex ("hash")
  if (reqHashHex.length() == 64) {
    if (!hexToBytes32(reqHashHex, digest)) return false;
    return signDigestDerHex(digest, sigHexOut, sigHexOutSize);
  }

  // Fallback standalone mode: hash "id:action:target"
  String payload = reqId + ":" + reqAction + ":" + reqTarget;
  const mbedtls_md_info_t* mdInfo = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (mdInfo == nullptr) return false;
  if (mbedtls_md(mdInfo, (const unsigned char*)payload.c_str(), payload.length(), digest) != 0) {
    return false;
  }
  return signDigestDerHex(digest, sigHexOut, sigHexOutSize);
}

// ---------------- Hardware Input Helpers ----------------
static inline bool isLeashHeld() {
  // Tactile pushbutton on GPIO 2 (active LOW with INPUT_PULLUP)
  (void)tactileMode;
  return (digitalRead(LEASH_BTN_PIN) == LOW);
}

static inline bool isKillPressed() {
  return (digitalRead(KILL_BOOT_PIN) == LOW) || (digitalRead(KILL_BTN_PIN) == LOW);
}

static void clearPendingChallenge() {
  signPending = false;
  reqId = "";
  reqHashHex = "";
  reqNonce = "";
  reqAction = "";
  reqTarget = "";
}

// ---------------- NDJSON Messaging & Lightweight Parser ----------------
static void sendHello() {
  Serial.print(F("{\"type\":\"HELLO\",\"device\":\""));
  Serial.print(F(DEVICE_NAME));
  Serial.print(F("\",\"pubkey\":\""));
  Serial.print(pubkeyHex);
  Serial.print(F("\",\"fw\":\""));
  Serial.print(F(FW_VERSION));
  Serial.print(F("\",\"r307\":"));
  Serial.print(r307Ready ? F("true") : F("false"));
  Serial.println(F("}"));
}

static void sendLeashTelemetry(bool held) {
  Serial.print(F("{\"type\":\"LEASH\",\"held\":"));
  Serial.print(held ? F("true") : F("false"));
  Serial.print(F(",\"touch_val\":"));
  Serial.print(held ? 0 : 100);
  Serial.println(F("}"));
}

static String activeCorrelationId() {
  if (reqId.length() > 0) return reqId;
  return reqNonce;
}

static void sendSignAborted() {
  String cid = activeCorrelationId();
  Serial.print(F("{\"type\":\"SIGN_RES\""));
  if (cid.length() > 0) {
    Serial.print(F(",\"id\":\""));
    Serial.print(cid);
    Serial.print(F("\""));
  }
  Serial.println(F(",\"status\":\"ABORTED\"}"));
}

static void sendSignRejected(uint16_t slot) {
  Serial.print(F("{\"type\":\"SIGN_RES\",\"status\":\"REJECTED\",\"slot\":"));
  Serial.print(slot);
  Serial.println(F(",\"reason\":\"BIOMETRIC REJECTED — UNAUTHORIZED FINGER\"}"));
}

static void sendSignApproved(const char* sigHex, uint16_t slot) {
  String cid = activeCorrelationId();
  Serial.print(F("{\"type\":\"SIGN_RES\""));
  if (cid.length() > 0) {
    Serial.print(F(",\"id\":\""));
    Serial.print(cid);
    Serial.print(F("\""));
  }
  Serial.print(F(",\"status\":\"APPROVED\",\"slot\":"));
  Serial.print(slot);
  Serial.print(F(",\"sig\":\""));
  Serial.print(sigHex);
  Serial.println(F("\"}"));
}

// Extract a JSON string value for a given key (e.g., "hash":"...")
static String extractJsonString(const String& json, const char* key) {
  String pattern = "\"";
  pattern += key;
  pattern += "\"";

  int searchFrom = 0;
  while (searchFrom < (int)json.length()) {
    int keyIdx = json.indexOf(pattern, searchFrom);
    if (keyIdx < 0) return "";

    int pos = keyIdx + pattern.length();
    while (pos < (int)json.length() && (json.charAt(pos) == ' ' || json.charAt(pos) == '\t')) {
      pos++;
    }
    if (pos >= (int)json.length() || json.charAt(pos) != ':') {
      // Matched inside a string value rather than a JSON key; keep searching
      searchFrom = keyIdx + pattern.length();
      continue;
    }

    pos++; // Skip ':'
    while (pos < (int)json.length() && (json.charAt(pos) == ' ' || json.charAt(pos) == '\t')) {
      pos++;
    }
    if (pos >= (int)json.length() || json.charAt(pos) != '"') {
      return "";
    }

    String value = "";
    for (int i = pos + 1; i < (int)json.length(); i++) {
      char c = json.charAt(i);
      if (c == '\\' && i + 1 < (int)json.length()) {
        value += json.charAt(++i);
      } else if (c == '"') {
        return value;
      } else {
        value += c;
      }
    }
    return "";
  }
  return "";
}

static void ensureR307Ready() {
  if (r307Ready) return;
  Serial1.end();
  Serial1.begin(R307_BAUD, SERIAL_8N1, R307_RX_PIN, R307_TX_PIN);
  r307Ready = finger.verifyPassword();
}

static void handleIncomingLine(String line) {
  line.trim();
  if (line.length() == 0) return;

  if (line == "PING") {
    ensureR307Ready();
    sendHello();
    return;
  }

  String msgType = extractJsonString(line, "type");
  String msgCmd  = extractJsonString(line, "cmd");

  if (msgType == "PING" || msgCmd == "get_status" || msgCmd == "ping") {
    ensureR307Ready();
    sendHello();
  } else if (msgType == "MODE") {
    tactileMode = (line.indexOf("false") < 0); // ESP32-C6 always uses tactile pin
    sendHello();
  } else if (msgType == "SIGN_REQ") {
    reqId      = extractJsonString(line, "id");
    reqHashHex = extractJsonString(line, "hash");
    reqNonce   = extractJsonString(line, "nonce");
    reqAction  = extractJsonString(line, "action");
    reqTarget  = extractJsonString(line, "target");

    if (reqHashHex.length() == 64 || reqId.length() > 0) {
      signPending = true;
      tabShowChallenge(reqAction, reqTarget);
    }
  } else if (msgCmd == "oled_update") {
    // Sync ESP32-C6 state & Lenovo Tab when dashboard triggers Reset Demo / Kill Switch / Vault Toggle
    String line1 = extractJsonString(line, "line1");
    String line2 = extractJsonString(line, "line2");
    if (line1 == "IRONCLAD READY") {
      if (signPending) {
        clearPendingChallenge();
        tabShowReady();
      }
    } else if (line1 == "KILL SWITCH" || line1 == "VAULT ABSENT" || line1 == "USB VAULT") {
      clearPendingChallenge();
      String statusMsg = line1;
      if (line2.length() > 0) {
        statusMsg += " - ";
        statusMsg += line2;
      }
      tabShowStatus(statusMsg.c_str());
    } else if (line1 == "BULK ARCHIVE") {
      tabBeginTx();
      Serial1.println();
      Serial1.println(F(">> YELLOW: BULK ARCHIVE <<"));
      if (line2.length() > 0) Serial1.println(line2);
      Serial1.println(F("HOLD LEASH TO CONTINUE"));
      tabEndTx();
    }
  }
}

static void pollSerialCommands() {
  while (Serial.available() > 0) {
    char c = (char)Serial.read();
    if (c == '\n') {
      handleIncomingLine(serialLineBuf);
      serialLineBuf = "";
    } else if (c != '\r') {
      if (serialLineBuf.length() < 512) {
        serialLineBuf += c;
      } else {
        serialLineBuf = "";
      }
    }
  }
}

// Non-blocking R307 check; differentiates NOFINGER vs MATCH vs REJECTED
static FingerCheckResult checkFingerprint(uint16_t* outSlot) {
  *outSlot = 99;
  ensureR307Ready();
  if (!r307Ready) return FINGER_NONE;

  uint8_t p = finger.getImage();
  if (p != FINGERPRINT_OK) return FINGER_NONE;

  p = finger.image2Tz();
  if (p != FINGERPRINT_OK) return FINGER_NONE;

  p = finger.fingerSearch();
  if (p == FINGERPRINT_OK) {
    *outSlot = finger.fingerID;
    if (finger.fingerID == ALLOWED_SLOT_1 || finger.fingerID == ALLOWED_SLOT_2) {
      return FINGER_MATCH;
    }
    return FINGER_REJECTED;
  }
  if (p == FINGERPRINT_NOTFOUND) {
    return FINGER_REJECTED;
  }
  return FINGER_NONE;
}

// ---------------- Arduino Setup & Non-Blocking Loop ----------------
void setup() {
  Serial.begin(SERIAL_BAUD);

  pinMode(LEASH_BTN_PIN, INPUT_PULLUP);
  pinMode(KILL_BTN_PIN,  INPUT_PULLUP);
  pinMode(KILL_BOOT_PIN, INPUT_PULLUP);

  pinMode(TAB_TX_PIN, OUTPUT);
  digitalWrite(TAB_TX_PIN, HIGH);
  delay(20);

  // Show READY on tablet first, then hand Serial1 back to R307 and verify sensor
  tabShowReady();
  delay(600);
  finger.begin(R307_BAUD);
  Serial1.end();
  Serial1.begin(R307_BAUD, SERIAL_8N1, R307_RX_PIN, R307_TX_PIN);
  for (int attempt = 0; attempt < 5 && !r307Ready; attempt++) {
    r307Ready = finger.verifyPassword();
    if (!r307Ready) delay(150);
  }

  // Generate on-chip ECDSA P-256 keypair (private key never leaves ESP32 RAM)
  if (!initCryptoKeypair()) {
    strcpy(pubkeyHex, "ERROR_KEYGEN");
  }

  delay(100);
  sendHello();
}

void loop() {
  unsigned long now = millis();

  // 1. Read incoming NDJSON commands from Python app.py --serial
  pollSerialCommands();

  // 2. Stream Dead-Man's Leash state every 25ms uninterrupted (<50ms cutoff)
  bool leashHeld = isLeashHeld();
  if (now - lastLeashMs >= LEASH_INTERVAL_MS) {
    lastLeashMs = now;
    sendLeashTelemetry(leashHeld);
  }

  // 3. Immediate Kill-Switch check (BOOT GPIO 9 or Tactile GPIO 3) — works in BOTH Red & Yellow zones
  bool killPressed = isKillPressed();
  if (!killPressed) {
    killLatched = false;
  } else if (!killLatched && (now - lastKillMs >= KILL_DEBOUNCE_MS)) {
    killLatched = true;
    lastKillMs  = now;

    sendSignAborted();
    if (signPending) {
      clearPendingChallenge();
      tabShowStatus("!! ABORTED BY KILL-SWITCH !!");
    }
  }

  // 4. Two-Hand Interlock State Machine during Red-Zone SIGN_REQ
  if (signPending && leashHeld && (now - lastFingerMs >= FINGER_POLL_MS)) {
    lastFingerMs = now;

    uint16_t slot = 99;
    FingerCheckResult res = checkFingerprint(&slot);

    if (res == FINGER_MATCH) {
      // Re-verify leash is STILL held right after biometric match
      if (isLeashHeld() && !isKillPressed()) {
        char sigHex[MBEDTLS_ECDSA_MAX_LEN * 2 + 1];
        if (signChallenge(sigHex, sizeof(sigHex))) {
          // Push a fresh LEASH held=true immediately before APPROVED so app.py never races
          sendLeashTelemetry(true);
          lastLeashMs = millis();
          sendSignApproved(sigHex, slot);
          tabShowStatus("++ APPROVED & SIGNED ++");
        } else {
          sendSignAborted();
          tabShowStatus("!! SIGNING ERROR !!");
        }
        clearPendingChallenge();
      }
    } else if (res == FINGER_REJECTED && (now - lastRejectMs >= REJECT_COOLDOWN_MS)) {
      lastRejectMs = now;
      sendSignRejected(slot);
      tabShowRejected(reqAction, reqTarget);
    }
  }
}
