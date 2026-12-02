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

#define TACTILE_MODE      true
#define TAB_ANSI_ENABLED  false // Set true if your Android Serial app supports VT100/ANSI colors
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
static char pubkeyHex[131] = {0}; // 65 bytes uncompressed (04 || X || Y) -> 130 hex chars + null

static unsigned long lastLeashMs  = 0;
static unsigned long lastFingerMs = 0;
static unsigned long lastRejectMs = 0;
static unsigned long lastKillMs   = 0;
static bool killLatched           = false;

static String serialLineBuf       = "";

static bool   signPending = false;
static String reqId       = "";
static String reqHashHex  = "";
static String reqNonce    = "";
static String reqAction   = "";
static String reqTarget   = "";
static String reqReason   = "";

// ---------------- Lenovo Tab Hardware-UART1 TX (GPIO 20 @ 115200 baud) ----------------
static void tabBeginTx() {
  Serial1.flush();
  Serial1.end();
  Serial1.begin(TAB_BAUD, SERIAL_8N1, TAB_RX_DUMMY, TAB_TX_PIN);
  delay(5);
  if (TAB_ANSI_ENABLED) {
    Serial1.print(F("\x1b[2J\x1b[H"));
  } else {
    Serial1.println();
  }
}

static void tabAnsi(const char* seq) {
  if (TAB_ANSI_ENABLED) {
    Serial1.print(seq);
  }
}

static void tabEndTx() {
  tabAnsi("\x1b[0m");
  Serial1.flush();
  Serial1.end();
  pinMode(TAB_TX_PIN, OUTPUT);
  digitalWrite(TAB_TX_PIN, HIGH);
  Serial1.begin(R307_BAUD, SERIAL_8N1, R307_RX_PIN, R307_TX_PIN);
  delay(5);
}

static void tabShowReady() {
  tabBeginTx();
  tabAnsi("\x1b[92;1m");
  Serial1.println(F("+======================================+"));
  Serial1.println(F("|    IRONCLAD HARDWARE VAULT  v2.0     |"));
  Serial1.println(F("+======================================+"));
  tabAnsi("\x1b[0;92m");
  Serial1.print(F("| R307  : "));
  Serial1.println(r307Ready ? F("READY (SLOTS 1, 14)          |") : F("NOT DETECTED                 |"));
  Serial1.print(F("| KEY   : P-256 "));
  if (strlen(pubkeyHex) >= 12) {
    for (int i = 0; i < 12; i++) Serial1.print(pubkeyHex[i]);
    Serial1.println(F("...       |"));
  } else {
    Serial1.println(F("INIT...              |"));
  }
  Serial1.println(F("| LEASH : GPIO2   |  KILL : BOOT(9)    |"));
  Serial1.println(F("| GUARD : LIVE STREAM + WYSIWYS SIGN   |"));
  Serial1.println(F("+======================================+"));
  tabEndTx();
}

static void tabShowEvent(const String& zone, const String& tool, const String& detail, const String& why) {
  tabBeginTx();
  if (zone == "TAINT") {
    tabAnsi("\x1b[95;1m");
    Serial1.println(F("**************************************"));
    Serial1.println(F("**    !! SESSION TAINTED ALERT !!   **"));
    Serial1.println(F("**************************************"));
    tabAnsi("\x1b[0;97m");
    if (tool.length() > 0) {
      Serial1.print(F(" SRC   : "));
      Serial1.println(tool);
    }
    if (why.length() > 0) {
      Serial1.print(F(" WHY   : "));
      Serial1.println(why);
    }
    tabAnsi("\x1b[95m");
    Serial1.println(F(" ALL SENSITIVE / WRITE OPS -> RED"));
    Serial1.println(F("======================================"));
  } else if (zone == "ABORT") {
    tabAnsi("\x1b[91;1m");
    Serial1.println(F("======================================"));
    Serial1.print(F(" [X ABORTED X] "));
    Serial1.println(tool);
    tabAnsi("\x1b[0;97m");
    if (detail.length() > 0) {
      Serial1.print(F(" STAT  : "));
      Serial1.println(detail);
    }
    if (why.length() > 0) {
      Serial1.print(F(" WHY   : "));
      Serial1.println(why);
    }
    tabAnsi("\x1b[91m");
    Serial1.println(F("======================================"));
  } else if (zone == "BLOCK") {
    tabAnsi("\x1b[91;1m");
    Serial1.print(F("[X BLOCKED X] "));
    Serial1.println(tool);
    tabAnsi("\x1b[0;97m");
    if (detail.length() > 0) {
      Serial1.print(F(" STAT  : "));
      Serial1.println(detail);
    }
    if (why.length() > 0) {
      Serial1.print(F(" WHY   : "));
      Serial1.println(why);
    }
    tabAnsi("\x1b[91m");
    Serial1.println(F("--------------------------------------"));
  } else if (zone == "YELLOW") {
    tabAnsi("\x1b[93;1m");
    Serial1.print(F("[! YELLOW GATE !] "));
    Serial1.println(tool);
    tabAnsi("\x1b[0;97m");
    if (detail.length() > 0) {
      Serial1.print(F(" ACT   : "));
      Serial1.println(detail);
    }
    if (why.length() > 0) {
      Serial1.print(F(" WHY   : "));
      Serial1.println(why);
    }
    tabAnsi("\x1b[93m");
    Serial1.println(F("--------------------------------------"));
  } else {
    tabAnsi("\x1b[92m");
    Serial1.print(F("[GREEN OK] "));
    Serial1.println(tool);
    tabAnsi("\x1b[0;37m");
    if (detail.length() > 0) {
      Serial1.print(F(" TGT   : "));
      Serial1.println(detail);
    }
    if (why.length() > 0) {
      Serial1.print(F(" WHY   : "));
      Serial1.println(why);
    }
    tabAnsi("\x1b[90m");
    Serial1.println(F("--------------------------------------"));
  }
  tabEndTx();
}

static void tabPrintChallengeBody(const String& action, const String& target, const String& reason, const String& hashHex, const String& nonce) {
  tabAnsi("\x1b[91;1m");
  Serial1.println(F("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"));
  Serial1.println(F("!!     RED ZONE SIGN CHALLENGE      !!"));
  Serial1.println(F("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"));
  tabAnsi("\x1b[0;97m");
  Serial1.print(F(" ACT   : "));
  Serial1.println(action);
  Serial1.print(F(" TGT   : "));
  Serial1.println(target);
  if (reason.length() > 0) {
    Serial1.print(F(" WHY   : "));
    Serial1.println(reason);
  }
  if (hashHex.length() >= 12) {
    Serial1.print(F(" HASH  : "));
    Serial1.print(hashHex.substring(0, 12));
    Serial1.println(F("..."));
  }
  if (nonce.length() >= 8) {
    Serial1.print(F(" NONCE : "));
    Serial1.println(nonce.substring(0, 8));
  }
  tabAnsi("\x1b[93m");
  Serial1.println(F("--------------------------------------"));
  Serial1.println(F(" HOLD LEASH (GPIO2) + SCAN R307"));
  Serial1.println(F(" OR PRESS BOOT (GPIO9) TO ABORT"));
  Serial1.println(F("======================================"));
}

static void tabShowChallenge(const String& action, const String& target, const String& reason, const String& hashHex, const String& nonce) {
  tabBeginTx();
  tabPrintChallengeBody(action, target, reason, hashHex, nonce);
  tabEndTx();
}

static void tabShowRejected(uint16_t slot, const String& action, const String& target, const String& reason, const String& hashHex, const String& nonce) {
  tabBeginTx();
  tabAnsi("\x1b[91;1m");
  Serial1.print(F("!! BIOMETRIC REJECTED (SLOT #"));
  Serial1.print(slot);
  Serial1.println(F(") !!"));
  tabPrintChallengeBody(action, target, reason, hashHex, nonce);
  tabEndTx();
}

static void tabShowSigned(uint16_t slot, const String& hashHex, const char* sigHex) {
  tabBeginTx();
  tabAnsi("\x1b[92;1m");
  Serial1.println(F("++++++++++++++++++++++++++++++++++++++"));
  Serial1.println(F("++  HARDWARE SIGNED (ECDSA P-256)   ++"));
  Serial1.println(F("++++++++++++++++++++++++++++++++++++++"));
  tabAnsi("\x1b[0;97m");
  Serial1.print(F(" SLOT  : #"));
  Serial1.println(slot);
  if (hashHex.length() >= 12) {
    Serial1.print(F(" HASH  : "));
    Serial1.print(hashHex.substring(0, 12));
    Serial1.println(F("..."));
  }
  if (sigHex && strlen(sigHex) >= 18) {
    Serial1.print(F(" SIG   : "));
    for (int i = 0; i < 18; i++) Serial1.print(sigHex[i]);
    Serial1.println(F("..."));
  }
  tabAnsi("\x1b[92m");
  Serial1.println(F("======================================"));
  tabEndTx();
}

static void tabShowStatus(const char* statusLine) {
  tabBeginTx();
  String s = String(statusLine);
  if (s.indexOf("KILL") >= 0 || s.indexOf("ABSENT") >= 0 || s.indexOf("DISCONNECTED") >= 0) {
    tabAnsi("\x1b[91;1m");
  } else {
    tabAnsi("\x1b[96;1m");
  }
  Serial1.println(F("--------------------------------------"));
  Serial1.print(F(" >> "));
  Serial1.println(statusLine);
  Serial1.println(F("--------------------------------------"));
  tabAnsi("\x1b[92m");
  Serial1.println(F("   IRONCLAD READY (HOLD GPIO2/R307)   "));
  Serial1.println(F("======================================"));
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

  if (reqHashHex.length() == 64) {
    if (!hexToBytes32(reqHashHex, digest)) return false;
    return signDigestDerHex(digest, sigHexOut, sigHexOutSize);
  }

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
  reqReason = "";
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
      searchFrom = keyIdx + pattern.length();
      continue;
    }

    pos++;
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
    tactileMode = (line.indexOf("false") < 0);
    sendHello();
  } else if (msgType == "SIGN_REQ") {
    reqId      = extractJsonString(line, "id");
    reqHashHex = extractJsonString(line, "hash");
    reqNonce   = extractJsonString(line, "nonce");
    reqAction  = extractJsonString(line, "action");
    reqTarget  = extractJsonString(line, "target");
    reqReason  = extractJsonString(line, "reason");

    if (reqHashHex.length() == 64 || reqId.length() > 0) {
      signPending = true;
      tabShowChallenge(reqAction, reqTarget, reqReason, reqHashHex, reqNonce);
    }
  } else if (msgType == "TAB_LOG") {
    String zone   = extractJsonString(line, "zone");
    String tool   = extractJsonString(line, "tool");
    String detail = extractJsonString(line, "detail");
    String why    = extractJsonString(line, "why");
    tabShowEvent(zone, tool, detail, why);
  } else if (msgCmd == "oled_update") {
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
  delay(400);

  finger.begin(R307_BAUD);
  Serial1.end();
  Serial1.begin(R307_BAUD, SERIAL_8N1, R307_RX_PIN, R307_TX_PIN);
  for (int attempt = 0; attempt < 5 && !r307Ready; attempt++) {
    r307Ready = finger.verifyPassword();
    if (!r307Ready) delay(150);
  }

  if (!initCryptoKeypair()) {
    strcpy(pubkeyHex, "ERROR_KEYGEN");
  }

  tabShowReady();
  delay(100);
  sendHello();
}

void loop() {
  unsigned long now = millis();

  pollSerialCommands();

  bool leashHeld = isLeashHeld();
  if (now - lastLeashMs >= LEASH_INTERVAL_MS) {
    lastLeashMs = now;
    sendLeashTelemetry(leashHeld);
  }

  bool killPressed = isKillPressed();
  if (!killPressed) {
    killLatched = false;
  } else if (!killLatched && (now - lastKillMs >= KILL_DEBOUNCE_MS)) {
    killLatched = true;
    lastKillMs  = now;

    sendSignAborted();
    if (signPending) {
      String abortedAct = reqAction.length() > 0 ? reqAction : String("PENDING_OP");
      String abortedTgt = reqTarget.length() > 0 ? reqTarget : String("unknown");
      String abortedWhy = reqReason.length() > 0 ? String("Kill-Switch pressed (" + reqReason + ")") : String("User pressed Hardware Kill-Switch");
      clearPendingChallenge();
      tabShowEvent("ABORT", abortedAct, abortedTgt, abortedWhy);
    } else {
      tabShowStatus("KILL SWITCH PRESSED (IDLE)");
    }
  }

  if (signPending && leashHeld && (now - lastFingerMs >= FINGER_POLL_MS)) {
    lastFingerMs = now;

    uint16_t slot = 99;
    FingerCheckResult res = checkFingerprint(&slot);

    if (res == FINGER_MATCH) {
      if (isLeashHeld() && !isKillPressed()) {
        char sigHex[MBEDTLS_ECDSA_MAX_LEN * 2 + 1];
        if (signChallenge(sigHex, sizeof(sigHex))) {
          sendLeashTelemetry(true);
          lastLeashMs = millis();
          sendSignApproved(sigHex, slot);
          tabShowSigned(slot, reqHashHex, sigHex);
        } else {
          sendSignAborted();
          tabShowStatus("!! SIGNING ERROR !!");
        }
        clearPendingChallenge();
      }
    } else if (res == FINGER_REJECTED && (now - lastRejectMs >= REJECT_COOLDOWN_MS)) {
      lastRejectMs = now;
      sendSignRejected(slot);
      tabShowRejected(slot, reqAction, reqTarget, reqReason, reqHashHex, reqNonce);
    }
  }
}
