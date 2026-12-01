/*
 * IronClad - Step 1: R307 Optical Fingerprint Sensor & Slot 1 Verification
 * Hardware:
 *   - ESP32 DevKit V1 (ESP32-WROOM-32)
 *   - R307 VCC (5V) -> Breadboard 5V (ESP32 VIN) rail  [MUST be 5V, not 3.3V]
 *   - R307 GND      -> Breadboard GND rail
 *   - R307 TX (TXD) -> ESP32 GPIO 16 (RX2)
 *   - R307 RX (RXD) -> ESP32 GPIO 17 (TX2)
 */

#include <Adafruit_Fingerprint.h>

#define R307_RX_PIN 16  // ESP32 RX2 <- R307 TXD
#define R307_TX_PIN 17  // ESP32 TX2 -> R307 RXD
#define R307_BAUD   57600

Adafruit_Fingerprint finger = Adafruit_Fingerprint(&Serial2);

unsigned long lastPollMs = 0;
const unsigned long POLL_INTERVAL_MS = 100;

void setup() {
  Serial.begin(115200);
  while (!Serial) { delay(10); }
  delay(500);

  Serial.println();
  Serial.println(F("========================================="));
  Serial.println(F("  IRONCLAD - STEP 1: R307 PRE-CHECK      "));
  Serial.println(F("========================================="));

  Serial2.begin(R307_BAUD, SERIAL_8N1, R307_RX_PIN, R307_TX_PIN);
  finger.begin(R307_BAUD);
  delay(100);

  if (finger.verifyPassword()) {
    Serial.println(F("[OK] R307 sensor detected & password verified!"));
  } else {
    Serial.println(F("[FAIL] Could not find R307 sensor."));
    Serial.println(F("  Check:"));
    Serial.println(F("   1. R307 VCC is on 5V (VIN), NOT 3.3V."));
    Serial.println(F("   2. Common GND between ESP32 and R307."));
    Serial.println(F("   3. R307 TX -> GPIO 16, R307 RX -> GPIO 17."));
    while (1) { delay(1000); }
  }

  finger.getTemplateCount();
  Serial.print(F("[INFO] Stored templates on R307: "));
  Serial.println(finger.templateCount);

  uint8_t loadRes = finger.loadModel(1);
  if (loadRes == FINGERPRINT_OK) {
    Serial.println(F("[OK] Slot 1 template is present!"));
  } else {
    Serial.print(F("[WARN] Slot 1 check returned code: 0x"));
    Serial.println(loadRes, HEX);
    Serial.println(F("  If Slot 1 is empty, enroll a finger into ID #1 first."));
  }

  Serial.println(F("\nPlace your enrolled finger on the R307 to test live matching..."));
}

void loop() {
  unsigned long now = millis();
  if (now - lastPollMs < POLL_INTERVAL_MS) {
    return;
  }
  lastPollMs = now;

  uint8_t p = finger.getImage();
  if (p == FINGERPRINT_NOFINGER) {
    return;
  }
  if (p != FINGERPRINT_OK) {
    Serial.print(F("[ERR] getImage failed: 0x"));
    Serial.println(p, HEX);
    return;
  }

  p = finger.image2Tz();
  if (p != FINGERPRINT_OK) {
    Serial.print(F("[ERR] image2Tz failed: 0x"));
    Serial.println(p, HEX);
    return;
  }

  p = finger.fingerSearch();
  if (p == FINGERPRINT_OK) {
    Serial.print(F("[MATCH] Found ID #"));
    Serial.print(finger.fingerID);
    Serial.print(F(" | Confidence: "));
    Serial.println(finger.confidence);

    if (finger.fingerID == 1) {
      Serial.println(F("  >>> SLOT 1 VERIFIED! Ready for Step 2. <<<"));
    } else {
      Serial.println(F("  >>> Matched a different slot (not Slot 1). <<<"));
    }
    delay(600); // Brief debounce in test sketch only so serial output stays readable
  } else if (p == FINGERPRINT_NOTFOUND) {
    Serial.println(F("[NO MATCH] Finger read, but did not match any stored template."));
    delay(400);
  }
}
