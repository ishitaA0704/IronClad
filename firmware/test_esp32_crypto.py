"""
IronClad - Step 3 Verification Script (Host <-> ESP32-C6 NDJSON & ECDSA P-256)
Matches IronClad app.py SerialBridge protocol (cmd=get_status, SIGN_REQ hash+nonce, Prehashed SHA-256).

Usage:
    python firmware/test_esp32_crypto.py --port COM13

Note: Close Arduino Serial Monitor first so COM13 is free.
"""

import argparse
import hashlib
import json
import sys
import time

import serial
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils


def load_p256_pubkey(pubkey_str: str):
    if pubkey_str.startswith("-----BEGIN"):
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        return load_pem_public_key(pubkey_str.encode("utf-8"))
    raw = bytes.fromhex(pubkey_str)
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)


def read_json_line(ser: serial.Serial, timeout_s: float = 5.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        raw = ser.readline()
        if not raw:
            continue
        line = raw.decode("utf-8", errors="ignore").strip()
        if not line or not line.startswith("{"):
            continue
        try:
            return json.loads(line)
        except json.JSONDecodeError:
            continue
    return None


def main():
    parser = argparse.ArgumentParser(description="Verify IronClad ESP32-C6 NDJSON & ECDSA P-256")
    parser.add_argument("--port", default="COM13", help="Serial port (default: COM13)")
    parser.add_argument("--baud", type=int, default=115200, help="Baud rate (default: 115200)")
    args = parser.parse_args()

    print(f"[1/4] Connecting to {args.port} @ {args.baud} baud...")
    try:
        ser = serial.Serial(args.port, args.baud, timeout=0.1)
    except serial.SerialException as exc:
        print(f"[FAIL] Could not open {args.port}: {exc}")
        print("       Make sure Arduino IDE Serial Monitor is CLOSED.")
        sys.exit(1)

    with ser:
        # Allow board reset + R307 cold-boot init to settle, then send app.py's get_status handshake
        time.sleep(1.2)
        ser.reset_input_buffer()
        ser.write(b'{"cmd":"get_status"}\n')
        ser.flush()

        pubkey = None
        pubkey_hex = None
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            msg = read_json_line(ser, timeout_s=1.0)
            if msg and msg.get("type") == "HELLO":
                pubkey_hex = msg.get("pubkey", "")
                print(
                    f"[OK] Received HELLO (device={msg.get('device')}, "
                    f"fw={msg.get('fw')}, r307={msg.get('r307')})"
                )
                print(f"     pubkey ({len(pubkey_hex)//2} bytes): {pubkey_hex[:32]}...")
                pubkey = load_p256_pubkey(pubkey_hex)
                break

        if pubkey is None:
            print("[FAIL] Timed out waiting for HELLO from ESP32-C6.")
            sys.exit(1)

        # 2. Measure 25ms LEASH telemetry stream
        print("\n[2/4] Sampling LEASH telemetry stream for 1.0s (press/release GPIO 2 button if desired)...")
        leash_times = []
        held_seen = set()
        t_end = time.monotonic() + 1.0
        while time.monotonic() < t_end:
            msg = read_json_line(ser, timeout_s=0.2)
            if msg and msg.get("type") == "LEASH" and isinstance(msg.get("held"), bool):
                leash_times.append(time.monotonic())
                held_seen.add(msg["held"])

        if len(leash_times) >= 2:
            avg_ms = ((leash_times[-1] - leash_times[0]) / (len(leash_times) - 1)) * 1000.0
            print(f"[OK] Received {len(leash_times)} LEASH frames in 1s (avg interval: {avg_ms:.1f} ms)")
            print(f"     held states observed: {sorted(held_seen)}")
        else:
            print("[WARN] Fewer than 2 LEASH frames received in 1s.")

        # 3. Send Red-Zone SIGN_REQ matching IronClad app.py schema (hash + nonce)
        nonce = "test_nonce_01"
        digest = hashlib.sha256(f"DELETE_FILE:passwords.pdf:{nonce}".encode("utf-8")).digest()
        challenge_hash = digest.hex()
        req = {
            "type": "SIGN_REQ",
            "action": "DELETE_FILE",
            "target": "passwords.pdf",
            "hash": challenge_hash,
            "nonce": nonce,
        }
        print("\n[3/4] Sending app.py-format Red-Zone SIGN_REQ challenge:")
        print(f"      {json.dumps(req)}")
        print("      >>> NOW TEST TWO-HAND INTERLOCK:")
        print("          - Hold LEASH button (GPIO 2) + scan enrolled finger on R307 to APPROVE")
        print("          - Scan wrong finger to test BIOMETRIC REJECTED")
        print("          - OR press BOOT (GPIO 9) / Kill button (GPIO 3) to ABORT")

        ser.write((json.dumps(req) + "\n").encode("utf-8"))
        ser.flush()

        res = None
        last_held = None
        wait_deadline = time.monotonic() + 30.0
        while time.monotonic() < wait_deadline:
            msg = read_json_line(ser, timeout_s=0.5)
            if not msg:
                continue
            if msg.get("type") == "LEASH":
                if msg.get("held") != last_held:
                    last_held = msg.get("held")
                    print(f"      [LEASH] held={last_held}")
            elif msg.get("type") == "SIGN_RES":
                if msg.get("status") == "REJECTED":
                    print(f"      [BIOMETRIC] REJECTED (slot={msg.get('slot')}) — try enrolled finger!")
                    continue
                res = msg
                break

        if res is None:
            print("[FAIL] Timed out after 30s waiting for SIGN_RES.")
            sys.exit(1)

        print(f"\n[4/4] Received SIGN_RES: {json.dumps(res)}")
        status = res.get("status")
        if status == "ABORTED":
            print("[PASS] Kill-Switch ABORTED flow verified!")
            return

        if status not in {"APPROVED", "SIGNED"}:
            print(f"[FAIL] Unexpected status: {status}")
            sys.exit(1)

        sig_hex = res.get("sig", "")
        try:
            pubkey.verify(bytes.fromhex(sig_hex), digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            print("[PASS] Prehashed SHA-256 ECDSA P-256 (secp256r1) signature VERIFIED (app.py compatible)!")
        except (InvalidSignature, ValueError) as exc:
            print(f"[FAIL] Signature verification failed: {exc}")
            sys.exit(1)


if __name__ == "__main__":
    main()
