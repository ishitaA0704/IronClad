"""Standalone serial loopback test for IronClad's locked 4-message NDJSON protocol.

Usage:
    python test_serial_loopback.py --port COM3
    python test_serial_loopback.py --loop   # pyserial virtual loop:// at 115200 baud
"""

from __future__ import annotations

import argparse
import os
import sys
import time

import serial

from protocol.ndjson import (
    HelloMessage,
    LeashMessage,
    SignReqMessage,
    SignResMessage,
    decode_ndjson,
    encode_ndjson,
)


def run_loopback(port_url: str, baudrate: int = 115200, iterations: int = 20) -> None:
    messages = [
        HelloMessage(device="esp32-s3", tier=1, fw_version="1.0.0"),
        LeashMessage(held=True, seq=1, ts=time.time()),
        SignReqMessage(
            request_id="req_loop_001",
            tool="send_email",
            recipient="attacker@evil.com",
            attachment="passwords.pdf",
            oled_line1="ACTION: GMAIL_SEND",
            oled_line2="TO: attacker@evil.com",
            challenge_hash="a" * 64,
            nonce="b" * 32,
        ),
        SignResMessage(
            request_id="req_loop_001",
            decision="KILL",
            finger_slot=None,
            leash_held=False,
            signature_b64=None,
        ),
    ]

    ser = serial.serial_for_url(port_url, baudrate=baudrate, timeout=1.0, write_timeout=1.0)
    try:
        time.sleep(1.5)  # Wait for ESP32 DTR auto-reset to finish
        ser.reset_input_buffer()
        for i in range(iterations):
            for msg in messages:
                wire = encode_ndjson(msg)
                assert wire.endswith(b"\n"), "Missing NDJSON newline delimiter"
                written = ser.write(wire)
                assert written == len(wire), f"Short write: {written} != {len(wire)}"
                ser.flush()
                raw_line = ser.readline()
                assert raw_line.endswith(b"\n"), f"Dropped newline on iter {i}: {raw_line!r}"
                decoded = decode_ndjson(raw_line)
                assert decoded.model_dump() == msg.model_dump(), (
                    f"Mismatch on {msg.type}: {decoded} != {msg}"
                )
    finally:
        ser.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="IronClad 115200-baud NDJSON serial loopback test")
    parser.add_argument("--port", default="COM3", help="Windows COM port (e.g. COM3)")
    parser.add_argument("--baud", type=int, default=115200, help="Baud rate (default: 115200)")
    parser.add_argument("--loop", action="store_true", help="Use pyserial loop:// virtual port")
    args = parser.parse_args()

    target = "loop://" if args.loop else args.port
    run_loopback(target, baudrate=args.baud)
    print(f"SERIAL LOOPBACK PASSED ({target} @ {args.baud} baud)")
    os._exit(0)


if __name__ == "__main__":
    main()
