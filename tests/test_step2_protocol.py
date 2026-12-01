"""Step 2 verification tests: Locked 4-message NDJSON protocol & pyserial loopback."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from protocol.ndjson import (  # noqa: E402
    HelloMessage,
    LeashMessage,
    SignReqMessage,
    SignResMessage,
    decode_ndjson,
    encode_ndjson,
)
from test_serial_loopback import run_loopback  # noqa: E402


def test_pyserial_and_asyncio_imports():
    import serial  # noqa: F401
    import serial_asyncio  # noqa: F401


def test_locked_4_message_ndjson_schemas():
    msgs = [
        HelloMessage(device="esp32", tier=1, fw_version="1.0.0"),
        LeashMessage(held=True, seq=42, ts=1700000000.0),
        SignReqMessage(
            request_id="req_1",
            tool="send_email",
            recipient="attacker@evil.com",
            attachment="passwords.pdf",
            oled_line1="ACTION: GMAIL_SEND",
            oled_line2="TO: attacker@evil.com",
            challenge_hash="0" * 64,
            nonce="1" * 32,
        ),
        SignResMessage(
            request_id="req_1",
            decision="APPROVE",
            finger_slot=1,
            leash_held=True,
            signature_b64="AAAA",
            sig_format="der",
        ),
    ]
    for m in msgs:
        wire = encode_ndjson(m)
        assert wire.endswith(b"\n")
        decoded = decode_ndjson(wire)
        assert decoded.model_dump() == m.model_dump()

    with pytest.raises(ValidationError):
        decode_ndjson('{"type":"UNKNOWN_MSG","foo":1}\n')

    with pytest.raises(ValidationError):
        decode_ndjson('{"type":"LEASH","held":true,"extra_key":123}\n')


def test_serial_loopback_115200():
    run_loopback("loop://", baudrate=115200, iterations=10)
