"""Locked 4-message NDJSON schema shared identically by USB Serial and WebSocket."""

from __future__ import annotations

import json
import time
from typing import Annotated, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter


class _StrictMessage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=False)


class HelloMessage(_StrictMessage):
    type: Literal["HELLO"] = "HELLO"
    device: str = "esp32"
    tier: Literal[1, 2, 3] = 1
    fw_version: str = "1.0.0"
    pubkey_b64: Optional[str] = None


class LeashMessage(_StrictMessage):
    type: Literal["LEASH"] = "LEASH"
    held: bool
    seq: int = 0
    ts: float = Field(default_factory=time.time)


class SignReqMessage(_StrictMessage):
    type: Literal["SIGN_REQ"] = "SIGN_REQ"
    request_id: str
    tool: str
    recipient: str = ""
    attachment: str = ""
    oled_line1: str
    oled_line2: str
    challenge_hash: str
    nonce: str


class SignResMessage(_StrictMessage):
    type: Literal["SIGN_RES"] = "SIGN_RES"
    request_id: str
    decision: Literal["APPROVE", "KILL", "REJECT"]
    finger_slot: Optional[int] = None
    leash_held: bool = False
    signature_b64: Optional[str] = None
    sig_format: Literal["der", "raw_rs"] = "der"


NDJSONMessage = Annotated[
    Union[HelloMessage, LeashMessage, SignReqMessage, SignResMessage],
    Field(discriminator="type"),
]
_ADAPTER = TypeAdapter(NDJSONMessage)


def validate_ndjson_dict(data: dict) -> NDJSONMessage:
    """Validate a decoded dict against the locked 4-message NDJSON schema."""
    return _ADAPTER.validate_python(data)


def encode_ndjson(msg: NDJSONMessage | dict) -> bytes:
    """Serialize any locked NDJSON message to compact UTF-8 + newline bytes."""
    validated = msg if isinstance(msg, _StrictMessage) else validate_ndjson_dict(msg)
    return (validated.model_dump_json() + "\n").encode("utf-8")


def decode_ndjson(raw: bytes | str) -> NDJSONMessage:
    """Decode and validate a single NDJSON line from USB Serial or WebSocket."""
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    line = text.strip()
    if not line:
        raise ValueError("Empty NDJSON frame")
    data = json.loads(line)
    if not isinstance(data, dict):
        raise ValueError("NDJSON frame must be a JSON object")
    return validate_ndjson_dict(data)
