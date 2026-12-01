"""Unified Hardware Abstraction Layer (HAL) for USB Serial and WebSocket transports."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
from abc import ABC, abstractmethod
from typing import Any, Awaitable, Callable, Optional

from protocol.ndjson import (
    HelloMessage,
    LeashMessage,
    NDJSONMessage,
    SignReqMessage,
    SignResMessage,
    decode_ndjson,
    encode_ndjson,
)

log = logging.getLogger("ironclad.transport.hal")


def parse_serial_arg(argv: Optional[list[str]] = None) -> tuple[bool, Optional[str]]:
    """Parse `--serial <COM_PORT>` or `--serial=<COM_PORT>` from CLI argv / env."""
    import sys

    args = sys.argv[1:] if argv is None else argv
    for i, tok in enumerate(args):
        if tok.startswith("--serial="):
            port = tok.split("=", 1)[1].strip()
            return True, port or None
        if tok == "--serial":
            next_tok = args[i + 1] if i + 1 < len(args) else ""
            if next_tok and not next_tok.startswith("-"):
                return True, next_tok.strip()
            return True, os.getenv("IRONCLAD_SERIAL_PORT") or None
    if os.getenv("IRONCLAD_SERIAL") == "1":
        return True, os.getenv("IRONCLAD_SERIAL_PORT") or None
    return False, None


class HardwareTransport(ABC):
    """Transport-agnostic interface routing HELLO, LEASH, SIGN_REQ, and SIGN_RES."""

    def __init__(
        self,
        on_message: Optional[Callable[[NDJSONMessage], Awaitable[None]]] = None,
    ):
        self.on_message = on_message

    @abstractmethod
    async def send(self, msg: NDJSONMessage) -> bool:
        """Send a locked NDJSON message over the active transport."""

    async def dispatch_incoming(self, msg: NDJSONMessage) -> None:
        if self.on_message is not None:
            await self.on_message(msg)


class WebSocketTransport(HardwareTransport):
    """WebSocket simulator transport used when `--serial` is omitted."""

    def __init__(
        self,
        broadcast_fn: Callable[[dict[str, Any]], Awaitable[None]],
        on_message: Optional[Callable[[NDJSONMessage], Awaitable[None]]] = None,
    ):
        super().__init__(on_message=on_message)
        self._broadcast = broadcast_fn
        self.sent_messages: list[dict[str, Any]] = []

    async def send(self, msg: NDJSONMessage) -> bool:
        payload = json.loads(encode_ndjson(msg).decode("utf-8"))
        self.sent_messages.append(payload)
        await self._broadcast({"type": "ndjson", "ndjson": payload})
        return True


class SerialTransport(HardwareTransport):
    """USB Serial transport (`115200` baud) used when `--serial <COM_PORT>` is passed."""

    def __init__(
        self,
        port: Optional[str] = None,
        baudrate: int = 115200,
        on_message: Optional[Callable[[NDJSONMessage], Awaitable[None]]] = None,
        on_disconnect: Optional[Callable[[str], Awaitable[None]]] = None,
    ):
        super().__init__(on_message=on_message)
        self.configured_port = port
        self.baudrate = baudrate
        self.on_disconnect = on_disconnect
        self.ser: Any = None
        self.active_port: Optional[str] = None
        self._write_lock = threading.Lock()
        self.sent_messages: list[dict[str, Any]] = []

    @staticmethod
    def find_port_sync(preferred: Optional[str] = None) -> Optional[str]:
        if preferred:
            return preferred
        override = os.getenv("IRONCLAD_SERIAL_PORT")
        if override:
            return override
        try:
            from serial.tools import list_ports

            for port in list_ports.comports():
                label = f"{port.device} {port.description} {port.manufacturer}".lower()
                if any(
                    tok in label
                    for tok in (
                        "esp32",
                        "cp210",
                        "ch340",
                        "usb serial",
                        "uart",
                        "silicon labs",
                        "espressif",
                        "ftdi",
                        "jtag",
                    )
                ):
                    return port.device
        except Exception as exc:
            log.warning("Serial port scan unavailable: %s", exc)
        return None

    def open_sync(self, port: str) -> Any:
        import serial

        self.ser = serial.serial_for_url(
            port, baudrate=self.baudrate, timeout=0.02, write_timeout=0.25
        )
        self.active_port = port
        return self.ser

    def close_sync(self) -> None:
        ser = self.ser
        self.ser = None
        self.active_port = None
        if ser is not None:
            try:
                ser.close()
            except Exception:
                pass

    def _write_sync(self, raw: bytes) -> Optional[str]:
        with self._write_lock:
            if not self.ser:
                return "Serial port not open"
            try:
                self.ser.write(raw)
                self.ser.flush()
                return None
            except Exception as exc:
                self.close_sync()
                return str(exc)

    async def send(self, msg: NDJSONMessage) -> bool:
        raw = encode_ndjson(msg)
        self.sent_messages.append(json.loads(raw.decode("utf-8")))
        if not self.ser:
            return False
        err = await asyncio.to_thread(self._write_sync, raw)
        if err:
            log.warning("Serial write error: %s", err)
            if self.on_disconnect:
                await self.on_disconnect(err)
            return False
        return True

    async def read_once(self) -> Optional[NDJSONMessage]:
        if not self.ser:
            return None
        raw = await asyncio.to_thread(self.ser.readline)
        if not raw:
            return None
        return decode_ndjson(raw)
