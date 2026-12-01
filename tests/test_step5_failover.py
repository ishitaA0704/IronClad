"""Step 5 verification tests: 3-tier graceful failover & COM port hot-plug resilience."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest
import serial

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app as ic  # noqa: E402


class _FakeSerialPort:
    """Simulates a COM port that raises SerialException on unplug, then recovers."""

    def __init__(self, fail_on_read: bool = False):
        self.fail_on_read = fail_on_read
        self.closed = False
        self.reads = 0

    def readline(self) -> bytes:
        self.reads += 1
        if self.fail_on_read:
            raise serial.SerialException("ClearCommError failed (USB unplugged)")
        if self.reads == 1:
            return b'{"type":"HELLO","device":"esp32","tier":1,"fw_version":"1.0.0"}\n'
        return b""

    def write(self, data: bytes) -> int:
        return len(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True


@pytest.mark.asyncio
async def test_3_tier_failover_and_com_reconnection(monkeypatch):
    ic.SESSION.reset()
    bridge = ic.SerialBridge(enabled=True, port="COM99")

    # 1. Start in Tier 1 on COM99
    port_phase1 = _FakeSerialPort(fail_on_read=False)
    monkeypatch.setattr(ic.SerialTransport, "find_port_sync", staticmethod(lambda pref=None: "COM99"))
    monkeypatch.setattr(serial, "serial_for_url", lambda *a, **kw: port_phase1)

    assert await bridge._connect() is True
    assert ic.SESSION.serial_connected is True
    assert "TIER 1" in ic.SESSION.hardware_tier

    # 2. R307 fingerprint sensor fault -> Tier 2 Tactile Fallback
    await bridge._dispatch({"type": "fingerprint_scan", "slot": -1, "ok": False, "msg": "R307 timeout"})
    assert "TIER 2" in ic.SESSION.hardware_tier

    # 3. Simulate USB SerialException mid-session -> Tier 3 Virtual OLED + Host Passkey
    port_phase1.fail_on_read = True
    ic.SESSION.leash_held = True
    ic.SESSION.leash_abort_event.clear()

    # Run bridge loop briefly so it hits SerialException, falls back to Tier 3, then reconnects
    port_phase2 = _FakeSerialPort(fail_on_read=False)
    open_calls = 0

    def fake_serial_for_url(*a, **kw):
        nonlocal open_calls
        open_calls += 1
        return port_phase2

    monkeypatch.setattr(serial, "serial_for_url", fake_serial_for_url)
    task = asyncio.create_task(bridge.run())
    try:
        # Wait up to 1.5s for disconnect -> Tier 3 -> reconnect -> Tier 1
        for _ in range(30):
            if open_calls >= 1 and ic.SESSION.serial_connected:
                break
            await asyncio.sleep(0.05)
        assert ic.SESSION.serial_connected is True
        assert "TIER 1" in ic.SESSION.hardware_tier
    finally:
        await bridge.close()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
