"""Unified HAL and Dead-Man's Leash watchdog package."""

from .hal import HardwareTransport, SerialTransport, WebSocketTransport, parse_serial_arg
from .watchdog import LeashWatchdog

__all__ = [
    "HardwareTransport",
    "LeashWatchdog",
    "SerialTransport",
    "WebSocketTransport",
    "parse_serial_arg",
]
