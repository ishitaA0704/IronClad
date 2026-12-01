"""<50 ms Dead-Man's Leash watchdog timer for Yellow-zone bulk operations."""

from __future__ import annotations

import asyncio
import time
from typing import Awaitable, Callable, Optional


class LeashWatchdog:
    """Fires abort_event in <50 ms if LEASH packets stop arriving or report held=False."""

    def __init__(
        self,
        timeout_ms: float = 40.0,
        on_abort: Optional[Callable[[str], Awaitable[None] | None]] = None,
    ):
        if timeout_ms >= 50.0:
            raise ValueError("Watchdog timeout_ms must be < 50 ms")
        self.timeout_s: float = timeout_ms / 1000.0
        self._on_abort = on_abort
        self._abort_event: Optional[asyncio.Event] = None
        self._last_beat: float = 0.0
        self._task: Optional[asyncio.Task] = None
        self._active: bool = False
        self.abort_reason: Optional[str] = None

    @property
    def active(self) -> bool:
        return self._active

    def start(self, abort_event: asyncio.Event) -> None:
        self.stop()
        self._abort_event = abort_event
        self._abort_event.clear()
        self.abort_reason = None
        self._last_beat = time.monotonic()
        self._active = True
        self._task = asyncio.create_task(self._watch_loop())

    def feed(self, held: bool) -> None:
        if not self._active:
            return
        if not held:
            self._trigger_abort("LEASH_RELEASED")
            return
        self._last_beat = time.monotonic()

    def _trigger_abort(self, reason: str) -> None:
        if not self._active:
            return
        self._active = False
        self.abort_reason = reason
        if self._abort_event is not None:
            self._abort_event.set()
        if self._on_abort is not None:
            res = self._on_abort(reason)
            if asyncio.iscoroutine(res):
                try:
                    asyncio.get_running_loop().create_task(res)
                except RuntimeError:
                    pass

    async def _watch_loop(self) -> None:
        try:
            while self._active:
                elapsed = time.monotonic() - self._last_beat
                remaining = self.timeout_s - elapsed
                if remaining <= 0:
                    self._trigger_abort("LEASH_HEARTBEAT_TIMEOUT")
                    return
                await asyncio.sleep(min(remaining, 0.005))
        except asyncio.CancelledError:
            return

    def stop(self) -> None:
        self._active = False
        if self._task is not None and not self._task.done():
            self._task.cancel()
        self._task = None
