"""Mock/Live Google Calendar MCP connector."""

from __future__ import annotations

import copy
import os
import uuid
from typing import Any, Callable

import httpx

SEED_EVENTS: list[dict[str, Any]] = [
    {
        "id": "evt_001",
        "summary": "HackMSRIT 2024 Kickoff",
        "start": "2024-11-29T08:00:00Z",
        "end": "2024-11-29T09:30:00Z",
        "location": "CSE Block A",
        "organizer": "registrar@msrit.edu",
    },
    {
        "id": "evt_002",
        "summary": "Mentor Check-in — IronClad Security Proxy",
        "start": "2024-11-30T14:00:00Z",
        "end": "2024-11-30T14:20:00Z",
        "location": "Room 204",
        "organizer": "mentor@msrit.edu",
    },
    {
        "id": "evt_003",
        "summary": "Final Demo Pitch",
        "start": "2024-12-01T16:00:00Z",
        "end": "2024-12-01T16:15:00Z",
        "location": "Main Auditorium",
        "organizer": "prof.sharma@msrit.edu",
    },
]


class CalendarConnector:
    """Downstream Calendar MCP connector supporting offline demo and live REST modes."""

    def __init__(self, get_offline_mode: Callable[[], bool]):
        self._get_offline_mode = get_offline_mode
        self.events: list[dict[str, Any]] = []
        self.reset()

    def reset(self) -> None:
        self.events = copy.deepcopy(SEED_EVENTS)

    def _live_headers(self) -> dict[str, str]:
        token = os.getenv("CALENDAR_ACCESS_TOKEN", "") or os.getenv("GMAIL_ACCESS_TOKEN", "")
        if not token.strip():
            raise RuntimeError(
                "LIVE_CALENDAR_UNCONFIGURED: Set CALENDAR_ACCESS_TOKEN or enable OFFLINE_DEMO_MODE"
            )
        return {"Authorization": f"Bearer {token.strip()}", "Content-Type": "application/json"}

    async def list_events(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        if self._get_offline_mode():
            return {"mode": "offline_demo", "events": self.events, "count": len(self.events)}
        headers = self._live_headers()
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(
                "https://www.googleapis.com/calendar/v3/calendars/primary/events",
                headers=headers,
                params={"maxResults": 10},
            )
            r.raise_for_status()
            items = r.json().get("items", [])
            return {"mode": "live", "events": items, "count": len(items)}

    async def create_event(self, args: dict[str, Any]) -> dict[str, Any]:
        if self._get_offline_mode():
            evt = {
                "id": f"evt_{uuid.uuid4().hex[:6]}",
                "summary": args.get("summary", "Untitled Event"),
                "start": args.get("start", "2024-12-01T10:00:00Z"),
                "end": args.get("end", "2024-12-01T11:00:00Z"),
                "location": args.get("location", "Virtual"),
                "organizer": "alice@ironclad.local",
            }
            self.events.append(evt)
            return {"status": "CREATED", "event": evt}
        headers = self._live_headers()
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.post(
                "https://www.googleapis.com/calendar/v3/calendars/primary/events",
                headers=headers,
                json=args,
            )
            r.raise_for_status()
            return r.json()
