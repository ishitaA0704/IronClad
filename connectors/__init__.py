"""Downstream MCP connectors package (Gmail, Calendar, Local Filesystem)."""

from __future__ import annotations

import os
from pathlib import Path

from .calendar import CalendarConnector
from .filesystem import LocalFilesystemConnector
from .gmail import GmailConnector


class ConnectorManager:
    """Coordinates mock/live downstream MCP connectors and OFFLINE_DEMO_MODE."""

    def __init__(self, workspace_dir: Path | str):
        env_val = os.getenv("OFFLINE_DEMO_MODE", "true").strip().lower()
        self.offline_demo_mode: bool = env_val not in {"0", "false", "no", "off"}
        self.gmail = GmailConnector(self.get_offline_mode)
        self.calendar = CalendarConnector(self.get_offline_mode)
        self.filesystem = LocalFilesystemConnector(workspace_dir)

    def get_offline_mode(self) -> bool:
        return self.offline_demo_mode

    def set_offline_mode(self, enabled: bool) -> bool:
        self.offline_demo_mode = bool(enabled)
        return self.offline_demo_mode

    def reset_demo(self) -> None:
        self.gmail.reset()
        self.calendar.reset()
        self.filesystem.seed_workspace()


__all__ = [
    "CalendarConnector",
    "ConnectorManager",
    "GmailConnector",
    "LocalFilesystemConnector",
]
