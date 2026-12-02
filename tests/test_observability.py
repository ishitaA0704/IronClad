"""Verification tests for the real-time Application Observability Dashboard."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app as ic  # noqa: E402
from observability import ObservabilityStore  # noqa: E402


def test_observability_tracks_real_traffic_errors_latency_and_devices():
    async def _run():
        ic.ELEVENLABS_API_KEY = ""
        ic._write_demo_files()
        ic.init_db()
        ic.SESSION.reset()
        ic.OBSERVABILITY = ObservabilityStore()

        transport = httpx.ASGITransport(app=ic.app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test", timeout=5.0
        ) as client:
            # 0. Starts at zero (no hardcoded/simulated data)
            m0 = (await client.get("/api/metrics")).json()
            assert m0["traffic"]["total_requests"] == 0
            assert m0["errors"]["total_errors"] == 0

            # Judge performs 5 distinct real actions (3 OK, 2 errors)
            r1 = await client.get("/api/session")
            assert r1.status_code == 200

            r2 = await client.post("/mcp/call", json={"tool": "list_emails", "args": {}})
            assert r2.status_code == 200

            r3 = await client.post(
                "/mcp/call", json={"tool": "read_email", "args": {"email_id": "email_001"}}
            )
            assert r3.status_code == 200

            r4 = await client.post("/mcp/call", json={"tool": "nonexistent_tool", "args": {}})
            assert r4.status_code == 400

            r5 = await client.post(
                "/mcp/call", json={"tool": "read_file", "args": {"filename": "../app.py"}}
            )
            assert r5.status_code == 400

            # Dashboard HTML loads and does not inflate tracked traffic
            dash = await client.get("/observability")
            assert dash.status_code == 200
            assert "IRONCLAD OBSERVABILITY" in dash.text

            m1 = (await client.get("/api/metrics")).json()
            assert m1["traffic"]["total_requests"] == 5
            assert m1["traffic"]["requests_per_minute"] == 5
            assert m1["errors"]["total_errors"] == 2
            assert m1["errors"]["error_rate_pct"] == 40.0
            assert m1["latency"]["avg_ms"] > 0.0
            assert m1["latency"]["p95_ms"] >= m1["latency"]["avg_ms"]
            assert m1["active"]["http_clients_60s"] >= 1
            assert m1["active"]["active_users_devices"] >= 1
            assert len(m1["recent_requests"]) == 5

    asyncio.run(_run())
