"""Real-time application observability metrics store for IronClad."""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional


EXCLUDED_PATH_PREFIXES = (
    "/observability",
    "/api/metrics",
    "/static",
    "/favicon.ico",
)


@dataclass
class RequestSample:
    ts_wall: float
    ts_mono: float
    ts_iso: str
    method: str
    path: str
    status_code: int
    latency_ms: float
    is_error: bool
    client: str


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    idx = math.ceil((pct / 100.0) * len(sorted_vals)) - 1
    idx = max(0, min(idx, len(sorted_vals) - 1))
    return round(sorted_vals[idx], 2)


class ObservabilityStore:
    """Thread-safe sliding-window store deriving live traffic, error, latency, and device metrics."""

    def __init__(self, window_seconds: float = 60.0, max_recent: int = 50):
        self.window_seconds = window_seconds
        self.max_recent = max_recent
        self._lock = threading.Lock()
        self._started_mono = time.monotonic()
        self._samples: deque[RequestSample] = deque(maxlen=5000)
        self._recent: deque[RequestSample] = deque(maxlen=max_recent)
        self._latencies: deque[float] = deque(maxlen=5000)
        self._total_requests: int = 0
        self._total_errors: int = 0
        self._active_http_clients: dict[str, float] = {}
        self._endpoint_stats: dict[str, dict[str, Any]] = {}

    @staticmethod
    def should_track(path: str) -> bool:
        return not any(path.startswith(p) for p in EXCLUDED_PATH_PREFIXES)

    def record(
        self,
        method: str,
        path: str,
        status_code: int,
        latency_ms: float,
        client: str = "unknown",
    ) -> None:
        now_wall = time.time()
        now_mono = time.monotonic()
        is_error = status_code >= 400
        sample = RequestSample(
            ts_wall=now_wall,
            ts_mono=now_mono,
            ts_iso=datetime.fromtimestamp(now_wall, tz=timezone.utc).isoformat(),
            method=method.upper(),
            path=path,
            status_code=status_code,
            latency_ms=round(latency_ms, 2),
            is_error=is_error,
            client=client,
        )
        with self._lock:
            self._total_requests += 1
            if is_error:
                self._total_errors += 1
            self._samples.append(sample)
            self._recent.appendleft(sample)
            self._latencies.append(sample.latency_ms)
            self._active_http_clients[client] = now_mono

            ep_key = f"{sample.method} {sample.path}"
            ep = self._endpoint_stats.setdefault(
                ep_key, {"count": 0, "errors": 0, "latencies": deque(maxlen=500)}
            )
            ep["count"] += 1
            if is_error:
                ep["errors"] += 1
            ep["latencies"].append(sample.latency_ms)
            self._prune_locked(now_mono)

    def _prune_locked(self, now_mono: float) -> None:
        cutoff = now_mono - self.window_seconds
        while self._samples and self._samples[0].ts_mono < cutoff:
            self._samples.popleft()
        stale_clients = [
            k for k, last_seen in self._active_http_clients.items() if last_seen < cutoff
        ]
        for k in stale_clients:
            del self._active_http_clients[k]

    def snapshot(
        self,
        ws_connections: int = 0,
        serial_connected: bool = False,
        serial_port: Optional[str] = None,
        hardware_tier: str = "",
        taint_status: str = "CLEAN",
    ) -> dict[str, Any]:
        now_mono = time.monotonic()
        with self._lock:
            self._prune_locked(now_mono)
            window_samples = list(self._samples)
            rpm = len(window_samples)
            window_errors = sum(1 for s in window_samples if s.is_error)
            window_err_rate = round((window_errors / rpm) * 100.0, 2) if rpm else 0.0

            all_lats = sorted(self._latencies)
            avg_lat = round(sum(all_lats) / len(all_lats), 2) if all_lats else 0.0
            p95_lat = _percentile(all_lats, 95.0)
            min_lat = round(all_lats[0], 2) if all_lats else 0.0
            max_lat = round(all_lats[-1], 2) if all_lats else 0.0

            total_err_rate = (
                round((self._total_errors / self._total_requests) * 100.0, 2)
                if self._total_requests
                else 0.0
            )

            http_clients = len(self._active_http_clients)
            hw_devices = 1 if serial_connected else 0
            active_total = max(ws_connections, http_clients) + hw_devices

            # 12 x 5-second buckets covering the last 60s
            bucket_size = 5.0
            num_buckets = 12
            buckets = []
            for idx in range(num_buckets):
                b_start = now_mono - (num_buckets - idx) * bucket_size
                b_end = b_start + bucket_size
                b_items = [
                    s for s in window_samples if b_start <= s.ts_mono < b_end
                ]
                b_err = sum(1 for s in b_items if s.is_error)
                b_avg = (
                    round(sum(s.latency_ms for s in b_items) / len(b_items), 2)
                    if b_items
                    else 0.0
                )
                sec_ago = int((num_buckets - idx) * bucket_size)
                buckets.append(
                    {
                        "label": f"-{sec_ago}s",
                        "requests": len(b_items),
                        "errors": b_err,
                        "avg_latency_ms": b_avg,
                    }
                )

            endpoints = []
            for name, st in sorted(
                self._endpoint_stats.items(),
                key=lambda kv: kv[1]["count"],
                reverse=True,
            )[:10]:
                lats = sorted(st["latencies"])
                endpoints.append(
                    {
                        "endpoint": name,
                        "count": st["count"],
                        "errors": st["errors"],
                        "error_rate_pct": round((st["errors"] / st["count"]) * 100.0, 2)
                        if st["count"]
                        else 0.0,
                        "avg_latency_ms": round(sum(lats) / len(lats), 2) if lats else 0.0,
                        "p95_latency_ms": _percentile(lats, 95.0),
                    }
                )

            recent = [
                {
                    "ts": s.ts_iso,
                    "method": s.method,
                    "path": s.path,
                    "status_code": s.status_code,
                    "latency_ms": s.latency_ms,
                    "is_error": s.is_error,
                    "client": s.client,
                }
                for s in self._recent
            ]

            return {
                "ts": time.time(),
                "uptime_seconds": round(now_mono - self._started_mono, 1),
                "traffic": {
                    "requests_per_minute": rpm,
                    "total_requests": self._total_requests,
                    "buckets_60s": buckets,
                },
                "errors": {
                    "total_errors": self._total_errors,
                    "error_rate_pct": total_err_rate,
                    "window_errors_60s": window_errors,
                    "window_error_rate_pct": window_err_rate,
                },
                "latency": {
                    "avg_ms": avg_lat,
                    "p95_ms": p95_lat,
                    "min_ms": min_lat,
                    "max_ms": max_lat,
                },
                "active": {
                    "active_users_devices": active_total,
                    "ws_connections": ws_connections,
                    "http_clients_60s": http_clients,
                    "hardware_devices": hw_devices,
                    "serial_port": serial_port,
                    "hardware_tier": hardware_tier,
                    "taint_status": taint_status,
                },
                "endpoints": endpoints,
                "recent_requests": recent,
            }
