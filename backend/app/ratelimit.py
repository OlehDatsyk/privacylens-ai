"""Small in-process sliding-window rate limiter.

State lives in process memory, so limits are per instance. That is adequate for the single-instance
Render deployment; a multi-instance deployment should move this to Redis (see SECURITY.md).
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request, status

from app.config import get_settings


class RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._last_sweep = time.monotonic()

    def hit(self, key: str, limit: int, window_seconds: float) -> float | None:
        """Record a hit. Returns seconds to wait when the limit is exceeded, else None."""
        now = time.monotonic()
        with self._lock:
            if now - self._last_sweep > 300:
                self._sweep(now)
            bucket = self._hits[key]
            while bucket and bucket[0] <= now - window_seconds:
                bucket.popleft()
            if len(bucket) >= limit:
                return max(0.0, bucket[0] + window_seconds - now)
            bucket.append(now)
            return None

    def _sweep(self, now: float) -> None:
        stale = [k for k, v in self._hits.items() if not v or v[-1] < now - 3600]
        for key in stale:
            del self._hits[key]
        self._last_sweep = now

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()


def client_ip(request: Request) -> str:
    # uvicorn --proxy-headers (with FORWARDED_ALLOW_IPS) already rewrites request.client from
    # X-Forwarded-For for trusted proxies; we never parse the header ourselves, so it cannot be spoofed.
    return request.client.host if request.client else "unknown"


def enforce(
    request: Request, bucket: str, limit: int, window_seconds: float, subject: str | None = None
) -> None:
    if not get_settings().rate_limit_enabled:
        return
    key = f"{bucket}:{subject or client_ip(request)}"
    retry_after = limiter.hit(key, limit, window_seconds)
    if retry_after is not None:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests. Please slow down and try again shortly.",
            headers={"Retry-After": str(int(retry_after) + 1)},
        )
