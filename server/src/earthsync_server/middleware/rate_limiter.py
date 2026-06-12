"""Simple in-memory rate limiter -- no external dependencies."""

from __future__ import annotations

import time
from collections import defaultdict

from fastapi import HTTPException, Request


class RateLimiter:
    """Token bucket rate limiter keyed by client IP."""

    def __init__(self, max_requests: int, window_seconds: int):
        self._max = max_requests
        self._window = window_seconds
        self._requests: dict[str, list[float]] = defaultdict(list)

    def check(self, request: Request) -> None:
        """Raise 429 if rate limit exceeded."""
        ip = request.client.host if request.client else "unknown"
        now = time.time()
        # Prune old entries
        pruned = [t for t in self._requests[ip] if now - t < self._window]
        self._requests[ip] = pruned
        if len(pruned) >= self._max:
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        pruned.append(now)

    def sweep(self) -> int:
        """Drop IP keys with no recent requests. Returns the number reclaimed.

        Called periodically so idle IPs (which never return to prune their own
        entry) do not accumulate dict keys for the process lifetime.
        """
        now = time.time()
        stale = [
            ip
            for ip, hits in self._requests.items()
            if not any(now - t < self._window for t in hits)
        ]
        for ip in stale:
            del self._requests[ip]
        return len(stale)


# Pre-configured limiters matching rate_limit.py constants
auth_limiter = RateLimiter(max_requests=20, window_seconds=900)  # 20 per 15 min
ingest_limiter = RateLimiter(max_requests=120, window_seconds=60)  # 120 per min
api_limiter = RateLimiter(max_requests=100, window_seconds=60)  # 100 per min
export_limiter = RateLimiter(max_requests=10, window_seconds=60)  # 10 per min
