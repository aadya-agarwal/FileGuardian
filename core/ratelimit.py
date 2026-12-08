"""
FileGuardian – tiny in-memory sliding-window rate limiter.

Used for the public demo's "simulate an attack" buttons. Two limits apply:
a per-client limit (so one visitor cannot hog the demo) and a global limit
(so the server stays healthy even if many clients, or spoofed ones, click at once).
"""
import time
import threading
from collections import deque
from typing import Dict, Tuple

from flask import request

import config


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_secs: float, max_keys: int = 10_000):
        self.limit = limit
        self.window = window_secs
        self.max_keys = max_keys
        self._hits: Dict[str, deque] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> Tuple[bool, float]:
        """Record an attempt. Returns (allowed, seconds_until_next_allowed)."""
        now = time.monotonic()
        with self._lock:
            dq = self._hits.get(key)
            if dq is None:
                if len(self._hits) >= self.max_keys:      # bound memory: forget idle clients
                    self._evict(now)
                dq = self._hits[key] = deque()
            while dq and dq[0] <= now - self.window:
                dq.popleft()
            if len(dq) >= self.limit:
                return False, round(dq[0] + self.window - now, 1)
            dq.append(now)
            return True, 0.0

    def _evict(self, now: float) -> None:
        for k in list(self._hits):
            dq = self._hits[k]
            while dq and dq[0] <= now - self.window:
                dq.popleft()
            if not dq:
                del self._hits[k]

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


def client_id() -> str:
    """
    Identify the visitor. Behind exactly one trusted proxy (Render), the right-most
    X-Forwarded-For entry is the address the proxy itself saw, which a client cannot
    forge; left-most entries are client-supplied. Locally we use the socket address.
    """
    if config.DEMO_MODE:
        fwd = request.headers.get("X-Forwarded-For", "")
        if fwd:
            return fwd.split(",")[-1].strip()
    return request.remote_addr or "unknown"
