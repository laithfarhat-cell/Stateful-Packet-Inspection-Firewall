"""Sliding-window port-scan detection with an optional auto-expiring source block.

Counts distinct destination ports per source inside a time window; when the
threshold is crossed a PORT_SCAN_SUSPECTED event is emitted and (optionally) the
source is blocked for a configurable duration. State is clock-injected so tests
are deterministic.
"""
from __future__ import annotations

import time
from collections import deque
from typing import Callable, Deque, Dict, Optional, Tuple


class ScanDetector:
    def __init__(self, clock: Callable[[], float] = time.monotonic,
                 window_seconds: float = 10.0, distinct_ports: int = 20,
                 block_seconds: float = 0.0):
        self.clock = clock
        self.window_seconds = float(window_seconds)
        self.distinct_ports = int(distinct_ports)
        self.block_seconds = float(block_seconds)
        # Per source: (timestamps deque, port -> occurrence count) so the distinct
        # count is len(counts) instead of rebuilding a set on every packet.
        self._seen: Dict[str, Tuple[Deque[Tuple[float, int]], Dict[int, int]]] = {}
        self._blocked: Dict[str, float] = {}
        self._alerted_until: Dict[str, float] = {}

    def is_blocked(self, src: str) -> bool:
        """True while src is inside its block window (expired blocks self-heal)."""
        if self.block_seconds <= 0:
            return False
        expiry = self._blocked.get(src)
        if expiry is None:
            return False
        if self.clock() >= expiry:
            self._blocked.pop(src, None)
            return False
        return True

    def record(self, src: str, port: int) -> Optional[dict]:
        """Record a new-connection attempt to dst port; return an event dict when
        the distinct-port threshold is crossed (deduplicated per window)."""
        now = self.clock()
        cutoff = now - self.window_seconds
        if len(self._seen) > 4096:
            self._seen = {s: (q, c) for s, (q, c) in self._seen.items()
                          if q and q[-1][0] >= cutoff}
        q, counts = self._seen.setdefault(src, (deque(), {}))
        port = int(port)
        q.append((now, port))
        counts[port] = counts.get(port, 0) + 1
        while q and q[0][0] < cutoff:
            _, old_port = q.popleft()
            counts[old_port] -= 1
            if counts[old_port] <= 0:
                del counts[old_port]
        distinct = len(counts)
        if distinct < self.distinct_ports:
            return None
        event = None
        if now >= self._alerted_until.get(src, 0.0):
            self._alerted_until[src] = now + self.window_seconds
            event = {"event": "PORT_SCAN_SUSPECTED", "reason": "PORT_SCAN_SUSPECTED",
                     "src_ip": src, "distinct_ports": distinct,
                     "window_seconds": self.window_seconds,
                     "blocked_seconds": self.block_seconds}
        if self.block_seconds > 0:
            self._blocked[src] = now + self.block_seconds
        return event
