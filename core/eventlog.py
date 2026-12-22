"""Buffered, size-rotating, ECS-formatted, rate-limited JSON event log.

Replaces the open-the-file-on-every-drop writer. Events are buffered in memory
(flushed when the buffer fills or the flush interval elapses), rotated by size
with a bounded number of backups, emitted in Elastic Common Schema field format,
and rate limited so a flood of drops cannot fill the disk (log DoS).
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Callable, Dict, Optional

logger = logging.getLogger(__name__)


def _open_append(path: Path) -> IO[str]:
    """Open (creating if needed) for append; new files get mode 0600 on POSIX.

    The event log records security-relevant drop decisions and must not be
    world-readable by default (G3).  Existing files keep their permissions.
    """
    mode = 0o600 if os.name == "posix" else 0o666
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, mode)
    return os.fdopen(fd, "a", encoding="utf-8")


def ecs_event(event: Dict) -> Dict:
    """Map a flat internal event to Elastic Common Schema fields."""
    kind = event.get("event", "packet_drop")
    reason = event.get("reason")
    is_drop = kind == "packet_drop"
    out: Dict = {
        "@timestamp": event.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        "event": {
            "kind": "alert" if kind == "port_scan" else "event",
            "category": ["intrusion-detection"] if kind == "port_scan" else ["network"],
            "type": ["info"] if kind != "packet_drop" else ["denied"],
            "action": "drop" if is_drop else kind,
            "module": "spi-firewall",
        },
        "observer": {"type": "firewall", "name": "spi-firewall"},
        "message": f"{kind}:{reason}" if reason else kind,
    }
    if reason:
        out["event"]["reason"] = reason
    if event.get("src_ip"):
        src = {"ip": event["src_ip"]}
        if event.get("src_port") is not None:
            src["port"] = event["src_port"]
        out["source"] = src
    if event.get("dst_ip"):
        dst = {"ip": event["dst_ip"]}
        if event.get("dst_port") is not None:
            dst["port"] = event["dst_port"]
        out["destination"] = dst
    if event.get("protocol"):
        proto = str(event["protocol"]).lower()
        out["network"] = {"transport": "icmp" if proto.startswith("icmp") else proto}
    spi = {}
    if event.get("state"):
        spi["state"] = event["state"]
    if event.get("icmp_type") is not None:
        spi["icmp"] = {"type": event.get("icmp_type"), "code": event.get("icmp_code"),
                       "id": event.get("icmp_id")}
    for key in ("suppressed", "distinct_ports", "window_seconds", "blocked_seconds",
                "rules", "error", "audit", "would_verdict"):
        if event.get(key) is not None:
            spi[key.lower()] = event[key]
    if spi:
        out["spi"] = spi
    return out


class EventLog:
    def __init__(self, path, max_bytes: int = 10 * 1024 * 1024, backups: int = 3,
                 rate: float = 200.0, burst: float = 400.0,
                 buffer_size: int = 64, flush_interval: float = 1.0,
                 clock: Callable[[], float] = time.monotonic,
                 metrics=None, sink=None):
        # path=None means memory-only (no file) -- handy for tests and embedding.
        self.path = Path(path) if path is not None else None
        self.max_bytes = int(max_bytes)
        self.backups = max(1, int(backups))
        self.rate = float(rate)
        self.burst = float(burst)
        self.buffer_size = max(1, int(buffer_size))
        self.flush_interval = float(flush_interval)
        self._clock = clock
        self._lock = threading.RLock()
        self._fh: Optional[IO[str]] = None
        self._buffer: list[str] = []
        self._buffered_bytes = 0
        self._buffered_since: Optional[float] = None
        self._size = 0
        self._tokens = float(burst)
        self._last_refill = self._clock()
        self._suppressed = 0
        self.total_written = 0
        self.total_suppressed = 0
        # G6: optional fan-out sink (HTTP) + spi_eventlog_events counters.
        self._metrics = metrics
        self.sink = sink

    # -- rate limiting ----------------------------------------------------
    def _allow(self, now: float) -> bool:
        if self.rate <= 0:
            return True
        self._tokens = min(self.burst, self._tokens + max(0.0, now - self._last_refill) * self.rate)
        self._last_refill = now
        if self._tokens >= 1.0:
            self._tokens -= 1.0
            return True
        return False

    # -- writing ----------------------------------------------------------
    def write(self, event: Dict) -> bool:
        """Append one event. Returns False when it was suppressed by the rate limit."""
        with self._lock:
            now = self._clock()
            if not self._allow(now):
                self._suppressed += 1
                self.total_suppressed += 1
                if self._metrics is not None:
                    self._metrics.inc("spi_eventlog_events", stream="suppressed")
                return False
            if self._suppressed:
                summary = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "event": "log_rate_limited",
                    "reason": "LOG_RATE_LIMITED",
                    "suppressed": self._suppressed,
                }
                self._suppressed = 0
                self._emit(ecs_event(summary))
            self._emit(ecs_event(event))
            return True

    def _emit(self, obj: Dict) -> None:
        # G6 fan-out first: the HTTP sink gets every document that reaches the
        # log, independent of file flushing; failures must never break logging.
        if self.sink is not None:
            try:
                self.sink.offer(obj)
            except Exception:
                logger.exception("HTTP sink offer failed (continuing locally)")
        if self._metrics is not None:
            self._metrics.inc("spi_eventlog_events", stream="written")
        # A3: human-readable JSONL -- non-ASCII stays literal UTF-8 (the
        # file handle is pinned to utf-8); still one valid JSON doc/line.
        line = json.dumps(obj, sort_keys=True, ensure_ascii=False) + "\n"
        self._buffer.append(line)
        self._buffered_bytes += len(line)
        if self._buffered_since is None:
            self._buffered_since = self._clock()
        if len(self._buffer) >= self.buffer_size:
            self.flush()
        elif self._clock() - self._buffered_since >= self.flush_interval:
            self.flush()

    def flush(self) -> None:
        with self._lock:
            if not self._buffer:
                self._buffered_since = None
                return
            if self.path is None:
                self.total_written += len(self._buffer)
                self._buffer.clear()
                self._buffered_bytes = 0
                self._buffered_since = None
                return
            if self._fh is None:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self._fh = _open_append(self.path)
                try:
                    self._size = self.path.stat().st_size
                except OSError:
                    self._size = 0
            data = "".join(self._buffer)
            self._fh.write(data)
            self._fh.flush()
            self._size += len(data)
            self.total_written += len(self._buffer)
            self._buffer.clear()
            self._buffered_bytes = 0
            self._buffered_since = None
            if self.max_bytes > 0 and self._size >= self.max_bytes:
                self._rotate()

    def _rotate(self) -> None:
        if self.path is None:  # memory-only mode never rotates
            return
        if self._fh is not None:
            self._fh.close()
            self._fh = None
        if self.backups >= 1 and self.path.exists():
            oldest = self.path.with_name(self.path.name + f".{self.backups}")
            if oldest.exists():
                oldest.unlink()
            for i in range(self.backups - 1, 0, -1):
                src = self.path.with_name(self.path.name + f".{i}")
                if src.exists():
                    src.replace(self.path.with_name(self.path.name + f".{i + 1}"))
            self.path.replace(self.path.with_name(self.path.name + ".1"))
        self._size = 0
        # Keep an active file present after rotation.
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = _open_append(self.path)

    def close(self) -> None:
        with self._lock:
            try:
                self.flush()
            finally:
                if self._fh is not None:
                    self._fh.close()
                    self._fh = None
                if self.sink is not None:
                    # Best-effort HTTP delivery on shutdown (G6): the local
                    # file is the system of record; the sink flushes queued
                    # events and stops its worker.
                    try:
                        self.sink.close()
                    except Exception:
                        logger.exception("HTTP sink close failed")
