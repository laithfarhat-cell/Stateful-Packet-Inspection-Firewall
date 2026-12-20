"""Watch a rules file and hot-reload it: validate first, keep old rules on error.

The watcher polls the file mtime on a daemon thread and exposes a synchronous
``check_once()`` used by tests and by the SIGHUP handler (``force=True`` reloads
even when the mtime is unchanged).
"""
from __future__ import annotations

import hashlib
import threading
from pathlib import Path
from typing import Optional

from .rule_engine import RuleEngine, RuleValidationError


class RuleWatcher:
    def __init__(self, path, interceptor, interval: float = 1.0):
        self.path = Path(path)
        self.interceptor = interceptor
        self.interval = interval
        # Content hash rather than mtime: some filesystems have coarse mtime
        # granularity and rapid rewrites would otherwise be missed.
        self._sig = self._signature()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    def _signature(self) -> Optional[str]:
        try:
            return hashlib.sha256(self.path.read_bytes()).hexdigest()
        except OSError:
            return None

    def check_once(self, force: bool = False) -> Optional[str]:
        """Reload if the file content changed (or force=True).

        Returns None (no change), "reloaded", or "error" (old rules kept).
        """
        with self._lock:
            sig = self._signature()
            if not force and sig == self._sig:
                return None
            self._sig = sig
            try:
                engine = RuleEngine.from_file(self.path)
            except RuleValidationError as exc:
                # Validate first: keep the old rules on any schema error.
                self.interceptor._write_event(
                    {"event": "rules_reload_failed", "reason": "RULES_INVALID",
                     "error": str(exc)})
                return "error"
            self.interceptor.reload_rules(engine)
            return "reloaded"

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="rule-watcher", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.check_once()
            except Exception:  # the watcher must never die silently
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=2)
        self._thread = None
