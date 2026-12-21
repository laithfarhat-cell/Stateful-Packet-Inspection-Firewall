"""HTTP event sink: batched, non-blocking fan-out to an external collector.

Implements docs/HTTP-INGEST.md:

- EventLog offers every emitted document to a bounded queue (never blocks the
  packet path; on full, the oldest event is dropped and counted);
- a worker thread batches (``batch_events`` or ``batch_seconds``) and POSTs a
  gzip-compressed JSON array;
- retries: exponential backoff 100 ms -> 5 s with jitter, ``attempts``
  tries, then drop + ``spi_eventlog_events{stream="http_dropped"}``;
- 4xx except 429 is permanent: the sink is disabled until restart and
  counted as ``stream="http_disabled"``;
- the bearer token comes ONLY from the SPI_SPECTRA_TOKEN environment
  variable (the rules schema rejects a token key);
- OFF unless a URL is configured (rules.yaml sinks.http.url, CLI
  --sink-http, or SPI_SPECTRA_URL).
"""
from __future__ import annotations

import gzip
import ipaddress
import json
import logging
import queue
import random
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from typing import Callable, Dict, List, Mapping, Optional
from urllib.parse import urlparse

__all__ = ["HttpEventSink", "resolve_sink_config"]

logger = logging.getLogger(__name__)

_ALLOWED_SCHEMES = ("http", "https")


def _is_loopback_url(parsed) -> bool:
    """True when the URL host resolves ONLY to loopback addresses.

    IP literals are checked directly; names are resolved via getaddrinfo
    and every resulting address must be loopback -- a bare string match on
    "localhost" is not enough (SEC-4).
    """
    host = parsed.hostname
    if not host:
        return False
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        pass
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, ValueError):
        return False
    if not infos:
        return False
    for info in infos:
        addr = info[4][0]
        if not isinstance(addr, str):
            return False
        try:
            if not ipaddress.ip_address(addr.split("%", 1)[0]).is_loopback:
                return False
        except ValueError:
            return False
    return True


def _validate_url(url: str, where: str, *, token: Optional[str] = None,
                  allow_insecure: bool = False) -> str:
    parsed = urlparse(str(url))
    if parsed.scheme not in _ALLOWED_SCHEMES or not parsed.netloc:
        raise ValueError(
            f"{where}: url must be an http(s) URL, got {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(
            f"{where}: url must not contain userinfo (user:pass@host); "
            "credentials belong in the SPI_SPECTRA_TOKEN environment "
            "variable")
    if token and parsed.scheme == "http" and not _is_loopback_url(parsed):
        if not allow_insecure:
            raise ValueError(
                f"{where}: refusing to send the bearer token over cleartext "
                f"http:// to {parsed.hostname!r} -- use https:// (or loopback), "
                "or pass --sink-allow-insecure-http to override")
        logger.warning(
            "%s: sending the bearer token over cleartext http:// to %s "
            "because --sink-allow-insecure-http was given", where,
            parsed.hostname)
    return str(url)


def _ssl_context(ca_file: Optional[str] = None) -> ssl.SSLContext:
    """Client TLS context: verification always ON, minimum TLS 1.2."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if ca_file:
        try:
            context.load_verify_locations(ca_file)
        except (OSError, ssl.SSLError) as exc:
            raise ValueError(
                f"sink ca_file: cannot load {ca_file!r}: {exc}") from None
    return context


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow 3xx: a redirect would leak the Authorization header."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # -> urllib raises HTTPError with the original code


class _RedactingDict(dict):
    """dict whose repr/str never expose the bearer token (SEC-4)."""

    def __repr__(self) -> str:
        return "{" + ", ".join(
            f"{key!r}: {'***' if key == 'token' and val else val!r}"
            for key, val in self.items()) + "}"

    __str__ = __repr__


def resolve_sink_config(engine_sinks: Optional[dict], cli_url: Optional[str] = None,
                        env: Optional[Mapping[str, str]] = None,
                        allow_insecure: bool = False) -> Optional[dict]:
    """Merge sink settings: CLI --sink-http > rules.yaml sinks.http > SPI_SPECTRA_URL.

    Returns None when no URL is configured anywhere (sink OFF, behaviour
    identical to a build without the sink).  The token is read from the
    environment only -- never from rules.yaml (the schema rejects it).

    SEC-4: with a token configured the URL must be https:// -- the sole
    exception is loopback (resolved, not string-matched) -- unless
    ``allow_insecure`` (--sink-allow-insecure-http) is set, which logs a
    warning.  Userinfo URLs are always rejected.
    """
    import os
    source: Mapping[str, str] = os.environ if env is None else env
    cfg: Dict = dict(((engine_sinks or {}).get("http")) or {})
    if cli_url:
        cfg["url"] = cli_url
    if not cfg.get("url"):
        cfg["url"] = (source.get("SPI_SPECTRA_URL") or "").strip() or None
    if not cfg.get("url"):
        return None
    token = (source.get("SPI_SPECTRA_TOKEN") or "").strip()
    _validate_url(cfg["url"], "sink url", token=token or None,
                  allow_insecure=allow_insecure)
    cfg["token"] = token or None
    if allow_insecure:
        cfg["allow_insecure_http"] = True
    return {"http": _RedactingDict(cfg)}


class HttpEventSink:
    """Batched POST worker; feed it with offer() (never blocks)."""

    def __init__(self, url: str, *, token: Optional[str] = None,
                 batch_events: int = 500, batch_seconds: float = 1.0,
                 queue_size: int = 4096, timeout_seconds: float = 2.0,
                 metrics=None, attempts: int = 3,
                 backoff_base: float = 0.1, backoff_max: float = 5.0,
                 opener: Optional[Callable] = None,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic,
                 jitter: Callable[[], float] = random.random,
                 autostart: bool = True,
                 ca_file: Optional[str] = None,
                 allow_insecure_http: bool = False):
        # SEC-4: token + cleartext remote http is refused unless explicitly
        # allowed; userinfo URLs are always refused.
        _validate_url(url, "HttpEventSink", token=token,
                      allow_insecure=allow_insecure_http)
        self.url = url
        self.token = token
        self.batch_events = max(1, int(batch_events))
        self.batch_seconds = float(batch_seconds)
        self.timeout_seconds = float(timeout_seconds)
        self.attempts = max(1, int(attempts))
        self.backoff_base = float(backoff_base)
        self.backoff_max = float(backoff_max)
        self.queue_size = max(1, int(queue_size))
        self._metrics = metrics
        if opener is not None:
            self._opener = opener
        else:
            # Never follow redirects (3xx would leak the bearer token) and
            # always verify TLS with the default context (min TLS 1.2).
            handlers: List = [_NoRedirect()]
            if urlparse(url).scheme == "https":
                handlers.append(
                    urllib.request.HTTPSHandler(context=_ssl_context(ca_file)))
            self._opener = urllib.request.build_opener(*handlers).open
        self._sleep = sleep
        self._clock = clock
        self._jitter = jitter
        self._queue: "queue.Queue[Dict]" = queue.Queue(maxsize=self.queue_size)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._enabled = True
        self._thread: Optional[threading.Thread] = None
        if autostart:
            self.start()

    # -- lifecycle --------------------------------------------------------
    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="http-sink",
                                            daemon=True)
            self._thread.start()

    def close(self, timeout: float = 5.0) -> None:
        """Stop the worker; it flushes queued events best-effort before exit."""
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout)

    @property
    def enabled(self) -> bool:
        with self._lock:
            return self._enabled

    def __repr__(self) -> str:
        # SEC-4: never expose the token value.
        return (f"<HttpEventSink url={self.url!r} "
                f"enabled={'true' if self.enabled else 'false'} "
                f"token={'set' if self.token else 'none'}>")

    # -- hot-path entry ---------------------------------------------------
    def offer(self, obj: Dict) -> None:
        """Enqueue one event; never blocks. Full queue drops the oldest."""
        if not self.enabled or self._stop.is_set():
            return
        while True:
            try:
                self._queue.put_nowait(obj)
                return
            except queue.Full:
                try:
                    self._queue.get_nowait()
                except queue.Empty:
                    continue
                self._count("http_dropped")

    # -- worker -----------------------------------------------------------
    def _run(self) -> None:
        batch: List[Dict] = []
        deadline = self._clock() + self.batch_seconds
        while True:
            stopping = self._stop.is_set()
            if stopping and self._queue.empty():
                break
            try:
                item = self._queue.get(timeout=0.0 if stopping else 0.02)
            except queue.Empty:
                item = None
            if item is not None:
                if not batch:
                    deadline = self._clock() + self.batch_seconds
                batch.append(item)
            now = self._clock()
            if batch and (len(batch) >= self.batch_events or now >= deadline
                          or (stopping and self._queue.empty())):
                self._deliver(batch)
                batch = []
        if batch:
            self._deliver(batch)

    def _deliver(self, batch: List[Dict]) -> None:
        if not self.enabled:
            # Disabled while the batch sat in the queue: it is lost, count it.
            self._count("http_dropped", len(batch))
            return
        payload = gzip.compress(json.dumps(batch).encode("utf-8"))
        headers = {"Content-Type": "application/json",
                   "Content-Encoding": "gzip"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        delay = self.backoff_base
        status: Optional[int] = None
        for attempt in range(1, self.attempts + 1):
            status = self._post(payload, headers)
            if status is not None and 200 <= status < 300:
                self._count("http_sent", len(batch))
                return
            # SEC-4: 3xx is a permanent error -- following it would resend
            # the Authorization header to wherever Location points.
            permanent = (status is not None and (
                300 <= status < 400 or
                (400 <= status < 500 and status != 429)))
            if permanent:
                self._disable(f"HTTP {status} from {self.url}")
                self._count("http_dropped", len(batch))
                return
            if attempt < self.attempts:
                self._sleep(min(delay, self.backoff_max) * (0.5 + self._jitter()))
                delay = min(delay * 2, self.backoff_max)
        # Attempts exhausted (network failure or 429/5xx): drop + count.
        self._count("http_dropped", len(batch))

    def _post(self, payload: bytes, headers: Dict[str, str]) -> Optional[int]:
        request = urllib.request.Request(self.url, data=payload,
                                         headers=headers, method="POST")
        try:
            with self._opener(request, timeout=self.timeout_seconds) as resp:
                return getattr(resp, "status", None) or resp.getcode()
        except urllib.error.HTTPError as exc:
            return exc.code
        except Exception:
            return None   # DNS/TCP/timeout -> retry path

    def _disable(self, reason: str) -> None:
        with self._lock:
            if not self._enabled:
                return
            self._enabled = False
        self._count("http_disabled")
        # Single line, token never included (reason carries no credentials).
        logger.warning("HTTP event sink disabled until restart: %s", reason)

    def _count(self, stream: str, value: float = 1.0) -> None:
        if self._metrics is not None:
            self._metrics.inc("spi_eventlog_events", value, stream=stream)
