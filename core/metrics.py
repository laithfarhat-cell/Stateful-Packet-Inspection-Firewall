"""Prometheus metrics registry and HTTP /metrics endpoint.

Tracks packets by verdict and reason, conntrack size by state, per-rule hit
counters and inspect() latency histograms. Rendered in the Prometheus text
exposition format (version 0.0.4).

SEC-3 hardening: the endpoint defaults to loopback, requires a bearer token
read from the SPI_METRICS_TOKEN environment variable when bound to a
non-loopback host (refusing to start otherwise unless explicitly marked
insecure), supports optional TLS >= 1.2, and serves requests through a
hardened handler (GET only, socket timeout, capped headers, no server
version disclosure). /healthz stays unauthenticated with the exact body
``ok`` and never exposes metrics, versions, or configuration.
"""
from __future__ import annotations

import hmac
import ipaddress
import logging
import os
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

LabelKey = Tuple[Tuple[str, str], ...]

DEFAULT_BUCKETS = (0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0)

# SEC-3 handler hardening knobs.
SOCKET_TIMEOUT_SECONDS = 5.0
MAX_HEADER_LINE_BYTES = 8192
MAX_HEADER_TOTAL_BYTES = 32768
INSECURE_REMINDER_SECONDS = 3600.0


def _fmt_labels(labels: LabelKey) -> str:
    """Render (sorted, escaped) label pairs -- escaping happens at scrape time."""
    if not labels:
        return ""
    inner = ",".join(f'{k}="{_escape(v)}"' for k, v in sorted(labels))
    return "{" + inner + "}"


def _escape(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class Histogram:
    def __init__(self, buckets=DEFAULT_BUCKETS):
        self.buckets = tuple(sorted(buckets))
        self.counts = [0] * (len(self.buckets) + 1)  # last = +Inf overflow
        self.total = 0.0
        self.count = 0

    def observe(self, value: float) -> None:
        self.total += value
        self.count += 1
        for i, bound in enumerate(self.buckets):
            if value <= bound:
                self.counts[i] += 1
                return
        self.counts[-1] += 1


class Metrics:
    def __init__(self):
        self._lock = threading.Lock()
        self._counters: Dict[Tuple[str, LabelKey], float] = {}
        self._histograms: Dict[Tuple[str, LabelKey], Histogram] = {}
        # name -> provider() mapping label-dicts to values, evaluated at scrape.
        self._providers: Dict[str, Callable[[], Dict[str, float]]] = {}

    def inc(self, name: str, value: float = 1.0, **labels) -> None:
        # kwargs order is stable per call site; sorting/escaping happen at render.
        key = (name, tuple(labels.items()))
        with self._lock:
            self._counters[key] = self._counters.get(key, 0.0) + value

    def observe(self, name: str, value: float, **labels) -> None:
        key = (name, tuple(labels.items()))
        with self._lock:
            hist = self._histograms.get(key)
            if hist is None:
                hist = self._histograms[key] = Histogram()
            hist.observe(value)

    def register_gauge(self, name: str, provider: Callable[[], Dict[str, float]]) -> None:
        """provider() returns {label-repr: value} pairs, e.g. per-state flow counts."""
        with self._lock:
            self._providers[name] = provider

    def render(self) -> str:
        lines: List[str] = []
        with self._lock:
            counters_by_name: Dict[str, List[Tuple[LabelKey, float]]] = {}
            for (name, labels), value in self._counters.items():
                counters_by_name.setdefault(name, []).append((labels, value))
            for name in sorted(counters_by_name):
                lines.append(f"# HELP {name} {name}")
                lines.append(f"# TYPE {name} counter")
                for labels, value in sorted(counters_by_name[name]):
                    lines.append(f"{name}{_fmt_labels(labels)} {_num(value)}")
            for name in sorted(self._providers):
                lines.append(f"# HELP {name} {name}")
                lines.append(f"# TYPE {name} gauge")
                for label_repr, value in sorted(self._providers[name]().items()):
                    if label_repr == "":
                        lines.append(f"{name} {_num(value)}")
                    else:
                        lines.append(f"{name}{{{label_repr}}} {_num(value)}")
            hist_by_name: Dict[str, List[Tuple[LabelKey, Histogram]]] = {}
            for (name, labels), hist in self._histograms.items():
                hist_by_name.setdefault(name, []).append((labels, hist))
            for name in sorted(hist_by_name):
                lines.append(f"# HELP {name} {name}")
                lines.append(f"# TYPE {name} histogram")
                for labels, hist in sorted(hist_by_name[name]):
                    cumulative = 0
                    for bound, count in zip(hist.buckets, hist.counts):
                        cumulative += count
                        lines.append(
                            f"{name}_bucket{_fmt_labels(labels + (('le', _fmt(bound)),))} {cumulative}")
                    lines.append(f"{name}_bucket{_fmt_labels(labels + (('le', '+Inf'),))} {hist.count}")
                    lines.append(f"{name}_sum{_fmt_labels(labels)} {_num(hist.total)}")
                    lines.append(f"{name}_count{_fmt_labels(labels)} {hist.count}")
        return "\n".join(lines) + "\n"


def _num(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else repr(float(value))


def _fmt(value) -> str:
    if value == "+Inf":
        return value
    return _num(value)


class _HeadersTooLarge(Exception):
    """Raised while reading headers; the handler answers431 and closes."""


class _RequestReader:
    """Per-request ``rfile`` wrapper enforcing the SEC-3 header cap.

    The first ``readline`` is the request line (uncapped beyond http.server's
    own limit); every subsequent line is a header and is capped at
    ``MAX_HEADER_LINE_BYTES`` with a running ``MAX_HEADER_TOTAL_BYTES``
    total.  ``http.server`` reads headers through the module-level
    ``http.client.parse_headers`` (64 KB per line), so the cap has to live
    on the reader itself.
    """

    def __init__(self, raw):
        self._raw = raw
        self._phase = 0          # 0 = request line, 1 = headers
        self._total = 0

    def readline(self, size: int = -1):
        line = self._raw.readline(size)
        if self._phase == 0:
            self._phase = 1
            return line
        if line:
            self._total += len(line)
            if len(line) > MAX_HEADER_LINE_BYTES or \
                    self._total > MAX_HEADER_TOTAL_BYTES:
                raise _HeadersTooLarge()
        return line


def _is_loopback_host(host: str) -> bool:
    """True only when *every* address ``host`` resolves to is loopback.

    IP literals are checked directly; names (``localhost``, short names)
    are resolved and checked -- a string match alone is not enough.
    """
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        addr = info[4][0]
        if not isinstance(addr, str):     # AF_UNIX etc. -- not loopback
            return False
        try:
            if not ipaddress.ip_address(addr.split("%", 1)[0]).is_loopback:
                return False
        except ValueError:
            return False
    return True


def _hourly_insecure_reminder(host: str) -> None:
    while True:
        time.sleep(INSECURE_REMINDER_SECONDS)
        logger.warning(
            "metrics server: STILL serving unauthenticated /metrics on "
            "non-loopback host %s (--insecure-metrics); set SPI_METRICS_TOKEN "
            "or bind 127.0.0.1", host)


def start_metrics_server(metrics: Metrics, host: Optional[str] = None,
                         port: int = 9090, *, token: Optional[str] = None,
                         insecure: bool = False,
                         tls_cert: Optional[str] = None,
                         tls_key: Optional[str] = None) -> ThreadingHTTPServer:
    """Serve GET /metrics (and /healthz) in a daemon thread; returns the server.

    SEC-3: default bind is 127.0.0.1.  A non-loopback bind requires a bearer
    token (SPI_METRICS_TOKEN environment variable, or ``token=`` for
    embedders) and otherwise refuses to start unless ``insecure=True``
    (--insecure-metrics), which logs a prominent warning now and hourly.
    """
    host = "127.0.0.1" if host is None else str(host)
    if token is None:
        token = (os.environ.get("SPI_METRICS_TOKEN") or "").strip() or None
    loopback = _is_loopback_host(host)
    if not loopback and token is None:
        if not insecure:
            raise ValueError(
                f"metrics server: refusing to bind non-loopback host {host!r} "
                "without a bearer token -- set the SPI_METRICS_TOKEN "
                "environment variable, bind 127.0.0.1, or pass "
                "--insecure-metrics")
        logger.warning(
            "metrics server: INSECURE -- serving unauthenticated /metrics on "
            "non-loopback host %s because --insecure-metrics was given; "
            "anyone who can reach this port can read firewall metrics", host)
        threading.Thread(target=_hourly_insecure_reminder, args=(host,),
                         name="metrics-insecure-warning", daemon=True).start()
    if (tls_cert is None) != (tls_key is None):
        raise ValueError(
            "metrics server: --metrics-tls-cert and --metrics-tls-key must be "
            "given together")

    class Handler(BaseHTTPRequestHandler):
        timeout = SOCKET_TIMEOUT_SECONDS

        def version_string(self) -> str:
            return ""  # never disclose Python/BaseHTTP versions

        def send_header(self, keyword: str, value: str) -> None:
            if keyword.lower() == "server":
                return  # drop the Server header entirely
            super().send_header(keyword, value)

        def handle_one_request(self) -> None:
            original = self.rfile
            self.rfile = _RequestReader(original)  # type: ignore[assignment]
            try:
                super().handle_one_request()
            except _HeadersTooLarge:
                self.close_connection = True
                try:
                    self.send_error(431, "Header Fields Too Large")
                except Exception:
                    pass  # client already gone
            finally:
                self.rfile = original  # type: ignore[assignment]

        def _authorized(self) -> bool:
            if token is None:
                return True
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return False
            return hmac.compare_digest(
                header[len("Bearer "):].encode("utf-8"),
                token.encode("utf-8"))

        def _deny(self) -> None:
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):  # noqa: N802 (http.server API)
            path = self.path.split("?", 1)[0]
            if path in ("/metrics", "/metrics/"):
                if not self._authorized():
                    self._deny()
                    return
                body = metrics.render().encode()
                self.send_response(200)
                self.send_header("Content-Type",
                                 "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif path in ("/healthz", "/healthz/"):
                # Unauthenticated liveness only: exact body, nothing else.
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        def _method_not_allowed(self) -> None:  # GET only (SEC-3)
            self.send_response(405)
            self.send_header("Allow", "GET")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = \
            _method_not_allowed

        def log_message(self, *args):  # keep the firewall console quiet
            return

    server = ThreadingHTTPServer((host, port), Handler)
    if tls_cert is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            context.load_cert_chain(tls_cert, tls_key)
        except (OSError, ssl.SSLError) as exc:
            server.server_close()
            raise ValueError(
                f"metrics server: cannot load TLS cert/key: {exc}") from None
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.tls_context = context  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, name="metrics-http",
                              daemon=True)
    thread.start()
    return server
