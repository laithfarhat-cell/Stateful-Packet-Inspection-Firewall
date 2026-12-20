"""Prometheus metrics registry and HTTP /metrics endpoint.

Tracks packets by verdict and reason, conntrack size by state, per-rule hit
counters and inspect() latency histograms. Rendered in the Prometheus text
exposition format (version 0.0.4).
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Dict, List, Optional, Tuple

LabelKey = Tuple[Tuple[str, str], ...]

DEFAULT_BUCKETS = (0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0)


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


def start_metrics_server(metrics: Metrics, host: str = "0.0.0.0",
                         port: int = 9090) -> ThreadingHTTPServer:
    """Serve GET /metrics (and /healthz) in a daemon thread; returns the server."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 (http.server API)
            path = self.path.split("?", 1)[0]
            if path in ("/metrics", "/metrics/"):
                body = metrics.render().encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif path in ("/healthz", "/healthz/"):
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *args):  # keep the firewall console quiet
            return

    server = ThreadingHTTPServer((host, port), Handler)
    thread = threading.Thread(target=server.serve_forever, name="metrics-http", daemon=True)
    thread.start()
    return server
