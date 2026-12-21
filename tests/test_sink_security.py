"""SEC-4: bearer token transport -- no cleartext, no redirects, no leaks.

Reproduces the review findings: a configured SPI_SPECTRA_TOKEN was sent to a
plain ``http://`` collector (cleartext credential transport), urllib followed
3xx redirects (which would forward the Authorization header to an attacker
URL), and userinfo URLs were accepted.  TLS verification is always on with
the default context (minimum TLS 1.2), and the token must never appear in
logs, exceptions, repr()/str() of the sink or config, metrics, or events.
"""
import logging
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from core.metrics import Metrics
from core.sink import HttpEventSink, resolve_sink_config

TOKEN = "sekret-token-value"


# ------------------------------------------------------- config validation

def test_remote_http_with_token_refused():
    with pytest.raises(ValueError, match="https"):
        resolve_sink_config(
            {"http": {"url": "http://203.0.113.9/ingest"}},
            env={"SPI_SPECTRA_TOKEN": TOKEN})


def test_loopback_http_with_token_allowed():
    for url in ("http://127.0.0.1:9000/ingest",
                "http://[::1]:9000/ingest",
                "http://localhost:9000/ingest"):
        out = resolve_sink_config({"http": {"url": url}},
                                  env={"SPI_SPECTRA_TOKEN": TOKEN})
        assert out["http"]["url"] == url


def test_loopback_check_resolves_not_string_matches(monkeypatch):
    """A non-'localhost' name that RESOLVES to loopback is still allowed."""
    real_getaddrinfo = __import__("socket").getaddrinfo

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "sneaky.internal":
            return real_getaddrinfo("127.0.0.1", port, *args, **kwargs)
        if host == "looks.local":
            return real_getaddrinfo("203.0.113.7", port, *args, **kwargs)
        return real_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)
    out = resolve_sink_config(
        {"http": {"url": "http://sneaky.internal:9000/ingest"}},
        env={"SPI_SPECTRA_TOKEN": TOKEN})
    assert out["http"]["url"].startswith("http://sneaky.internal")
    with pytest.raises(ValueError, match="https"):
        resolve_sink_config(
            {"http": {"url": "http://looks.local:9000/ingest"}},
            env={"SPI_SPECTRA_TOKEN": TOKEN})


def test_allow_insecure_http_flag_permits_with_warning(caplog):
    with caplog.at_level(logging.WARNING, logger="core.sink"):
        out = resolve_sink_config(
            {"http": {"url": "http://203.0.113.9/ingest"}},
            env={"SPI_SPECTRA_TOKEN": TOKEN}, allow_insecure=True)
    assert out["http"]["url"].startswith("http://")
    assert any("cleartext" in rec.message for rec in caplog.records)


def test_remote_http_without_token_still_allowed():
    out = resolve_sink_config(
        {"http": {"url": "http://collector.example/ingest"}}, env={})
    assert out["http"]["url"] == "http://collector.example/ingest"
    assert out["http"]["token"] is None


def test_userinfo_url_rejected_even_without_token():
    with pytest.raises(ValueError, match="userinfo"):
        resolve_sink_config(
            {"http": {"url": "https://user:pass@collector.example/ingest"}},
            env={})


def test_direct_sink_construction_refuses_remote_http_token():
    with pytest.raises(ValueError, match="https"):
        HttpEventSink("http://203.0.113.9/ingest", token=TOKEN,
                      autostart=False)


def test_direct_sink_allow_insecure_warns(caplog):
    with caplog.at_level(logging.WARNING, logger="core.sink"):
        sink = HttpEventSink("http://203.0.113.9/ingest", token=TOKEN,
                             allow_insecure_http=True, autostart=False)
    assert sink.enabled
    assert any("cleartext" in rec.message for rec in caplog.records)


# ------------------------------------------------------------- TLS defaults

def _handshake(server_ctx, client_ctx, server_hostname="localhost"):
    """One-shot TLS handshake over loopback; returns the client's view."""
    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    port = lsock.getsockname()[1]
    outcome = {}

    def _serve():
        try:
            conn, _ = lsock.accept()
            with server_ctx.wrap_socket(conn, server_side=True):
                outcome["served"] = True
        except Exception as exc:               # noqa: BLE001
            outcome["error"] = repr(exc)
        finally:
            lsock.close()

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    with client_ctx.wrap_socket(
            socket.create_connection(("127.0.0.1", port), timeout=5),
            server_hostname=server_hostname) as conn:
        peer = conn.getpeercert()
        # Keep the TCP connection open until the server thread finished its
        # wrap_socket(): closing first made Windows abort the connection
        # (10053) while the server was still completing the handshake.
        thread.join(timeout=5)
    return peer, outcome


def test_ssl_context_verifies_by_default(tls_pki):
    from core.sink import _ssl_context
    ctx = _ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2

    # A2: the context really verifies -- trusting only the fixture CA it
    # accepts the CA-signed leaf...
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(str(tls_pki.leaf_pem),
                               str(tls_pki.leaf_key_pem))
    peer, outcome = _handshake(server_ctx, _ssl_context(str(tls_pki.ca_pem)))
    assert "served" in outcome, outcome
    assert peer and peer.get("subjectAltName"), "client must see the chain"
    # ...while the DEFAULT trust store (no ca_file) rejects the same leaf.
    with pytest.raises(Exception):
        _handshake(server_ctx, _ssl_context())


def test_ssl_context_bad_ca_file_clear_error():
    from core.sink import _ssl_context
    with pytest.raises(ValueError, match="ca_file"):
        _ssl_context("/nonexistent/ca.pem")


def test_ca_file_key_accepted_in_rules(tmp_path):
    from core.rule_engine import RuleEngine
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        "default_policy: ACCEPT\n"
        "sinks:\n"
        "  http:\n"
        "    url: https://collector.example/ingest\n"
        "    ca_file: /etc/ssl/private-collector-ca.pem\n", encoding="utf-8")
    engine = RuleEngine.from_file(cfg)
    assert engine.sinks["http"]["ca_file"] == \
        "/etc/ssl/private-collector-ca.pem"


# ----------------------------------------------------------------- redirects

class _Recorder:
    """Tiny loopback HTTP server recording method/path/headers/body."""

    def __init__(self, respond=200, location=None, tls_context=None):
        self.requests = []
        recorder = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                recorder.requests.append({
                    "path": self.path,
                    "headers": dict(self.headers.items()),
                    "body": body,
                })
                if respond in (301, 302, 303, 307, 308):
                    self.send_response(respond)
                    self.send_header("Location", location)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    payload = b"{}"
                    self.send_response(respond)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

            def log_message(self, *args):
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls_context is not None:
            # A2: TLS termination with the tls_pki leaf before serving.
            self.server.socket = tls_context.wrap_socket(
                self.server.socket, server_side=True)
        thread = threading.Thread(target=self.server.serve_forever,
                                  daemon=True)
        thread.start()

    @property
    def url(self):
        scheme = "https" if isinstance(self.server.socket, ssl.SSLSocket) \
            else "http"
        return f"{scheme}://127.0.0.1:{self.server.server_address[1]}/v1/ingest"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def test_redirect_is_error_and_never_followed():
    target = _Recorder(200)
    redirector = _Recorder(302, location=target.url)
    metrics = Metrics()
    sink = HttpEventSink(redirector.url, token=TOKEN, batch_events=1,
                         batch_seconds=0.05, attempts=1, metrics=metrics,
                         opener=None)
    try:
        sink.offer({"message": "sec4"})
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and sink.enabled:
            time.sleep(0.02)
        sink.close(timeout=5)
        assert len(redirector.requests) == 1, "one POST to the original URL"
        assert target.requests == [], (
            "the redirect target must never receive the request (token leak)")
        rendered = metrics.render()
        assert ('spi_eventlog_events{stream="http_disabled"}' in rendered
                or 'spi_eventlog_events{stream="http_dropped"}' in rendered)
        assert not sink.enabled, "3xx is a permanent error (SEC-4)"
    finally:
        redirector.close()
        target.close()


def test_content_type_and_timeout_on_wire():
    server = _Recorder(200)
    sink = HttpEventSink(server.url, token=TOKEN, batch_events=1,
                         batch_seconds=0.05, attempts=1, timeout_seconds=3)
    try:
        sink.offer({"message": "sec4-headers"})
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not server.requests:
            time.sleep(0.02)
        sink.close(timeout=5)
        assert server.requests, "the collector must receive the batch"
        headers = {k.lower(): v for k, v in
                   server.requests[0]["headers"].items()}
        assert headers.get("content-type") == "application/json"
        assert headers.get("authorization") == f"Bearer {TOKEN}"
        assert headers.get("content-encoding") == "gzip"
    finally:
        server.close()


# ------------------------------------------------------------------- leaks

def test_token_never_in_logs_repr_metrics_or_events(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    out = resolve_sink_config(
        {"http": {"url": "http://127.0.0.1:9/ingest"}},
        env={"SPI_SPECTRA_TOKEN": TOKEN})
    assert TOKEN not in repr(out) and TOKEN not in str(out)

    metrics = Metrics()
    sink = HttpEventSink("http://127.0.0.1:9/never", token=TOKEN,
                         batch_events=1, batch_seconds=0.05, attempts=1,
                         metrics=metrics)
    sink.close(timeout=5)

    assert TOKEN not in repr(sink) and TOKEN not in str(sink)
    assert TOKEN not in caplog.text
    assert TOKEN not in metrics.render()


def test_token_never_in_exception_text():
    """Even a forced failure path must not surface the token."""
    def broken_opener(request, timeout=None):
        raise RuntimeError(f"boom while calling {request.full_url} "
                           f"with {request.headers!r}")

    sink = HttpEventSink("http://127.0.0.1:9/never", token=TOKEN,
                         batch_events=1, batch_seconds=0.05, attempts=1,
                         opener=broken_opener, autostart=False)
    sink._deliver([{"message": "x"}])   # synchronous failure path
    import logging as _logging
    records = []
    handler = _logging.Handler()
    handler.emit = records.append
    logger = _logging.getLogger("core.sink")
    logger.addHandler(handler)
    try:
        sink._deliver([{"message": "y"}])
    finally:
        logger.removeHandler(handler)
    for record in records:
        assert TOKEN not in record.getMessage()
    assert TOKEN not in repr(sink) and TOKEN not in str(sink)


# ------------------------------------------------- A2: sink TLS delivery

def test_sink_tls_delivery_with_ca_file(tls_pki):
    """An https sink trusts the collector only through ``ca_file``.

    With the fixture CA the batch is delivered over verified TLS; with the
    default trust store the private-CA leaf is rejected and the batch is
    dropped -- never re-sent over cleartext (SEC-4).
    """
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(str(tls_pki.leaf_pem),
                               str(tls_pki.leaf_key_pem))
    server = _Recorder(200, tls_context=server_ctx)
    try:
        # (a) ca_file = fixture CA -> verified delivery.
        metrics = Metrics()
        sink = HttpEventSink(server.url, token=TOKEN,
                             ca_file=str(tls_pki.ca_pem),
                             batch_events=1, batch_seconds=0.05,
                             attempts=1, timeout_seconds=5, metrics=metrics)
        try:
            sink.offer({"message": "tls-ca"})
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not server.requests:
                time.sleep(0.02)
            assert server.requests, "collector must receive the batch"
            headers = {k.lower(): v for k, v in
                       server.requests[0]["headers"].items()}
            assert headers.get("authorization") == f"Bearer {TOKEN}"
            assert 'stream="http_sent"' in metrics.render()
        finally:
            sink.close(timeout=5)

        # (b) default trust store -> verification fails, batch dropped,
        #     and the collector sees NOTHING new (no cleartext fallback).
        metrics2 = Metrics()
        sink2 = HttpEventSink(server.url, token=TOKEN,
                              batch_events=1, batch_seconds=0.05,
                              attempts=1, timeout_seconds=5, metrics=metrics2)
        try:
            sink2.offer({"message": "tls-no-ca"})
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and \
                    'stream="http_dropped"' not in metrics2.render():
                time.sleep(0.02)
            assert 'stream="http_dropped"' in metrics2.render(), \
                "untrusted CA must cause a drop, not a silent retry loop"
            assert 'stream="http_sent"' not in metrics2.render()
            assert len(server.requests) == 1, \
                "the unverified attempt must never reach the collector"
        finally:
            sink2.close(timeout=5)
    finally:
        server.close()
