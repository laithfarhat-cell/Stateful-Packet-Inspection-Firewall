"""SEC-3: /metrics exposure -- loopback default, bearer auth, hardened handler.

Reproduces the review findings: GET /metrics answered on 0.0.0.0 with no
authentication.  The fix: default bind 127.0.0.1, bearer token from the
SPI_METRICS_TOKEN environment variable only (never rules.yaml), refuse to
start on a non-loopback host without a token unless --insecure-metrics,
optional TLS >= 1.2, and a hardened request handler (GET only, socket
timeout, header cap, no server version disclosure).
"""
import http.client
import socket
import ssl
import subprocess
import threading
import urllib.error
import urllib.request

import pytest

from core.metrics import Metrics, start_metrics_server
from core.rule_engine import RuleEngine, RuleValidationError


def _request(port, path, method="GET", headers=None, body=None, tls=False):
    conn_cls = http.client.HTTPSConnection if tls else http.client.HTTPConnection
    conn = conn_cls("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


@pytest.fixture
def metrics_server():
    servers = []

    def start(**kwargs):
        kwargs.setdefault("host", "127.0.0.1")
        kwargs.setdefault("port", 0)
        metrics = kwargs.pop("metrics", None)
        if metrics is None:
            metrics = Metrics()
            metrics.inc("spi_packets_total", value=1,
                        verdict="ACCEPT", reason="none")
        server = start_metrics_server(metrics, **kwargs)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


# ------------------------------------------------------------- bind defaults

def test_default_bind_is_loopback(metrics_server):
    server = metrics_server()  # no host argument at all
    assert server.server_address[0] in ("127.0.0.1", "::1"), (
        f"metrics must default to loopback, got {server.server_address[0]}")


def test_non_loopback_without_token_refused(metrics_server):
    with pytest.raises(ValueError, match="token"):
        metrics_server(host="0.0.0.0")


def test_non_loopback_with_token_starts(metrics_server):
    server = metrics_server(host="0.0.0.0", token="sekret")
    status, _, _ = _request(server.server_address[1], "/metrics",
                            headers={"Authorization": "Bearer sekret"})
    assert status == 200


def test_insecure_flag_starts_and_warns(metrics_server, caplog):
    import logging
    with caplog.at_level(logging.WARNING, logger="core.metrics"):
        metrics_server(host="0.0.0.0", insecure=True)
    assert any("insecure" in rec.message.lower() for rec in caplog.records), (
        "non-loopback bind without a token must log a prominent warning")
    # The hourly reminder thread must be scheduled.
    assert any(t.name == "metrics-insecure-warning" for t in threading.enumerate())


# ------------------------------------------------------------------- bearer

def test_metrics_401_without_token_when_configured(metrics_server):
    server = metrics_server(token="sekret")
    status, _, body = _request(server.server_address[1], "/metrics")
    assert status == 401
    assert body == b"", "401 must not leak details in the body"
    assert b"sekret" not in body


def test_metrics_401_wrong_token(metrics_server):
    server = metrics_server(token="sekret")
    status, _, body = _request(server.server_address[1], "/metrics",
                               headers={"Authorization": "Bearer nope"})
    assert status == 401 and body == b""


def test_metrics_200_with_bearer_token(metrics_server):
    server = metrics_server(token="sekret")
    status, _, body = _request(server.server_address[1], "/metrics",
                               headers={"Authorization": "Bearer sekret"})
    assert status == 200
    assert b"spi_" in body


def test_token_read_from_env_spi_metrics_token(metrics_server, monkeypatch):
    monkeypatch.setenv("SPI_METRICS_TOKEN", "env-secret")
    server = metrics_server()   # no explicit token argument
    status, _, _ = _request(server.server_address[1], "/metrics")
    assert status == 401
    status, _, body = _request(server.server_address[1], "/metrics",
                               headers={"Authorization": "Bearer env-secret"})
    assert status == 200 and b"spi_" in body


def test_healthz_unauthenticated_exact_body(metrics_server):
    server = metrics_server(token="sekret")
    status, _, body = _request(server.server_address[1], "/healthz")
    assert status == 200
    assert body == b"ok", "healthz body must be exactly 'ok'"
    assert b"spi_" not in body and b"Python" not in body


# -------------------------------------------------------- handler hardening

def test_get_only_other_methods_405(metrics_server):
    server = metrics_server()
    port = server.server_address[1]
    for method in ("POST", "PUT", "DELETE"):
        status, _, _ = _request(port, "/metrics", method=method, body=b"x")
        assert status == 405, f"{method} must be 405, got {status}"


def test_no_server_version_header(metrics_server):
    server = metrics_server()
    _, headers, _ = _request(server.server_address[1], "/metrics")
    server_header = {k.lower(): v for k, v in headers.items()}.get("server", "")
    assert "python" not in server_header.lower()
    assert "basehttp" not in server_header.lower()


def test_socket_timeout_configured(metrics_server):
    server = metrics_server()
    assert getattr(server.RequestHandlerClass, "timeout", 0) >= 3, (
        "handler needs a socket timeout against slowloris")


def test_oversized_header_rejected(metrics_server):
    server = metrics_server()
    port = server.server_address[1]
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        huge = b"X-Flood: " + b"a" * 20000 + b"\r\n\r\n"
        sock.sendall(b"GET /metrics HTTP/1.0\r\n" + huge)
        data = sock.recv(256)
    finally:
        sock.close()
    assert not data.startswith(b"HTTP/1.0 200"), (
        "oversized headers must not be served")


def test_get_with_body_is_ignored(metrics_server):
    server = metrics_server()
    status, _, body = _request(server.server_address[1], "/metrics",
                               headers={"Content-Length": "5"}, body=b"hello")
    assert status == 200 and b"spi_" in body


# -------------------------------------------------------------- rules.yaml

def test_rules_schema_rejects_metrics_token(tmp_path):
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        "default_policy: ACCEPT\n"
        "metrics:\n"
        "  host: 0.0.0.0\n"
        "  port: 9100\n"
        "  token: supersecret\n")
    with pytest.raises(RuleValidationError, match="token"):
        RuleEngine.from_file(cfg)


def test_rules_metrics_host_port_parsed(tmp_path):
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        "default_policy: ACCEPT\n"
        "metrics:\n"
        "  host: 127.0.0.1\n"
        "  port: 9100\n")
    engine = RuleEngine.from_file(cfg)
    assert engine.metrics_config == {"host": "127.0.0.1", "port": 9100}


# ------------------------------------------------------------------- label privacy

def test_no_raw_ip_or_port_in_metric_labels():
    from scapy.all import IP, TCP, conf

    from core.interceptor import PacketInterceptor
    conf.verb = 0
    fw = PacketInterceptor(RuleEngine([], "ACCEPT"),
                           event_path=None, metrics=Metrics())
    pkt = IP(bytes(IP(src="203.0.113.7", dst="198.51.100.9") /
                   TCP(sport=44444, dport=80, flags="S", seq=1)))
    fw.inspect(pkt)
    rendered = fw.metrics.render()
    import re
    label_values = re.findall(r'[a-zA-Z_]+="([^"]*)"', rendered)
    for value in label_values:
        assert not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", value), (
            f"metric label leaks a raw IP: {value!r}")
        assert not re.fullmatch(r"\d{1,5}", value) or value in {
            "0", "1", "ACCEPT", "DROP"}, (  # rule indices / buckets are fine
            f"suspicious port-like label: {value!r}")


# ----------------------------------------------------------------------- TLS

def _have_openssl():
    try:
        subprocess.run(["openssl", "version"], check=True,
                       capture_output=True, timeout=10)
        return True
    except Exception:
        return False


@pytest.mark.skipif(not _have_openssl(), reason="openssl not available")
def test_tls_metrics_roundtrip(tmp_path, metrics_server):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-subj", "/CN=localhost",
         "-addext", "subjectAltName = IP:127.0.0.1, DNS:localhost"],
        check=True, capture_output=True, timeout=60)
    server = metrics_server(tls_cert=str(cert), tls_key=str(key))
    assert server.tls_context.minimum_version == ssl.TLSVersion.TLSv1_2
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(str(cert))
    url = f"https://127.0.0.1:{server.server_address[1]}/metrics"
    with urllib.request.urlopen(url, timeout=5, context=ctx) as resp:
        assert resp.status == 200
        assert b"spi_" in resp.read()


@pytest.mark.skipif(not _have_openssl(), reason="openssl not available")
def test_tls_client_below_1_2_rejected(tmp_path, metrics_server):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-subj", "/CN=localhost",
         "-addext", "subjectAltName = IP:127.0.0.1, DNS:localhost"],
        check=True, capture_output=True, timeout=60)
    server = metrics_server(tls_cert=str(cert), tls_key=str(key))
    old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    old.check_hostname = False
    old.verify_mode = ssl.CERT_NONE
    old.maximum_version = ssl.TLSVersion.TLSv1_1
    url = f"https://127.0.0.1:{server.server_address[1]}/metrics"
    with pytest.raises(Exception):
        urllib.request.urlopen(url, timeout=5, context=old)
