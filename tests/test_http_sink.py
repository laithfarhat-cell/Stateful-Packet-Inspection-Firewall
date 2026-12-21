"""G6: HTTP event sink (implements docs/HTTP-INGEST.md).

A batched POST worker fanned out behind EventLog: 500 events / 1 s batches,
bounded queue with drop-oldest, exponential backoff with jitter, permanent
disable on 4xx (except 429), OFF by default, token from env only (the schema
must reject a `token` key in rules.yaml), spi_eventlog_events{stream="http_*"}
counters. All network tests run against a local stub HTTP server.
"""
import gzip
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from core.eventlog import EventLog
from core.interceptor import PacketInterceptor
from core.metrics import Metrics
from core.rule_engine import RuleEngine, RuleValidationError
from core.sink import HttpEventSink, resolve_sink_config


# --------------------------------------------------------------------------- stub
class StubIngest:
    """Local HTTP server that records every POSTed batch."""

    def __init__(self, status=200, delay=0.0):
        self.status = status
        self.delay = delay
        self.requests = []          # list of parsed JSON arrays
        self.auth_headers = []
        self._lock = threading.Lock()

        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(length)
                if self.headers.get("Content-Encoding") == "gzip":
                    raw = gzip.decompress(raw)
                batch = json.loads(raw)
                with stub._lock:
                    stub.requests.append(batch)
                    stub.auth_headers.append(self.headers.get("Authorization"))
                if stub.delay:
                    time.sleep(stub.delay)
                self.send_response(stub.status)
                self.end_headers()

            def log_message(self, *args):
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self._server.server_address[1]}/v1/ingest"

    @property
    def request_count(self):
        with self._lock:
            return len(self.requests)

    def all_events(self):
        with self._lock:
            return [ev for batch in self.requests for ev in batch]

    def close(self):
        self._server.shutdown()
        self._server.server_close()


def wait_until(cond, timeout=5.0, interval=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        time.sleep(interval)
    return cond()


@pytest.fixture
def stub():
    s = StubIngest()
    yield s
    s.close()


def metric_count(metrics, stream):
    text = metrics.render()
    needle = f'spi_eventlog_events{{stream="{stream}"}}'
    for line in text.splitlines():
        if line.startswith(needle + " "):
            return int(float(line.rsplit(" ", 1)[1]))
    return 0


def ev(i):
    return {"event": "packet_drop", "reason": "POLICY_DEFAULT_DENY", "n": i}


# ------------------------------------------------------------------ batching
def test_batches_are_posted_as_json_arrays(stub):
    metrics = Metrics()
    sink = HttpEventSink(stub.url, batch_events=50, batch_seconds=60,
                         metrics=metrics, backoff_base=0.01)
    for i in range(120):
        sink.offer(ev(i))
    # The two full batches (100 events) post immediately; the last 20 flush
    # when close() stops the worker.
    assert wait_until(lambda: sum(len(b) for b in stub.requests) >= 100)
    sink.close()
    batches = stub.requests
    assert sum(len(b) for b in batches) == 120
    assert all(len(b) <= 50 for b in batches), f"batch over limit: {[len(b) for b in batches]}"
    assert any(len(b) == 50 for b in batches), "full batches expected"
    assert metric_count(metrics, "http_sent") == 120
    assert 'spi_eventlog_events{stream="http_sent"}' in metrics.render()


def test_batch_age_flush(stub):
    """A partial batch is delivered after batch_seconds even without more events."""
    metrics = Metrics()
    sink = HttpEventSink(stub.url, batch_events=500, batch_seconds=0.1,
                         metrics=metrics, backoff_base=0.01)
    sink.offer(ev(1))
    assert wait_until(lambda: stub.request_count >= 1)
    sink.close()
    assert stub.requests[0] == [ev(1)]


# ------------------------------------------------------------------- retries
def test_503_retries_then_drops(stub):
    stub.status = 503
    metrics = Metrics()
    sink = HttpEventSink(stub.url, batch_events=10, batch_seconds=60,
                         metrics=metrics, attempts=3, backoff_base=0.01,
                         backoff_max=0.02)
    for i in range(10):
        sink.offer(ev(i))
    assert wait_until(lambda: stub.request_count >= 3)
    # Once the drop is counted the retry budget (attempts=3) is exhausted,
    # so a fourth attempt is structurally impossible -- no grace sleep.
    assert wait_until(lambda: metric_count(metrics, "http_dropped") == 10)
    sink.close()
    assert stub.request_count == 3, f"expected exactly 3 attempts, got {stub.request_count}"
    assert metric_count(metrics, "http_dropped") == 10
    assert metric_count(metrics, "http_sent") == 0


def test_401_disables_sink(stub):
    stub.status = 401
    metrics = Metrics()
    sink = HttpEventSink(stub.url, batch_events=5, batch_seconds=60,
                         metrics=metrics, attempts=3, backoff_base=0.01)
    for i in range(5):
        sink.offer(ev(i))
    assert wait_until(lambda: stub.request_count >= 1)
    assert wait_until(lambda: not sink.enabled), "401 must disable the sink"
    # Further events are refused without any network traffic: offer() on a
    # disabled sink returns synchronously (core/sink.py), so no wait is
    # needed before asserting that nothing new was POSTed.
    for i in range(10):
        sink.offer(ev(100 + i))
    sink.close()
    assert stub.request_count == 1, "disabled sink must not POST again"
    assert metric_count(metrics, "http_disabled") == 1
    assert metric_count(metrics, "http_dropped") == 5   # the refused batch


def test_429_is_retried_not_permanent(stub):
    """429 must NOT disable the sink (it is the documented retry exception)."""
    stub.status = 429
    metrics = Metrics()
    sink = HttpEventSink(stub.url, batch_events=5, batch_seconds=60,
                         metrics=metrics, attempts=2, backoff_base=0.01,
                         backoff_max=0.02)
    for i in range(5):
        sink.offer(ev(i))
    assert wait_until(lambda: stub.request_count >= 2)
    sink.close()
    assert sink.enabled, "429 must not disable the sink"
    assert metric_count(metrics, "http_disabled") == 0


# --------------------------------------------------------------- backpressure
def test_queue_full_drops_oldest_without_blocking():
    """offer() must never block: a full queue drops the oldest event and counts it."""
    metrics = Metrics()
    sink = HttpEventSink("http://127.0.0.1:1/never", batch_events=10,
                         batch_seconds=60, queue_size=4, metrics=metrics,
                         autostart=False)
    start = time.monotonic()
    for i in range(4):
        sink.offer(ev(i))
    sink.offer(ev(99))            # queue full -> oldest (ev(0)) dropped
    elapsed = time.monotonic() - start
    assert elapsed < 0.5, f"offer() blocked for {elapsed:.2f}s"
    assert metric_count(metrics, "http_dropped") == 1
    assert sink.queue_size == 4


# --------------------------------------------------------------- default off
def test_default_off_no_sink_configured():
    assert resolve_sink_config(None, cli_url=None, env={}) is None
    assert resolve_sink_config({"http": {"url": None}}, env={}) is None
    rules = RuleEngine([{"priority": 1, "protocol": "TCP", "action": "ACCEPT"}], "DROP")
    assert getattr(rules, "sinks", None) in (None, {})


def test_interceptor_without_sink_config_has_no_sink(tmp_path):
    fw = PacketInterceptor(RuleEngine([{"priority": 1, "protocol": "TCP",
                                        "action": "ACCEPT"}], "DROP"),
                           event_path=tmp_path / "e.json")
    assert fw.event_log.sink is None
    fw.inspect({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 1,
                "dst_port": 80, "protocol": "TCP", "direction": "INBOUND",
                "flags": 2, "seq": 1, "ack": 0, "window": 1, "payload_len": 0})
    fw.event_log.close()


# ------------------------------------------------------------------- config
def test_schema_rejects_token_key(tmp_path):
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        "default_policy: DROP\n"
        "sinks:\n"
        "  http:\n"
        "    url: http://127.0.0.1:9/ingest\n"
        "    token: supersecret\n", encoding="utf-8")
    with pytest.raises(RuleValidationError, match="SPI_SPECTRA_TOKEN"):
        RuleEngine.from_file(cfg)


def test_schema_rejects_non_http_url(tmp_path):
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        "default_policy: DROP\n"
        "sinks:\n"
        "  http:\n"
        "    url: ftp://collector.example/ingest\n", encoding="utf-8")
    with pytest.raises(RuleValidationError, match="http"):
        RuleEngine.from_file(cfg)


def test_schema_rejects_unknown_sink_key(tmp_path):
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        "default_policy: DROP\n"
        "sinks:\n"
        "  http:\n"
        "    url: http://127.0.0.1:9/ingest\n"
        "    batch_size: 10\n", encoding="utf-8")
    with pytest.raises(RuleValidationError, match="batch_size"):
        RuleEngine.from_file(cfg)


def test_schema_accepts_valid_sink_block(tmp_path):
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        "default_policy: DROP\n"
        "sinks:\n"
        "  http:\n"
        "    url: https://spectra.example/api/v1/ingest\n"
        "    batch_events: 100\n"
        "    batch_seconds: 0.5\n"
        "    queue_size: 128\n"
        "    timeout_seconds: 3\n", encoding="utf-8")
    engine = RuleEngine.from_file(cfg)
    http = engine.sinks["http"]
    assert http["url"] == "https://spectra.example/api/v1/ingest"
    assert http["batch_events"] == 100
    assert http["queue_size"] == 128


def test_resolve_precedence_cli_over_yaml_over_env():
    yaml_cfg = {"http": {"url": "http://yaml/ingest", "batch_events": 7}}
    env = {"SPI_SPECTRA_URL": "http://env/ingest", "SPI_SPECTRA_TOKEN": "tkn"}
    # SEC-4: remote cleartext http + token needs the explicit opt-out;
    # precedence itself is what this test checks.
    # CLI wins
    out = resolve_sink_config(yaml_cfg, cli_url="http://cli/ingest", env=env,
                              allow_insecure=True)
    assert out["http"]["url"] == "http://cli/ingest"
    assert out["http"]["batch_events"] == 7          # yaml tuning kept
    assert out["http"]["token"] == "tkn"             # token env-only
    # yaml wins over env
    out = resolve_sink_config(yaml_cfg, cli_url=None, env=env,
                              allow_insecure=True)
    assert out["http"]["url"] == "http://yaml/ingest"
    # env alone enables the sink
    out = resolve_sink_config(None, cli_url=None, env=env,
                              allow_insecure=True)
    assert out["http"]["url"] == "http://env/ingest"
    # nothing -> off
    assert resolve_sink_config(None, cli_url=None, env={}) is None


# ------------------------------------------------------------- integration
def test_token_sent_as_bearer_and_never_in_events(tmp_path, stub):
    metrics = Metrics()
    sink = HttpEventSink(stub.url, token="sekret-token", batch_events=5,
                         batch_seconds=60, metrics=metrics, backoff_base=0.01)
    log = EventLog(tmp_path / "e.jsonl", sink=sink, rate=0)
    for i in range(5):
        log.write(ev(i))
    log.close()   # closes file AND sink -> delivery completed
    assert wait_until(lambda: stub.request_count >= 1)
    assert stub.auth_headers[0] == "Bearer sekret-token"
    assert "sekret-token" not in (tmp_path / "e.jsonl").read_text(encoding="utf-8")
    # Events arrive as the existing ECS documents (no new schema).
    first = stub.all_events()[0]
    assert first["event"]["action"] == "drop"
    assert first["event"]["reason"] == "POLICY_DEFAULT_DENY"


def test_cli_sink_http_delivers_synthetic_events(stub, monkeypatch, tmp_path):
    import main as main_module
    events = tmp_path / "cli_events.jsonl"
    rc = main_module.main(["--mode", "replay", "--events", str(events),
                           "--sink-http", stub.url])
    assert rc == 0
    # main's finally closes the event log -> sink close flushed the queue.
    assert wait_until(lambda: stub.request_count >= 1)
    assert any(str(e.get("message", "")).startswith("packet_drop")
               for e in stub.all_events())
