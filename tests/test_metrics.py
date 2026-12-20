"""Part 3: Prometheus /metrics endpoint and metric families."""
import urllib.request

from core.interceptor import PacketInterceptor
from core.metrics import Metrics, start_metrics_server
from core.rule_engine import RuleEngine


def make_fw(tmp_path):
    rules = RuleEngine([{"priority": 1, "protocol": "TCP", "dst_port": [22],
                         "state": "NEW", "action": "ACCEPT"}], "DROP")
    return PacketInterceptor(rules, event_path=tmp_path / "events.json")


def syn(**kw):
    p = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 40000, "dst_port": 80,
         "protocol": "TCP", "direction": "INBOUND", "flags": 2, "seq": 100,
         "ack": 0, "window": 65535, "payload_len": 0}
    p.update(kw)
    return p


def test_packets_by_verdict_and_reason(tmp_path):
    fw = make_fw(tmp_path)
    fw.inspect(syn())                       # policy drop
    fw.inspect(syn(dst_port=22))            # accepted
    text = fw.metrics.render()
    assert 'spi_packets_total{reason="POLICY_DEFAULT_DENY",verdict="DROP"} 1' in text
    assert 'spi_packets_total{reason="none",verdict="ACCEPT"} 1' in text


def test_rule_hit_counters(tmp_path):
    fw = make_fw(tmp_path)
    fw.inspect(syn(dst_port=22, src_port=40001))
    fw.inspect(syn(dst_port=22, src_port=40002))
    text = fw.metrics.render()
    assert 'spi_rule_hits_total{rule="0"} 2' in text
    # Default-policy packets do not increment rule hits.
    assert 'rule="1"' not in text


def test_conntrack_size_by_state(tmp_path):
    fw = make_fw(tmp_path)
    fw.inspect(syn())  # denied -> no flow
    fw.inspect(syn(dst_port=22))
    text = fw.metrics.render()
    assert 'spi_conntrack_flows{state="SYN_SENT"} 1' in text
    # Early-drop counter is exposed as a gauge.
    assert "# TYPE spi_conntrack_early_drops gauge" in text


def test_inspect_latency_histogram(tmp_path):
    fw = make_fw(tmp_path)
    for _ in range(5):
        fw.inspect(syn(dst_port=22))
    text = fw.metrics.render()
    assert "# TYPE spi_inspect_duration_seconds histogram" in text
    assert "spi_inspect_duration_seconds_count 5" in text
    assert 'spi_inspect_duration_seconds_bucket{le="+Inf"} 5' in text


def test_metrics_endpoint_serves_text(tmp_path):
    fw = make_fw(tmp_path)
    fw.inspect(syn())
    server = start_metrics_server(fw.metrics, host="127.0.0.1", port=0)
    try:
        port = server.server_address[1]
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as resp:
            assert resp.status == 200
            body = resp.read().decode()
        assert "spi_packets_total" in body
        assert "# TYPE" in body
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
            assert resp.status == 200
    finally:
        server.shutdown()
        server.server_close()


def test_metrics_registry_unit():
    m = Metrics()
    m.inc("x_total", a="1")
    m.inc("x_total", a="1", b="2")
    m.observe("h_seconds", 0.002)
    m.register_gauge("g", lambda: {"state=\"up\"": 3.0})
    text = m.render()
    assert 'x_total{a="1"} 1' in text
    assert 'x_total{a="1",b="2"} 1' in text
    assert 'g{state="up"} 3' in text
    assert "h_seconds_count 1" in text
