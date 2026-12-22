"""Part 3: SYN-flood protection, hard table limit with early-drop, NEW-conn rate limit.

Drop reasons introduced: HALF_OPEN_LIMIT, TABLE_FULL, RATE_LIMITED.
"""
import pytest

from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine, RuleValidationError

ALLOW = RuleEngine([{"priority": 1, "protocol": "any", "state": "NEW", "action": "ACCEPT"}], "DROP")


def engine_with_limits(**limits):
    return RuleEngine([{"priority": 1, "protocol": "any", "state": "NEW", "action": "ACCEPT"}],
                      "DROP", limits=limits)


def syn(src, sport, dst="192.0.2.10", dport=80, seq=100):
    return {"src_ip": src, "dst_ip": dst, "src_port": sport, "dst_port": dport,
            "protocol": "TCP", "direction": "OUTBOUND", "flags": 2, "seq": seq,
            "ack": 0, "window": 65535, "payload_len": 0}


def make_fw(tmp_path, limits, clock=None):
    engine = engine_with_limits(**limits)
    kwargs = {"event_path": tmp_path / "events.json"}
    if clock is not None:
        kwargs["clock"] = clock
    return PacketInterceptor(engine, **kwargs)


def test_half_open_per_source_limit(tmp_path):
    fw = make_fw(tmp_path, {"max_half_open_per_source": 2, "max_flows": 0})
    assert fw.inspect(syn("203.0.113.1", 40001))["verdict"] == "ACCEPT"
    assert fw.inspect(syn("203.0.113.1", 40002))["verdict"] == "ACCEPT"
    third = fw.inspect(syn("203.0.113.1", 40003))
    assert third["verdict"] == "DROP"
    assert third["reason"] == "HALF_OPEN_LIMIT"
    assert fw.events[-1]["reason"] == "HALF_OPEN_LIMIT"
    # A different source is unaffected.
    assert fw.inspect(syn("203.0.113.2", 40001))["verdict"] == "ACCEPT"


def test_half_open_global_limit(tmp_path):
    fw = make_fw(tmp_path, {"max_half_open_global": 2, "max_flows": 0})
    assert fw.inspect(syn("203.0.113.1", 40001))["verdict"] == "ACCEPT"
    assert fw.inspect(syn("203.0.113.2", 40001))["verdict"] == "ACCEPT"
    third = fw.inspect(syn("203.0.113.3", 40001))
    assert third["verdict"] == "DROP"
    assert third["reason"] == "HALF_OPEN_LIMIT"


def test_established_flow_frees_half_open_slot(tmp_path):
    fw = make_fw(tmp_path, {"max_half_open_per_source": 1, "max_flows": 0})
    assert fw.inspect(syn("203.0.113.1", 40001))["verdict"] == "ACCEPT"
    blocked = fw.inspect(syn("203.0.113.1", 40002))
    assert blocked["reason"] == "HALF_OPEN_LIMIT"
    # Complete the handshake -> no longer half-open -> slot freed.
    assert fw.inspect({"src_ip": "192.0.2.10", "dst_ip": "203.0.113.1", "src_port": 80,
                       "dst_port": 40001, "protocol": "TCP", "direction": "INBOUND",
                       "flags": 18, "seq": 900, "ack": 101})["verdict"] == "ACCEPT"
    assert fw.inspect({"src_ip": "203.0.113.1", "dst_ip": "192.0.2.10", "src_port": 40001,
                       "dst_port": 80, "protocol": "TCP", "direction": "OUTBOUND",
                       "flags": 16, "seq": 101, "ack": 901})["verdict"] == "ACCEPT"
    assert fw.table.half_open("203.0.113.1") == 0
    assert fw.inspect(syn("203.0.113.1", 40002))["verdict"] == "ACCEPT"


def test_table_full_early_drops_oldest_half_open(tmp_path):
    fw = make_fw(tmp_path, {"max_flows": 3, "max_half_open_per_source": 0,
                            "max_half_open_global": 0})
    assert fw.inspect(syn("203.0.113.1", 40001, seq=1))["verdict"] == "ACCEPT"
    assert fw.inspect(syn("203.0.113.2", 40001, seq=2))["verdict"] == "ACCEPT"
    assert fw.inspect(syn("203.0.113.3", 40001, seq=3))["verdict"] == "ACCEPT"
    assert len(fw.table) == 3
    # Table is full of half-open flows: the oldest is evicted for the new SYN.
    assert fw.inspect(syn("203.0.113.4", 40001, seq=4))["verdict"] == "ACCEPT"
    assert len(fw.table) == 3
    assert fw.table.lookup("203.0.113.1", "192.0.2.10", 40001, 80, "TCP") is None
    assert fw.table.early_drops == 1


def test_table_full_drops_when_no_half_open_to_evict(tmp_path):
    fw = make_fw(tmp_path, {"max_flows": 2, "max_half_open_per_source": 0,
                            "max_half_open_global": 0})
    # Two established flows fill the table.
    for i, src in enumerate(("203.0.113.1", "203.0.113.2")):
        assert fw.inspect(syn(src, 40001, seq=10 + i))["verdict"] == "ACCEPT"
        assert fw.inspect({"src_ip": "192.0.2.10", "dst_ip": src, "src_port": 80,
                           "dst_port": 40001, "protocol": "TCP", "direction": "INBOUND",
                           "flags": 18, "seq": 900, "ack": 11 + i})["verdict"] == "ACCEPT"
        assert fw.inspect({"src_ip": src, "dst_ip": "192.0.2.10", "src_port": 40001,
                           "dst_port": 80, "protocol": "TCP", "direction": "OUTBOUND",
                           "flags": 16, "seq": 11 + i, "ack": 901})["verdict"] == "ACCEPT"
    assert len(fw.table) == 2
    blocked = fw.inspect(syn("203.0.113.3", 40001))
    assert blocked["verdict"] == "DROP"
    assert blocked["reason"] == "TABLE_FULL"
    assert fw.events[-1]["reason"] == "TABLE_FULL"


def test_rate_limit_per_source_token_bucket(tmp_path):
    now = [1000.0]
    fw = make_fw(tmp_path, {"max_flows": 0, "max_half_open_per_source": 0,
                            "max_half_open_global": 0,
                            "rate_limit": {"rate": 2, "burst": 2}},
                 clock=lambda: now[0])
    assert fw.inspect(syn("203.0.113.1", 40001))["verdict"] == "ACCEPT"
    assert fw.inspect(syn("203.0.113.1", 40002))["verdict"] == "ACCEPT"
    third = fw.inspect(syn("203.0.113.1", 40003))
    assert third["verdict"] == "DROP"
    assert third["reason"] == "RATE_LIMITED"
    assert fw.events[-1]["reason"] == "RATE_LIMITED"
    # Other sources unaffected.
    assert fw.inspect(syn("203.0.113.2", 40001))["verdict"] == "ACCEPT"
    # After 1s two tokens refill.
    now[0] += 1.0
    assert fw.inspect(syn("203.0.113.1", 40004))["verdict"] == "ACCEPT"
    assert fw.inspect(syn("203.0.113.1", 40005))["verdict"] == "ACCEPT"
    assert fw.inspect(syn("203.0.113.1", 40006))["verdict"] == "DROP"


def test_rate_limit_disabled_by_default(tmp_path):
    fw = PacketInterceptor(ALLOW, event_path=tmp_path / "events.json")
    for port in range(40000, 40050):
        assert fw.inspect(syn("203.0.113.9", port))["verdict"] == "ACCEPT"


def test_limits_schema_validation(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text("default_policy: DROP\nlimits:\n  max_flowz: 10\nrules: []\n", encoding="utf-8")
    with pytest.raises(RuleValidationError) as exc:
        RuleEngine.from_file(path)
    assert "max_flowz" in str(exc.value)

    path.write_text("default_policy: DROP\nlimits:\n  max_flows: -5\nrules: []\n", encoding="utf-8")
    with pytest.raises(RuleValidationError):
        RuleEngine.from_file(path)

    path.write_text("default_policy: DROP\nlimits:\n  rate_limit:\n    rate: 10\n    burst: 0\nrules: []\n", encoding="utf-8")
    with pytest.raises(RuleValidationError) as exc:
        RuleEngine.from_file(path)
    assert "burst" in str(exc.value)

    path.write_text("default_policy: DROP\nlimits:\n  rate_limit:\n    rate: 10\n    burst: 5\nrules: []\n", encoding="utf-8")
    engine = RuleEngine.from_file(path)
    assert engine.limits.rate == 10
    assert engine.limits.burst == 5


def test_shipped_rules_have_defaults():
    from pathlib import Path
    engine = RuleEngine.from_file(Path(__file__).resolve().parents[1] / "rules.yaml")
    assert engine.limits.max_flows == 65536
    assert engine.limits.max_half_open_per_source == 128
    assert engine.limits.rate == 0.0
