"""Part 3: port-scan detection with sliding window and auto-expiring source block."""
import pytest

from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine, RuleValidationError

DENY = RuleEngine([], "DROP")


def scan_cfg(window=10.0, ports=5, block=0.0):
    return {"scan_detection": {"window_seconds": window, "distinct_ports": ports,
                               "block_seconds": block}}


def make_fw(tmp_path, cfg, clock=None, rules=None):
    engine = RuleEngine(rules or [{"priority": 1, "protocol": "any", "state": "NEW",
                                   "action": "ACCEPT"}], "DROP",
                        scan=cfg.get("scan_detection"))
    kwargs = {"event_path": tmp_path / "events.json"}
    if clock is not None:
        kwargs["clock"] = clock
    return PacketInterceptor(engine, **kwargs)


def syn(src, dport, sport=40000):
    return {"src_ip": src, "dst_ip": "10.0.0.10", "src_port": sport, "dst_port": dport,
            "protocol": "TCP", "direction": "INBOUND", "flags": 2, "seq": 1,
            "ack": 0, "window": 65535, "payload_len": 0}


def test_scan_event_after_distinct_port_threshold(tmp_path):
    now = [0.0]
    fw = make_fw(tmp_path, scan_cfg(ports=5), clock=lambda: now[0])
    for port in (21, 22, 23, 24):
        fw.inspect(syn("198.51.100.7", port))
    assert not any(e.get("event") == "PORT_SCAN_SUSPECTED" for e in fw.events)
    now[0] += 1.0
    fw.inspect(syn("198.51.100.7", 25))  # 5th distinct port
    scans = [e for e in fw.events if e.get("event") == "PORT_SCAN_SUSPECTED"]
    assert len(scans) == 1
    assert scans[0]["src_ip"] == "198.51.100.7"
    assert scans[0]["distinct_ports"] == 5
    # The packets themselves are still judged by policy (ALLOW engine here).
    assert fw.events[-1]["event"] == "PORT_SCAN_SUSPECTED"


def test_repeats_to_same_port_do_not_trigger(tmp_path):
    fw = make_fw(tmp_path, scan_cfg(ports=5))
    for i in range(20):
        fw.inspect(syn("198.51.100.7", 80, sport=40000 + i))
    assert not any(e.get("event") == "PORT_SCAN_SUSPECTED" for e in fw.events)


def test_window_slides(tmp_path):
    now = [0.0]
    fw = make_fw(tmp_path, scan_cfg(window=5.0, ports=4), clock=lambda: now[0])
    fw.inspect(syn("198.51.100.7", 1000))
    now[0] += 3.0
    fw.inspect(syn("198.51.100.7", 1001))
    now[0] += 3.0  # port 1000 falls out of the 5s window
    fw.inspect(syn("198.51.100.7", 1002))
    now[0] += 3.0  # port 1001 falls out too
    fw.inspect(syn("198.51.100.7", 1003))
    # Only ports 1002/1003 (and maybe 1001) are in the window: never 4 distinct.
    assert not any(e.get("event") == "PORT_SCAN_SUSPECTED" for e in fw.events)


def test_block_expires(tmp_path):
    now = [0.0]
    fw = make_fw(tmp_path, scan_cfg(ports=3, block=60.0), clock=lambda: now[0])
    fw.inspect(syn("198.51.100.7", 1001))
    fw.inspect(syn("198.51.100.7", 1002))
    fw.inspect(syn("198.51.100.7", 1003))  # threshold -> block starts
    assert any(e.get("event") == "PORT_SCAN_SUSPECTED" for e in fw.events)
    blocked = fw.inspect(syn("198.51.100.7", 4444))
    assert blocked["verdict"] == "DROP"
    assert blocked["reason"] == "SOURCE_BLOCKED"
    assert fw.events[-1]["reason"] == "SOURCE_BLOCKED"
    # Other sources are unaffected.
    assert fw.inspect(syn("198.51.100.8", 4444))["verdict"] == "ACCEPT"
    # After the block duration the source may open new connections again.
    now[0] += 61.0
    assert fw.inspect(syn("198.51.100.7", 5555))["verdict"] == "ACCEPT"


def test_established_flow_unaffected_by_block(tmp_path):
    now = [0.0]
    fw = make_fw(tmp_path, scan_cfg(ports=3, block=3600.0), clock=lambda: now[0])
    # Complete a handshake first.
    assert fw.inspect(syn("198.51.100.7", 80))["verdict"] == "ACCEPT"
    assert fw.inspect({"src_ip": "10.0.0.10", "dst_ip": "198.51.100.7", "src_port": 80,
                       "dst_port": 40000, "protocol": "TCP", "direction": "INBOUND",
                       "flags": 18, "seq": 900, "ack": 2})["verdict"] == "ACCEPT"
    assert fw.inspect({"src_ip": "198.51.100.7", "dst_ip": "10.0.0.10", "src_port": 40000,
                       "dst_port": 80, "protocol": "TCP", "direction": "INBOUND",
                       "flags": 16, "seq": 2, "ack": 901})["verdict"] == "ACCEPT"
    # Now scan and get blocked.
    fw.inspect(syn("198.51.100.7", 1001, sport=41001))
    fw.inspect(syn("198.51.100.7", 1002, sport=41002))
    fw.inspect(syn("198.51.100.7", 1003, sport=41003))
    assert fw.inspect(syn("198.51.100.7", 1004, sport=41004))["reason"] == "SOURCE_BLOCKED"
    # Data on the established flow still passes.
    data = fw.inspect({"src_ip": "198.51.100.7", "dst_ip": "10.0.0.10", "src_port": 40000,
                       "dst_port": 80, "protocol": "TCP", "direction": "INBOUND",
                       "flags": 24, "seq": 2, "ack": 901, "payload_len": 10})
    assert data["verdict"] == "ACCEPT", data


def test_scan_detection_disabled(tmp_path):
    now = [0.0]
    fw = make_fw(tmp_path, {"scan_detection": False}, clock=lambda: now[0])
    for port in range(1000, 1030):
        fw.inspect(syn("198.51.100.7", port, sport=40000 + port))
    assert not any(e.get("event") == "PORT_SCAN_SUSPECTED" for e in fw.events)


def test_scan_config_validation(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text("default_policy: DROP\nscan_detection:\n  window_secondz: 5\nrules: []\n", encoding="utf-8")
    with pytest.raises(RuleValidationError) as exc:
        RuleEngine.from_file(path)
    assert "window_secondz" in str(exc.value)

    path.write_text("default_policy: DROP\nscan_detection:\n  distinct_ports: 0\nrules: []\n", encoding="utf-8")
    with pytest.raises(RuleValidationError):
        RuleEngine.from_file(path)

    path.write_text("default_policy: DROP\nscan_detection:\n  distinct_ports: 10\nrules: []\n", encoding="utf-8")
    engine = RuleEngine.from_file(path)
    assert engine.scan.window_seconds == 10.0  # default window
    assert engine.scan.distinct_ports == 10
    assert engine.scan.block_seconds == 0.0
