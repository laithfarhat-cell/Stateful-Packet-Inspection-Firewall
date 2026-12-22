"""Part 3: live-mode crash policy -- fail-open / fail-closed (default)."""

from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine

RULES = RuleEngine([{"priority": 1, "protocol": "TCP", "dst_port": [22],
                     "state": "NEW", "action": "ACCEPT"}], "DROP")


def make_fw(tmp_path, **kw):
    return PacketInterceptor(RULES, event_path=tmp_path / "events.json", **kw)


def syn(**kw):
    p = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 40000, "dst_port": 22,
         "protocol": "TCP", "direction": "INBOUND", "flags": 2, "seq": 100,
         "ack": 0, "window": 65535, "payload_len": 0}
    p.update(kw)
    return p


def crash_the_policy(fw, monkeypatch):
    def boom(packet, state):
        raise RuntimeError("simulated crash in rule evaluation")
    monkeypatch.setattr(fw.rules, "evaluate", boom)


def test_fail_closed_default_drops_on_crash(tmp_path, monkeypatch):
    fw = make_fw(tmp_path)
    assert fw.fail_open is False
    crash_the_policy(fw, monkeypatch)
    result = fw.inspect(syn())
    assert result["verdict"] == "DROP"
    assert result["reason"] == "INTERNAL_ERROR"
    assert fw.events[-1]["reason"] == "INTERNAL_ERROR"


def test_fail_open_accepts_on_crash(tmp_path, monkeypatch):
    fw = make_fw(tmp_path, fail_open=True)
    crash_the_policy(fw, monkeypatch)
    result = fw.inspect(syn())
    assert result["verdict"] == "ACCEPT"
    assert result["reason"] == "INTERNAL_ERROR"
    assert fw.events[-1]["reason"] == "INTERNAL_ERROR"
    assert fw.events[-1]["event"] == "INTERNAL_ERROR"


def test_fail_open_still_drops_malformed(tmp_path):
    """fail-open covers processing crashes, not undecodable input."""
    fw = make_fw(tmp_path, fail_open=True)
    result = fw.inspect(object())
    assert result["verdict"] == "DROP"
    assert result["reason"] == "MALFORMED_PACKET"


def test_fail_open_does_not_change_policy_decisions(tmp_path):
    fw = make_fw(tmp_path, fail_open=True)
    # A normal policy denial is still a denial.
    denied = fw.inspect(syn(dst_port=80))
    assert denied["verdict"] == "DROP"
    assert denied["reason"] == "POLICY_DEFAULT_DENY"
    # A normal accept is still an accept.
    assert fw.inspect(syn(src_port=40001))["verdict"] == "ACCEPT"


def test_internal_error_event_written(tmp_path, monkeypatch):
    fw = make_fw(tmp_path, fail_open=True)
    crash_the_policy(fw, monkeypatch)
    fw.inspect(syn())
    fw.event_log.close()
    with open(tmp_path / "events.json", encoding="utf-8") as fh:
        lines = [l for l in fh.read().splitlines() if l.strip()]
    last = __import__("json").loads(lines[-1])
    assert last["event"]["action"] == "INTERNAL_ERROR"
