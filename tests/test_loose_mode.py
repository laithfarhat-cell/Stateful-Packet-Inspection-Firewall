"""Part 2.3: optional mid-stream pickup (nf_conntrack_tcp_loose semantics).

Flows that started before the firewall were always OUT_OF_STATE. Loose mode (off by
default) adopts in-flight TCP segments with an ACK flag as ESTABLISHED, like Linux
nf_conntrack with tcp_loose=1. Illegal flags, SYN-only and RST packets are still
rejected; policy still applies to genuinely new SYNs.
"""
from pathlib import Path

import pytest

from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine, RuleValidationError

REPO_ROOT = Path(__file__).resolve().parents[1]
ALLOW = RuleEngine([{"priority": 1, "protocol": "any", "state": "NEW", "action": "ACCEPT"}], "DROP")


def pkt(**kwargs):
    p = dict(src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=40000, dst_port=80,
             protocol="TCP", direction="INBOUND", flags=0, seq=0, ack=0,
             window=65535, payload_len=0)
    p.update(kwargs)
    return p


def make_fw(tmp_path, tcp_loose=False, rules=None):
    return PacketInterceptor(rules or ALLOW, event_path=tmp_path / "events.json",
                             tcp_loose=tcp_loose)


def test_midstream_dropped_when_loose_off(tmp_path):
    fw = make_fw(tmp_path, tcp_loose=False)
    # In-flight data segment from a flow that started before the firewall.
    result = fw.inspect(pkt(flags=24, seq=5000, ack=100, payload_len=100))
    assert result["verdict"] == "DROP"
    assert result["reason"] == "OUT_OF_STATE"
    assert len(fw.table) == 0


def test_loose_mode_adopts_midstream_segment(tmp_path):
    fw = make_fw(tmp_path, tcp_loose=True)
    # First packet seen is server data from an established download.
    result = fw.inspect(pkt(src_ip="10.0.0.2", dst_ip="10.0.0.1", src_port=80,
                            dst_port=40000, direction="OUTBOUND",
                            flags=24, seq=9000, ack=101, payload_len=100))
    assert result["verdict"] == "ACCEPT", result
    assert result["connection_state"] == "ESTABLISHED"
    flow = fw.table.snapshot()[0]
    assert flow.state == "ESTABLISHED"
    assert flow.directions[True].expected_seq == 9100
    # The peer's ACK is accepted as part of the adopted flow.
    ack = fw.inspect(pkt(flags=16, seq=101, ack=9100))
    assert ack["verdict"] == "ACCEPT"
    # More data in-sequence is accepted.
    data = fw.inspect(pkt(src_ip="10.0.0.2", dst_ip="10.0.0.1", src_port=80,
                          dst_port=40000, direction="OUTBOUND",
                          flags=24, seq=9100, ack=101, payload_len=50))
    assert data["verdict"] == "ACCEPT"


def test_loose_mode_still_rejects_illegal_flags_and_syn(tmp_path):
    fw = make_fw(tmp_path, tcp_loose=True)
    # NULL / XMAS still rejected before any pickup logic.
    assert fw.inspect(pkt(flags=0))["reason"] == "INVALID_FLAGS"
    assert fw.inspect(pkt(flags=0x29))["reason"] == "INVALID_FLAGS"
    # A fresh SYN is still NEW and goes through policy (default deny here).
    strict = make_fw(tmp_path, tcp_loose=True, rules=RuleEngine([], "DROP"))
    assert strict.inspect(pkt(flags=2, seq=1))["verdict"] == "DROP"
    # RST for an unknown flow is not adopted.
    assert fw.inspect(pkt(flags=4, seq=1))["reason"] == "OUT_OF_STATE"


def test_tcp_loose_config_from_rules_yaml(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text("default_policy: DROP\ntcp_loose: true\nrules: []\n", encoding="utf-8")
    engine = RuleEngine.from_file(path)
    assert engine.tcp_loose is True
    fw = PacketInterceptor(engine, event_path=tmp_path / "e.json")
    assert fw.tcp_loose is True
    # Explicit constructor arg overrides the file.
    fw2 = PacketInterceptor(engine, event_path=tmp_path / "e.json", tcp_loose=False)
    assert fw2.tcp_loose is False


def test_tcp_loose_defaults_off_and_validates(tmp_path):
    engine = RuleEngine.from_file(REPO_ROOT / "rules.yaml")
    assert engine.tcp_loose is False
    path = tmp_path / "bad.yaml"
    path.write_text("default_policy: DROP\ntcp_loose: maybe\nrules: []\n", encoding="utf-8")
    with pytest.raises(RuleValidationError) as exc:
        RuleEngine.from_file(path)
    assert "tcp_loose" in str(exc.value)
