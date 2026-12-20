"""Part 3: audit (dry-run) mode -- evaluate and log, but always ACCEPT."""
from scapy.all import IP, TCP, Ether, wrpcap

from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine

DENY = RuleEngine([], "DROP")
ALLOW = RuleEngine([{"priority": 1, "protocol": "any", "state": "NEW", "action": "ACCEPT"}], "DROP")


def syn(**kw):
    p = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 40000, "dst_port": 80,
         "protocol": "TCP", "direction": "INBOUND", "flags": 2, "seq": 100,
         "ack": 0, "window": 65535, "payload_len": 0}
    p.update(kw)
    return p


def test_audit_accepts_would_drop_new_flow(tmp_path):
    fw = PacketInterceptor(DENY, event_path=tmp_path / "events.json", audit=True)
    result = fw.inspect(syn())
    assert result["verdict"] == "ACCEPT"
    assert result["would_verdict"] == "DROP"
    assert result["reason"] == "POLICY_DEFAULT_DENY"
    # The would-drop is still logged, flagged as audit.
    assert fw.events[0]["reason"] == "POLICY_DEFAULT_DENY"
    assert fw.events[0]["audit"] is True
    # Audit mode does not install state for would-dropped flows.
    assert len(fw.table) == 0


def test_audit_keeps_accepted_verdicts(tmp_path):
    fw = PacketInterceptor(ALLOW, event_path=tmp_path / "events.json", audit=True)
    result = fw.inspect(syn())
    assert result["verdict"] == "ACCEPT"
    assert "would_verdict" not in result
    assert len(fw.table) == 1


def test_audit_off_by_default(tmp_path):
    fw = PacketInterceptor(DENY, event_path=tmp_path / "events.json")
    result = fw.inspect(syn())
    assert result["verdict"] == "DROP"
    assert "would_verdict" not in result


def test_audit_accepts_malformed_but_logs_it(tmp_path):
    fw = PacketInterceptor(DENY, event_path=tmp_path / "events.json", audit=True)
    result = fw.inspect(object())  # not a packet at all
    assert result["verdict"] == "ACCEPT"
    assert result["would_verdict"] == "DROP"
    assert result["reason"] == "MALFORMED_PACKET"
    assert fw.events[0]["reason"] == "MALFORMED_PACKET"


def test_audit_replay_end_to_end(tmp_path):
    """Replay in audit mode: policy-denied packets pass through but are logged."""
    fw = PacketInterceptor(DENY, event_path=tmp_path / "events.json", audit=True)
    pcap = tmp_path / "audit.pcap"
    wrpcap(str(pcap), [
        Ether() / IP(src="198.51.100.7", dst="10.0.0.10") /
        TCP(sport=54321, dport=3333, flags="S", seq=1),
    ])
    results = fw.replay_pcap(str(pcap))
    assert results[0]["verdict"] == "ACCEPT"
    assert results[0]["would_verdict"] == "DROP"
    fw.event_log.close()
    assert (tmp_path / "events.json").exists()
