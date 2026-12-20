"""Parts 2.4 and 2.5: ICMP errors quoting a tracked flow are RELATED; drop events
log icmp_type/icmp_code/icmp_id instead of null ports.

Before the fix ICMP destination-unreachable / time-exceeded / frag-needed messages
were dropped as OUT_OF_STATE (breaking path-MTU discovery), and drop events logged
src_port/dst_port: null for ICMP.
"""
from pathlib import Path

from scapy.all import Ether, IP, UDP, IPv6, ICMP, ICMPv6EchoRequest, wrpcap
from scapy.layers.inet6 import ICMPv6DestUnreach

from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine

REPO_ROOT = Path(__file__).resolve().parents[1]
SHIPPED_RULES = REPO_ROOT / "rules.yaml"


def make_fw(tmp_path, rules=None):
    engine = rules or RuleEngine.from_file(SHIPPED_RULES)
    return PacketInterceptor(engine, event_path=tmp_path / "events.json")


def test_icmp_frag_needed_quoting_flow_is_related(tmp_path):
    """Path-MTU discovery: ICMP frag-needed quoting our outbound flow -> ACCEPT."""
    fw = make_fw(tmp_path)
    # Outbound DNS query creates the flow (rule 30 accepts OUTBOUND NEW).
    query = {"src_ip": "10.0.0.10", "dst_ip": "8.8.8.8", "src_port": 50000,
             "dst_port": 53, "protocol": "UDP"}
    assert fw.inspect(query)["verdict"] == "ACCEPT"

    # Router sends ICMP dest-unreachable / fragmentation-needed quoting that flow.
    error = {
        "src_ip": "192.0.2.254", "dst_ip": "10.0.0.10", "protocol": "ICMP",
        "icmp_type": 3, "icmp_code": 4, "icmp_id": 0,
        "inner_src_ip": "10.0.0.10", "inner_dst_ip": "8.8.8.8",
        "inner_protocol": "UDP", "inner_sport": 50000, "inner_dport": 53,
    }
    result = fw.inspect(error)
    assert result["verdict"] == "ACCEPT", result
    assert result["connection_state"] == "RELATED"
    assert result["state"] == "RELATED"
    assert fw.events == []


def test_icmp_time_exceeded_quoting_flow_is_related(tmp_path):
    fw = make_fw(tmp_path)
    assert fw.inspect({"src_ip": "10.0.0.10", "dst_ip": "8.8.8.8", "src_port": 50001,
                       "dst_port": 53, "protocol": "UDP"})["verdict"] == "ACCEPT"
    error = {"src_ip": "192.0.2.254", "dst_ip": "10.0.0.10", "protocol": "ICMP",
             "icmp_type": 11, "icmp_code": 0,
             "inner_src_ip": "10.0.0.10", "inner_dst_ip": "8.8.8.8",
             "inner_protocol": "UDP", "inner_sport": 50001, "inner_dport": 53}
    assert fw.inspect(error)["connection_state"] == "RELATED"


def test_icmp_error_without_matching_flow_is_dropped(tmp_path):
    fw = make_fw(tmp_path)
    error = {"src_ip": "198.51.100.9", "dst_ip": "10.0.0.10", "protocol": "ICMP",
             "icmp_type": 3, "icmp_code": 1,
             "inner_src_ip": "10.0.0.99", "inner_dst_ip": "203.0.113.7",
             "inner_protocol": "TCP", "inner_sport": 1234, "inner_dport": 443}
    result = fw.inspect(error)
    assert result["verdict"] == "DROP"
    assert result["reason"] == "POLICY_DEFAULT_DENY"


def test_scapy_icmp_error_end_to_end(tmp_path):
    """ICMP error dissected from a PCAP quotes the flow via its inner IP header."""
    fw = make_fw(tmp_path)
    pcap = tmp_path / "pmtud.pcap"
    wrpcap(str(pcap), [
        Ether() / IP(src="10.0.0.10", dst="8.8.8.8") / UDP(sport=51000, dport=53) / (b"\x00" * 12),
        Ether() / IP(src="192.0.2.254", dst="10.0.0.10") /
        ICMP(type=3, code=4) /
        (IP(src="10.0.0.10", dst="8.8.8.8") / UDP(sport=51000, dport=53)),
    ])
    results = fw.replay_pcap(str(pcap))
    assert results[0]["verdict"] == "ACCEPT"
    assert results[1]["verdict"] == "ACCEPT", results[1]
    assert results[1]["connection_state"] == "RELATED"


def test_icmpv6_error_quoting_flow_is_related(tmp_path):
    fw = make_fw(tmp_path)
    assert fw.inspect({"src_ip": "2001:db8::10", "dst_ip": "2001:4860:4860::8888",
                       "src_port": 52000, "dst_port": 53, "protocol": "UDP",
                       "direction": "OUTBOUND"})["verdict"] == "ACCEPT"
    error = {"src_ip": "fe80::1", "dst_ip": "2001:db8::10", "protocol": "ICMPV6",
             "icmp_type": 1, "icmp_code": 0,
             "inner_src_ip": "2001:db8::10", "inner_dst_ip": "2001:4860:4860::8888",
             "inner_protocol": "UDP", "inner_sport": 52000, "inner_dport": 53}
    result = fw.inspect(error)
    assert result["verdict"] == "ACCEPT", result
    assert result["connection_state"] == "RELATED"


def test_drop_event_logs_icmp_fields_not_null_ports(tmp_path):
    """2.5: ICMP drop events carry icmp_type/icmp_code/icmp_id, no null ports."""
    fw = make_fw(tmp_path, rules=RuleEngine([], "DROP"))
    result = fw.inspect({"src_ip": "8.8.8.8", "dst_ip": "10.0.0.10", "protocol": "ICMP",
                         "icmp_type": 8, "icmp_code": 0, "icmp_id": 5, "icmp_seq": 9})
    assert result["verdict"] == "DROP"
    assert len(fw.events) == 1
    event = fw.events[0]
    assert event["icmp_type"] == 8
    assert event["icmp_code"] == 0
    assert event["icmp_id"] == 5
    assert "src_port" not in event, event
    assert "dst_port" not in event, event
    assert event["protocol"] == "ICMP"
