"""Regression tests: direction must be derived from internal_networks (bug 1.2).

Before the fix normalize() hard-coded direction="INBOUND" for every scapy packet, so
rules with direction: OUTBOUND could never match and outbound DNS/ping was dropped by
the default policy.
"""
from pathlib import Path

from scapy.all import ICMP, IP, TCP, UDP, Ether, wrpcap

from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine

REPO_ROOT = Path(__file__).resolve().parents[1]
SHIPPED_RULES = REPO_ROOT / "rules.yaml"


def test_shipped_rules_verdicts_on_replay(tmp_path):
    """The same PCAP must give correct verdicts with the shipped rules.yaml."""
    rules = RuleEngine.from_file(SHIPPED_RULES)
    pcap = tmp_path / "direction.pcap"
    wrpcap(str(pcap), [
        # 0. outbound DNS query (LAN -> resolver): must be ACCEPT via OUTBOUND rule
        Ether() / IP(src="10.0.0.10", dst="8.8.8.8") / UDP(sport=53000, dport=53) / b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01",
        # 1. DNS reply: ESTABLISHED fast path
        Ether() / IP(src="8.8.8.8", dst="10.0.0.10") / UDP(sport=53, dport=53000) / b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x5d\xb8\xd8\x22",
        # 2. outbound ICMP echo (LAN -> internet): must be ACCEPT
        Ether() / IP(src="10.0.0.10", dst="8.8.4.4") / ICMP(type=8, id=7, seq=1) / b"ping",
        # 3. ICMP echo reply: ESTABLISHED fast path
        Ether() / IP(src="8.8.4.4", dst="10.0.0.10") / ICMP(type=0, id=7, seq=1) / b"ping",
        # 4. unsolicited inbound TCP to a port no rule allows: must be DROP
        Ether() / IP(src="198.51.100.7", dst="10.0.0.10") / TCP(sport=54321, dport=2222, flags="S", seq=1),
        # 5. inbound SSH (allowed by rule 10): must be ACCEPT
        Ether() / IP(src="198.51.100.7", dst="10.0.0.10") / TCP(sport=54322, dport=22, flags="S", seq=1),
        # 6. inbound HTTP (allowed by rule 20): must be ACCEPT
        Ether() / IP(src="198.51.100.7", dst="10.0.0.10") / TCP(sport=54323, dport=80, flags="S", seq=1),
    ])
    fw = PacketInterceptor(rules, event_path=tmp_path / "events.json")
    results = fw.replay_pcap(str(pcap))
    verdicts = [r["verdict"] for r in results]
    assert verdicts == ["ACCEPT", "ACCEPT", "ACCEPT", "ACCEPT", "DROP", "ACCEPT", "ACCEPT"], (
        f"verdicts={verdicts} reasons={[r.get('reason') for r in results]}"
    )
    assert results[4]["reason"] == "POLICY_DEFAULT_DENY"
    assert results[0]["packet"]["direction"] == "OUTBOUND"
    assert results[4]["packet"]["direction"] == "INBOUND"


def test_direction_classification_matrix():
    """internal->external OUTBOUND, external->internal INBOUND,
    internal->internal INTERNAL, external->external EXTERNAL."""
    rules = RuleEngine.from_file(SHIPPED_RULES)
    fw = PacketInterceptor(rules, event_path="/dev/null")
    cases = [
        ("10.1.2.3", "8.8.8.8", "OUTBOUND"),
        ("8.8.8.8", "10.1.2.3", "INBOUND"),
        ("192.168.1.5", "10.0.0.9", "INTERNAL"),
        ("198.51.100.1", "203.0.113.9", "EXTERNAL"),
    ]
    for src, dst, expected in cases:
        got = fw._classify_direction(src, dst)
        assert got == expected, f"{src}->{dst}: expected {expected}, got {got}"


def test_internal_net_cli_override(tmp_path):
    """--internal-net overrides the rules.yaml internal_networks list."""
    rules = RuleEngine.from_file(SHIPPED_RULES)
    fw = PacketInterceptor(rules, event_path=tmp_path / "e.json",
                           internal_networks=["192.0.2.0/24"])
    # 10.0.0.10 is no longer internal with the override:
    assert fw._classify_direction("10.0.0.10", "8.8.8.8") == "EXTERNAL"
    assert fw._classify_direction("192.0.2.5", "8.8.8.8") == "OUTBOUND"
    assert fw._classify_direction("192.0.2.5", "192.0.2.9") == "INTERNAL"


def test_dict_packets_without_direction_are_derived(tmp_path):
    rules = RuleEngine.from_file(SHIPPED_RULES)
    fw = PacketInterceptor(rules, event_path=tmp_path / "e.json")
    result = fw.inspect({"src_ip": "10.0.0.10", "dst_ip": "8.8.8.8",
                         "src_port": 40000, "dst_port": 53, "protocol": "UDP"})
    assert result["packet"]["direction"] == "OUTBOUND"
    assert result["verdict"] == "ACCEPT"


def test_dict_packets_keep_explicit_direction(tmp_path):
    """Synthetic packets that set direction explicitly are not overridden."""
    rules = RuleEngine.from_file(SHIPPED_RULES)
    fw = PacketInterceptor(rules, event_path=tmp_path / "e.json")
    result = fw.inspect({"src_ip": "10.0.0.10", "dst_ip": "8.8.8.8",
                         "src_port": 40000, "dst_port": 53, "protocol": "UDP",
                         "direction": "INBOUND"})
    assert result["packet"]["direction"] == "INBOUND"
