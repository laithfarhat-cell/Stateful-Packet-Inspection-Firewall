"""Part 2.6: non-first IP fragments are dropped with an explicit reason.

Before the fix non-first fragments had no transport header, normalize() raised
'unsupported IP protocol', and they were logged as MALFORMED_PACKET -- silently
indistinguishable from genuinely corrupt packets.
"""
from scapy.all import IP, TCP, Ether, Raw, wrpcap

from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine

ALLOW = RuleEngine([{"priority": 1, "protocol": "any", "state": "NEW", "action": "ACCEPT"}], "DROP")


def make_fw(tmp_path):
    return PacketInterceptor(ALLOW, event_path=tmp_path / "events.json")


def test_non_first_fragment_explicit_reason(tmp_path):
    fw = make_fw(tmp_path)
    first = Ether() / IP(src="10.0.0.1", dst="10.0.0.2", flags="MF", frag=0) / \
        TCP(sport=40000, dport=80, flags="S", seq=100)
    second = Ether() / IP(src="10.0.0.1", dst="10.0.0.2", frag=1) / Raw(b"\x00" * 8)
    assert fw.inspect(first)["verdict"] == "ACCEPT"
    result = fw.inspect(second)
    assert result["verdict"] == "DROP"
    assert result["reason"] == "FRAGMENT_UNSUPPORTED", result
    assert len(fw.events) == 1
    assert fw.events[0]["reason"] == "FRAGMENT_UNSUPPORTED"
    assert fw.events[0]["reason"] != "MALFORMED_PACKET"


def test_non_first_fragment_without_flow_still_explicit(tmp_path):
    fw = make_fw(tmp_path)
    orphan = Ether() / IP(src="198.51.100.7", dst="10.0.0.2", frag=3) / Raw(b"\x11" * 16)
    result = fw.inspect(orphan)
    assert result["verdict"] == "DROP"
    assert result["reason"] == "FRAGMENT_UNSUPPORTED"
    assert fw.events[0]["reason"] == "FRAGMENT_UNSUPPORTED"


def test_replay_fragmented_pcap_logs_explicit_reason(tmp_path):
    fw = make_fw(tmp_path)
    pcap = tmp_path / "frag.pcap"
    wrpcap(str(pcap), [
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") /
        TCP(sport=40000, dport=80, flags="S", seq=100),
        Ether() / IP(src="10.0.0.2", dst="10.0.0.1") /
        TCP(sport=80, dport=40000, flags="SA", seq=900, ack=101),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") /
        TCP(sport=40000, dport=80, flags="A", seq=101, ack=901),
        # First fragment of a data segment (has the TCP header) -> accepted.
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2", flags="MF", frag=0) /
        TCP(sport=40000, dport=80, flags="PA", seq=101, ack=901) / b"abc",
        # Non-first fragment -> explicit FRAGMENT_UNSUPPORTED.
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2", frag=1) / Raw(b"defghij"),
    ])
    results = fw.replay_pcap(str(pcap))
    assert [r["verdict"] for r in results[:4]] == ["ACCEPT"] * 4
    assert results[4]["verdict"] == "DROP"
    assert results[4]["reason"] == "FRAGMENT_UNSUPPORTED"


def test_unfragmented_traffic_unaffected(tmp_path):
    fw = make_fw(tmp_path)
    pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / \
        TCP(sport=40000, dport=80, flags="S", seq=100)
    assert fw.inspect(pkt)["verdict"] == "ACCEPT"
    assert fw.events == []
