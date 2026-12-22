"""Regression tests: PCAP replay must decode Ethernet, SLL/SLL2 and raw-IP captures.

Bug 1.1: replay_pcap imported only scapy.utils, so no layer dissectors were registered
and every packet came out as Raw -> dropped as MALFORMED_PACKET. The decode tests run
replay in a *clean subprocess* (only core.* imported), because importing scapy.all in
the test process would register the layers globally and hide the bug -- exactly how
``python main.py --pcap`` hits it.
"""
import json
import subprocess
import sys
from pathlib import Path

from scapy.all import ARP, IP, TCP, Ether, Raw, wrpcap
from scapy.layers.l2 import CookedLinux, CookedLinuxV2
from scapy.utils import PcapWriter

from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine

REPO_ROOT = Path(__file__).resolve().parents[1]

ALLOW = RuleEngine([{"priority": 1, "protocol": "any", "state": "NEW", "action": "ACCEPT"}], "DROP")

CLIENT, SERVER = "10.0.0.10", "192.0.2.10"
CP, SP = 49152, 80

# Runs replay exactly like the CLI does, in an interpreter that has not imported scapy layers.
REPLAY_SCRIPT = r"""
import json, sys
from core.rule_engine import RuleEngine
from core.interceptor import PacketInterceptor
engine = RuleEngine([{"priority": 1, "protocol": "any", "state": "NEW", "action": "ACCEPT"}], "DROP")
fw = PacketInterceptor(engine, event_path=sys.argv[2])
results = fw.replay_pcap(sys.argv[1])
print(json.dumps({"results": results, "stats": fw.replay_stats}))
"""


def handshake_ip_packets():
    """Full TCP handshake -> 5 bytes of data -> graceful FIN close (IPv4 inside)."""
    return [
        IP(src=CLIENT, dst=SERVER) / TCP(sport=CP, dport=SP, flags="S", seq=100),
        IP(src=SERVER, dst=CLIENT) / TCP(sport=SP, dport=CP, flags="SA", seq=900, ack=101),
        IP(src=CLIENT, dst=SERVER) / TCP(sport=CP, dport=SP, flags="A", seq=101, ack=901),
        IP(src=CLIENT, dst=SERVER) / TCP(sport=CP, dport=SP, flags="PA", seq=101, ack=901) / Raw(b"hello"),
        IP(src=SERVER, dst=CLIENT) / TCP(sport=SP, dport=CP, flags="A", seq=901, ack=106),
        IP(src=CLIENT, dst=SERVER) / TCP(sport=CP, dport=SP, flags="FA", seq=106, ack=901),
        IP(src=SERVER, dst=CLIENT) / TCP(sport=SP, dport=CP, flags="A", seq=901, ack=107),
        IP(src=SERVER, dst=CLIENT) / TCP(sport=SP, dport=CP, flags="FA", seq=901, ack=107),
        IP(src=CLIENT, dst=SERVER) / TCP(sport=CP, dport=SP, flags="A", seq=107, ack=902),
    ]


def write_linktyped(path, packets, linktype):
    writer = PcapWriter(str(path), linktype=linktype, sync=True)
    for p in packets:
        writer.write(p)
    writer.close()


def replay_isolated(pcap_path, tmp_path, tag):
    """Replay a PCAP in a clean subprocess (no scapy layers pre-registered)."""
    proc = subprocess.run(
        [sys.executable, "-c", REPLAY_SCRIPT, str(pcap_path), str(tmp_path / f"{tag}_events.json")],
        capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=120,
    )
    assert proc.returncode == 0, f"replay subprocess failed:\n{proc.stderr}"
    return json.loads(proc.stdout.strip().splitlines()[-1])


def assert_full_session_accepted(tmp_path, packets, name):
    pcap = tmp_path / f"{name}.pcap"
    if name == "eth":
        wrpcap(str(pcap), [Ether() / p for p in packets])
    else:
        write_linktyped(pcap, packets, {"raw4": 101, "sll": 113, "sll2": 276}[name])
    out = replay_isolated(pcap, tmp_path, name)
    verdicts = [r["verdict"] for r in out["results"]]
    reasons = [r.get("reason") for r in out["results"]]
    assert verdicts == ["ACCEPT"] * len(packets), (
        f"{name}: expected all ACCEPT, got {verdicts} reasons={reasons}"
    )
    assert out["stats"] == {"packets": len(packets), "inspected": len(packets), "non_ip": 0}
    # No drop events were logged for this capture.
    events = (tmp_path / f"{name}_events.json")
    assert not events.exists() or events.read_text(encoding="utf-8").strip() == ""


def test_replay_ethernet_handshake_data_fin_accepted(tmp_path):
    """Linktype 1 (Ethernet): full session accepted end to end."""
    assert_full_session_accepted(tmp_path, handshake_ip_packets(), "eth")


def test_replay_raw_ipv4_handshake_accepted(tmp_path):
    """Linktype 101 (raw IPv4, common on tun/VPN captures)."""
    assert_full_session_accepted(tmp_path, handshake_ip_packets(), "raw4")


def test_replay_linux_sll_handshake_accepted(tmp_path):
    """Linktype 113 (Linux cooked capture, 'any' device)."""
    pkts = [CookedLinux(proto=0x0800) / p for p in handshake_ip_packets()]
    assert_full_session_accepted(tmp_path, pkts, "sll")


def test_replay_linux_sll2_handshake_accepted(tmp_path):
    """Linktype 276 (Linux cooked v2)."""
    pkts = [CookedLinuxV2(proto=0x0800) / p for p in handshake_ip_packets()]
    assert_full_session_accepted(tmp_path, pkts, "sll2")


def test_replay_skips_non_ip_packets_separately(tmp_path):
    """ARP is counted as non-IP and skipped -- never labeled MALFORMED_PACKET."""
    pcap = tmp_path / "arp.pcap"
    wrpcap(str(pcap), [
        Ether() / ARP(psrc=CLIENT, pdst=SERVER),
        Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=CP, dport=SP, flags="S", seq=100),
    ])
    fw = PacketInterceptor(ALLOW, event_path=tmp_path / "events.json")
    results = fw.replay_pcap(str(pcap))
    assert results[0]["verdict"] == "SKIP"
    assert results[0]["reason"] == "NON_IP"
    assert results[1]["verdict"] == "ACCEPT"
    # Non-IP packets are counted separately, not inspected as malformed.
    assert fw.replay_stats["non_ip"] == 1
    assert fw.replay_stats["inspected"] == 1
    assert fw.events == [], f"no drops expected, got {fw.events}"


def test_replay_counts_stats(tmp_path):
    pcap = tmp_path / "stats.pcap"
    wrpcap(str(pcap), [Ether() / p for p in handshake_ip_packets()])
    fw = PacketInterceptor(ALLOW, event_path=tmp_path / "events.json")
    fw.replay_pcap(str(pcap))
    assert fw.replay_stats["packets"] == 9
    assert fw.replay_stats["inspected"] == 9
    assert fw.replay_stats["non_ip"] == 0
