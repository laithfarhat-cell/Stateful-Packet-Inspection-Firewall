"""Part 2.1: TCP window scaling must be negotiated and applied to window checks.

Before the fix the window check used the raw 16-bit window field and never parsed the
wscale option from SYN/SYN-ACK, so high-throughput flows (and any flow whose peer
advertised a small raw window with a scale factor) were dropped as SEQ_OUT_OF_WINDOW.
Delayed/cumulative ACKs that lag the tracked peer sequence were also rejected outright.
"""
from scapy.all import IP, TCP, Ether, wrpcap

from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine

ALLOW = RuleEngine([{"priority": 1, "protocol": "any", "state": "NEW", "action": "ACCEPT"}], "DROP")
CLIENT, SERVER = "10.0.0.10", "192.0.2.10"
CP, SP = 49152, 80


def fw(tmp_path):
    return PacketInterceptor(ALLOW, event_path=tmp_path / "events.json")


def wire(pkt):
    """Re-dissect the packet from its serialized bytes.

    This is the same parse path PCAP replay and NFQUEUE live mode take: TCP
    options come back with Scapy's wire names (e.g. "WScale", not the
    "WindowScale" name used when building in memory).
    """
    return pkt.__class__(bytes(pkt))


def scapy_inspect(fw_, pkt):
    return fw_.inspect(wire(pkt))


def test_wscale_parsed_from_syn(tmp_path):
    """The WindowScale TCP option from SYN/SYN-ACK is stored per direction."""
    f = fw(tmp_path)
    syn = Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=CP, dport=SP, flags="S", seq=100,
                                                     options=[("WScale", 7)])
    assert scapy_inspect(f, syn)["verdict"] == "ACCEPT"
    synack = Ether() / IP(src=SERVER, dst=CLIENT) / TCP(sport=SP, dport=CP, flags="SA", seq=900, ack=101,
                                                        options=[("WScale", 8)])
    assert scapy_inspect(f, synack)["verdict"] == "ACCEPT"
    flow = f.table.snapshot()[0]
    assert flow.directions[True].wscale == 7, "initiator wscale not recorded"
    assert flow.directions[False].wscale == 8, "responder wscale not recorded"


def test_window_bound_uses_shifted_window(tmp_path):
    """A segment ahead of the raw window but inside the shifted window is accepted.

    Client advertises window=1000 with wscale=7 -> effective window 128000.
    A server segment 100000 bytes ahead must pass; without wscale it must fail.
    """
    f = fw(tmp_path)
    scapy_inspect(f, Ether() / IP(src=CLIENT, dst=SERVER) /
                  TCP(sport=CP, dport=SP, flags="S", seq=100, window=1000,
                      options=[("WScale", 7)]))
    scapy_inspect(f, Ether() / IP(src=SERVER, dst=CLIENT) /
                  TCP(sport=SP, dport=CP, flags="SA", seq=900, ack=101, window=65535,
                      options=[("WScale", 7)]))
    scapy_inspect(f, Ether() / IP(src=CLIENT, dst=SERVER) /
                  TCP(sport=CP, dport=SP, flags="A", seq=101, ack=901))
    ahead = Ether() / IP(src=SERVER, dst=CLIENT) / TCP(sport=SP, dport=CP, flags="A",
                                                       seq=101 + 100000, ack=101, window=65535)
    result = scapy_inspect(f, ahead)
    assert result["verdict"] == "ACCEPT", (
        f"expected ACCEPT with shifted window, got {result['verdict']} {result['reason']}")


def test_unscaled_window_still_bounds(tmp_path):
    """Without a wscale negotiation the same gap must still be rejected."""
    f = fw(tmp_path)
    scapy_inspect(f, Ether() / IP(src=CLIENT, dst=SERVER) /
                  TCP(sport=CP, dport=SP, flags="S", seq=100, window=1000))  # no wscale
    scapy_inspect(f, Ether() / IP(src=SERVER, dst=CLIENT) /
                  TCP(sport=SP, dport=CP, flags="SA", seq=900, ack=101, window=65535))
    scapy_inspect(f, Ether() / IP(src=CLIENT, dst=SERVER) /
                  TCP(sport=CP, dport=SP, flags="A", seq=101, ack=901))
    ahead = Ether() / IP(src=SERVER, dst=CLIENT) / TCP(sport=SP, dport=CP, flags="A",
                                                       seq=101 + 100000, ack=101, window=65535)
    result = scapy_inspect(f, ahead)
    assert result["verdict"] == "DROP"
    assert result["reason"] == "SEQ_OUT_OF_WINDOW"


def build_download_capture(path):
    """Handshake with window scaling, then a ~100 KB download with delayed ACKs.

    Capture order mimics the wire: server segments first, client ACKs lag behind
    the server sequence we already tracked (the case the old check dropped).
    """
    client_win, client_wscale = 8192, 7      # effective 1,048,576
    server_win, server_wscale = 65535, 8     # effective 16,711,680
    pkts = [
        Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=CP, dport=SP, flags="S", seq=100,
                                                   window=client_win, options=[("WScale", client_wscale)]),
        Ether() / IP(src=SERVER, dst=CLIENT) / TCP(sport=SP, dport=CP, flags="SA", seq=900, ack=101,
                                                   window=server_win, options=[("WScale", server_wscale)]),
        Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=CP, dport=SP, flags="A", seq=101, ack=901,
                                                   window=client_win),
    ]
    seg = 1460
    total = 100_000
    server_seq = 901
    client_seq = 101
    bytes_from_server = 0
    n = 0
    while bytes_from_server < total:
        n += 1
        length = min(seg, total - bytes_from_server)
        pkts.append(Ether() / IP(src=SERVER, dst=CLIENT) /
                    TCP(sport=SP, dport=CP, flags="PA", seq=server_seq, ack=client_seq,
                        window=server_win) / (b"x" * length))
        server_seq += length
        bytes_from_server += length
        # Delayed ACK: every 2nd segment, and it lags the tracked server sequence.
        if n % 2 == 0:
            acked = server_seq - seg  # acknowledges the *previous* segment only
            pkts.append(Ether() / IP(src=CLIENT, dst=SERVER) /
                        TCP(sport=CP, dport=SP, flags="A", seq=client_seq, ack=acked,
                            window=client_win))
    # Final cumulative ACK catching up, then graceful FIN close.
    pkts.append(Ether() / IP(src=CLIENT, dst=SERVER) /
                TCP(sport=CP, dport=SP, flags="A", seq=client_seq, ack=server_seq, window=client_win))
    pkts.append(Ether() / IP(src=CLIENT, dst=SERVER) /
                TCP(sport=CP, dport=SP, flags="FA", seq=client_seq, ack=server_seq, window=client_win))
    pkts.append(Ether() / IP(src=SERVER, dst=CLIENT) /
                TCP(sport=SP, dport=CP, flags="A", seq=server_seq, ack=client_seq + 1, window=server_win))
    pkts.append(Ether() / IP(src=SERVER, dst=CLIENT) /
                TCP(sport=SP, dport=CP, flags="FA", seq=server_seq, ack=client_seq + 1, window=server_win))
    pkts.append(Ether() / IP(src=CLIENT, dst=SERVER) /
                TCP(sport=CP, dport=SP, flags="A", seq=client_seq + 1, ack=server_seq + 1, window=client_win))
    wrpcap(str(path), pkts)
    return len(pkts)


def test_large_download_with_delayed_acks_accepted(tmp_path):
    """A real-style capture of a large scaled download is accepted end to end."""
    pcap = tmp_path / "download.pcap"
    count = build_download_capture(pcap)
    f = fw(tmp_path)
    results = f.replay_pcap(str(pcap))
    dropped = [(i, r["reason"]) for i, r in enumerate(results) if r["verdict"] != "ACCEPT"]
    assert not dropped, f"unexpected drops in download capture: {dropped[:10]} (of {count} pkts)"
    assert f.events == []


def test_wscale_negotiated_on_wire_100kb_accepted_300kb_dropped(tmp_path):
    """Regression: wscale must survive serialization (Scapy names it "WScale").

    wscale=7 on both sides, server advertises window=1024 -> effective
    1024 << 7 = 131072. A client segment at +100 KB is inside that window and
    must be accepted; +300 KB is outside and must be dropped SEQ_OUT_OF_WINDOW.
    On the buggy code the wire option was never recognized, the window stayed
    1024, and the legitimate +100 KB segment was dropped.
    """
    f = fw(tmp_path)
    scapy_inspect(f, Ether() / IP(src=CLIENT, dst=SERVER) /
                  TCP(sport=CP, dport=SP, flags="S", seq=100, window=65535,
                      options=[("WScale", 7)]))
    scapy_inspect(f, Ether() / IP(src=SERVER, dst=CLIENT) /
                  TCP(sport=SP, dport=CP, flags="SA", seq=900, ack=101, window=1024,
                      options=[("WScale", 7)]))
    scapy_inspect(f, Ether() / IP(src=CLIENT, dst=SERVER) /
                  TCP(sport=CP, dport=SP, flags="A", seq=101, ack=901, window=65535))
    inside = Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=CP, dport=SP, flags="PA",
                                                        seq=101 + 100_000, ack=901,
                                                        window=65535) / b"x"
    result = scapy_inspect(f, inside)
    assert result["verdict"] == "ACCEPT", (
        f"+100KB inside 1024<<7 window must be accepted, got "
        f"{result['verdict']} {result['reason']}")
    outside = Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=CP, dport=SP, flags="PA",
                                                         seq=101 + 300_000, ack=901,
                                                         window=65535) / b"x"
    result = scapy_inspect(f, outside)
    assert result["verdict"] == "DROP"
    assert result["reason"] == "SEQ_OUT_OF_WINDOW"


def test_wscale_pcap_roundtrip_same_verdicts(tmp_path):
    """The scaled flow written with wrpcap and replayed yields the same verdicts."""
    pcap = tmp_path / "wscale_roundtrip.pcap"
    pkts = [
        Ether() / IP(src=CLIENT, dst=SERVER) /
        TCP(sport=CP, dport=SP, flags="S", seq=100, window=65535,
            options=[("WScale", 7)]),
        Ether() / IP(src=SERVER, dst=CLIENT) /
        TCP(sport=SP, dport=CP, flags="SA", seq=900, ack=101, window=1024,
            options=[("WScale", 7)]),
        Ether() / IP(src=CLIENT, dst=SERVER) /
        TCP(sport=CP, dport=SP, flags="A", seq=101, ack=901, window=65535),
        Ether() / IP(src=CLIENT, dst=SERVER) /
        TCP(sport=CP, dport=SP, flags="PA", seq=101 + 100_000, ack=901,
            window=65535) / b"x",
        Ether() / IP(src=CLIENT, dst=SERVER) /
        TCP(sport=CP, dport=SP, flags="PA", seq=101 + 300_000, ack=901,
            window=65535) / b"x",
    ]
    wrpcap(str(pcap), pkts)
    f = fw(tmp_path)
    results = f.replay_pcap(str(pcap))
    verdicts = [(r["verdict"], r["reason"]) for r in results]
    assert verdicts == [
        ("ACCEPT", ""), ("ACCEPT", ""), ("ACCEPT", ""), ("ACCEPT", ""),
        ("DROP", "SEQ_OUT_OF_WINDOW"),
    ], f"unexpected verdicts from replay: {verdicts}"


def test_one_sided_wscale_not_applied(tmp_path):
    """RFC 7323 2.2: scaling is negotiated -- one side alone must not scale.

    The client offers wscale=7 but the server's SYN-ACK does not, so the
    client's window (1024) must stay unscaled and a +100 KB server segment
    must be rejected instead of being accepted under 1024 << 7.
    """
    f = fw(tmp_path)
    scapy_inspect(f, Ether() / IP(src=CLIENT, dst=SERVER) /
                  TCP(sport=CP, dport=SP, flags="S", seq=100, window=1024,
                      options=[("WScale", 7)]))
    scapy_inspect(f, Ether() / IP(src=SERVER, dst=CLIENT) /
                  TCP(sport=SP, dport=CP, flags="SA", seq=900, ack=101, window=65535))
    scapy_inspect(f, Ether() / IP(src=CLIENT, dst=SERVER) /
                  TCP(sport=CP, dport=SP, flags="A", seq=101, ack=901, window=1024))
    ahead = Ether() / IP(src=SERVER, dst=CLIENT) / TCP(sport=SP, dport=CP, flags="PA",
                                                       seq=901 + 100_000, ack=101,
                                                       window=65535) / b"x"
    result = scapy_inspect(f, ahead)
    assert result["verdict"] == "DROP", "one-sided wscale must not scale the window"
    assert result["reason"] == "SEQ_OUT_OF_WINDOW"


def test_window_scale_option_name_compat_in_memory(tmp_path):
    """In-memory packets built with the "WindowScale" name still parse (compat)."""
    f = fw(tmp_path)
    syn = Ether() / IP(src=CLIENT, dst=SERVER) / TCP(
        sport=CP, dport=SP, flags="S", seq=100,
        options=[("WindowScale", 7)])  # deliberately not serialized
    assert f.inspect(syn)["verdict"] == "ACCEPT"
    flow = f.table.snapshot()[0]
    assert flow.directions[True].wscale == 7
