"""SEC-1 + SEC-2: checksum validation before any state side effect, and the
RFC 5961 RST/SYN policy for in-window non-exact segments.

Every packet here is built with scapy and then re-parsed from its wire bytes
(``IP(bytes(p))`` / ``IPv6(bytes(p))``) exactly like PCAP/NFQUEUE input, so
the checksum fields travel with the packet the way they do on the wire.
"""
import socket
import struct

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from scapy.all import ICMP, IP, TCP, UDP, IPv6, conf
from scapy.layers.inet6 import ICMPv6EchoRequest

from core.checksum import internet_checksum
from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine

conf.verb = 0

CLIENT, SERVER = "10.0.0.10", "192.0.2.10"
CPORT, SPORT = 50000, 443


def wire(pkt):
    """Re-parse from bytes: dissection path of PCAP/NFQUEUE input."""
    raw = bytes(pkt)
    return IPv6(raw) if raw[0] >> 4 == 6 else IP(raw)


def make_fw(tmp_path, *, rules_yaml=None, scan=None, limits=None):
    if rules_yaml is not None:
        cfg = tmp_path / "rules.yaml"
        cfg.write_text(rules_yaml, encoding="utf-8")
        engine = RuleEngine.from_file(cfg)
    else:
        engine = RuleEngine([], "ACCEPT", scan=scan, limits=limits)
    return PacketInterceptor(engine, event_path=tmp_path / "events.jsonl")


def handshake(fw):
    """Complete 10.0.0.10:50000 <-> 192.0.2.10:443; returns the flow."""
    syn = wire(IP(src=CLIENT, dst=SERVER) /
               TCP(sport=CPORT, dport=SPORT, flags="S", seq=1000,
                   options=[("SAckOK", b""), ("WScale", 7)]))
    assert fw.inspect(syn)["verdict"] == "ACCEPT"
    sa = wire(IP(src=SERVER, dst=CLIENT) /
              TCP(sport=SPORT, dport=CPORT, flags="SA", seq=5000, ack=1001,
                  options=[("SAckOK", b""), ("WScale", 8)]))
    assert fw.inspect(sa)["verdict"] == "ACCEPT"
    ack = wire(IP(src=CLIENT, dst=SERVER) /
               TCP(sport=CPORT, dport=SPORT, flags="A", seq=1001, ack=5001))
    assert fw.inspect(ack)["verdict"] == "ACCEPT"
    flow = fw.table.lookup(CLIENT, SERVER, CPORT, SPORT, "TCP")
    assert flow is not None and flow.state == "ESTABLISHED"
    return flow


# ---------------------------------------------------------------- SEC-1 core

def test_bad_checksum_rst_dropped_flow_survives(tmp_path):
    fw = make_fw(tmp_path)
    handshake(fw)
    forged = wire(IP(src=SERVER, dst=CLIENT) /
                  TCP(sport=SPORT, dport=CPORT, flags="R", seq=5001,
                      chksum=0xDEAD))
    r = fw.inspect(forged)
    assert (r["verdict"], r["reason"]) == ("DROP", "BAD_CHECKSUM")
    # The flow must survive untouched...
    flow = fw.table.lookup(CLIENT, SERVER, CPORT, SPORT, "TCP")
    assert flow is not None and flow.state == "ESTABLISHED"
    # ...so the next legitimate data packet is still accepted.
    data = wire(IP(src=SERVER, dst=CLIENT) /
                TCP(sport=SPORT, dport=CPORT, flags="A", seq=5001, ack=1001) /
                b"legit")
    assert fw.inspect(data)["verdict"] == "ACCEPT"


def test_bad_checksum_fin_leaves_fsm_unchanged(tmp_path):
    fw = make_fw(tmp_path)
    flow = handshake(fw)
    before = (flow.state,
              flow.directions[True].state, flow.directions[False].state,
              flow.directions[True].expected_seq)
    fin = wire(IP(src=SERVER, dst=CLIENT) /
               TCP(sport=SPORT, dport=CPORT, flags="FA", seq=5001, ack=1001,
                   chksum=0xBEEF))
    r = fw.inspect(fin)
    assert (r["verdict"], r["reason"]) == ("DROP", "BAD_CHECKSUM")
    after = (flow.state,
             flow.directions[True].state, flow.directions[False].state,
             flow.directions[True].expected_seq)
    assert after == before, "bad-checksum FIN must not move the FSM"


def test_bad_ipv4_header_checksum_dropped(tmp_path):
    fw = make_fw(tmp_path)
    handshake(fw)
    forged = wire(IP(src=SERVER, dst=CLIENT, chksum=0xDEAD) /
                  TCP(sport=SPORT, dport=CPORT, flags="A", seq=5001, ack=1001))
    r = fw.inspect(forged)
    assert (r["verdict"], r["reason"]) == ("DROP", "BAD_CHECKSUM")
    assert fw.table.lookup(CLIENT, SERVER, CPORT, SPORT, "TCP") is not None


def test_ipv4_udp_zero_checksum_is_allowed(tmp_path):
    fw = make_fw(tmp_path)
    pkt = wire(IP(src=CLIENT, dst="8.8.8.8") /
               UDP(sport=53000, dport=53, chksum=0) / b"\x12\x34\x01\x00")
    assert int.from_bytes(bytes(pkt)[20 + 6:20 + 8], "big") == 0  # precondition
    assert fw.inspect(pkt)["verdict"] == "ACCEPT"


def test_ipv6_udp_zero_checksum_dropped(tmp_path):
    fw = make_fw(tmp_path)
    pkt = wire(IPv6(src="fd00::1", dst="fd00::2") /
               UDP(sport=53000, dport=53, chksum=0) / b"\x12\x34\x01\x00")
    r = fw.inspect(pkt)
    assert (r["verdict"], r["reason"]) == ("DROP", "BAD_CHECKSUM")


def test_bad_icmp_checksum_dropped(tmp_path):
    fw = make_fw(tmp_path)
    pkt = wire(IP(src=CLIENT, dst="8.8.8.8") /
               ICMP(type=8, id=1, seq=1, chksum=0xDEAD) / b"ping")
    r = fw.inspect(pkt)
    assert (r["verdict"], r["reason"]) == ("DROP", "BAD_CHECKSUM")


def test_bad_icmpv6_checksum_dropped(tmp_path):
    fw = make_fw(tmp_path)
    pkt = wire(IPv6(src="fd00::1", dst="fd00::2") /
               ICMPv6EchoRequest(id=1, seq=1, cksum=0xDEAD) / b"ping")
    r = fw.inspect(pkt)
    assert (r["verdict"], r["reason"]) == ("DROP", "BAD_CHECKSUM")


def test_checksum_metric_and_event_log(tmp_path):
    fw = make_fw(tmp_path)
    handshake(fw)
    forged = wire(IP(src=SERVER, dst=CLIENT) /
                  TCP(sport=SPORT, dport=CPORT, flags="R", seq=5001,
                      chksum=0xDEAD))
    fw.inspect(forged)
    text = fw.metrics.render()
    assert 'spi_checksum_failures_total{protocol="TCP"} 1' in text
    assert 'spi_packets_total{reason="BAD_CHECKSUM",verdict="DROP"} 1' in text
    assert any(e.get("reason") == "BAD_CHECKSUM" for e in fw.events)


def test_checksum_validation_off_restores_old_behavior(tmp_path):
    """The config flag works: off reproduces the SEC-1 vulnerability."""
    fw = make_fw(tmp_path, rules_yaml=(
        "default_policy: ACCEPT\n"
        "checksum_validation: off\n"))
    handshake(fw)
    forged = wire(IP(src=SERVER, dst=CLIENT) /
                  TCP(sport=SPORT, dport=CPORT, flags="R", seq=5001,
                      chksum=0xDEAD))
    r = fw.inspect(forged)
    assert r["verdict"] == "ACCEPT"          # old (vulnerable) behavior
    assert fw.table.lookup(CLIENT, SERVER, CPORT, SPORT, "TCP") is None


def test_checksum_validation_skip_local_skips_output_queue(tmp_path):
    fw = make_fw(tmp_path, rules_yaml=(
        "default_policy: ACCEPT\n"
        "checksum_validation: skip_local\n"))
    handshake(fw)
    forged = wire(IP(src=SERVER, dst=CLIENT) /
                  TCP(sport=SPORT, dport=CPORT, flags="A", seq=5001, ack=1001,
                      chksum=0xDEAD))
    # OUTPUT queue (locally generated, may carry CHECKSUM_PARTIAL): skipped.
    assert fw.inspect(forged, direction="OUTPUT")["verdict"] == "ACCEPT"
    # Any other hook still validates.
    r = fw.inspect(forged, direction="FORWARD")
    assert (r["verdict"], r["reason"]) == ("DROP", "BAD_CHECKSUM")


def test_invalid_checksum_validation_value_rejected(tmp_path):
    with pytest.raises(Exception, match="checksum_validation"):
        make_fw(tmp_path, rules_yaml=(
            "default_policy: ACCEPT\n"
            "checksum_validation: sometimes\n"))


# ------------------------------------------------------- RFC 5961 RST/SYN

def test_nonexact_inwindow_rst_does_not_delete_flow(tmp_path):
    fw = make_fw(tmp_path)
    handshake(fw)
    # In-window (expected=5001, window huge) but NOT the exact sequence.
    forged = wire(IP(src=SERVER, dst=CLIENT) /
                  TCP(sport=SPORT, dport=CPORT, flags="R", seq=5101))
    r = fw.inspect(forged)
    assert r["verdict"] == "ACCEPT"          # passed through to the host
    flow = fw.table.lookup(CLIENT, SERVER, CPORT, SPORT, "TCP")
    assert flow is not None, "non-exact RST must not tear the flow down"
    assert flow.state == "ESTABLISHED"
    data = wire(IP(src=SERVER, dst=CLIENT) /
                TCP(sport=SPORT, dport=CPORT, flags="A", seq=5001, ack=1001) /
                b"still-alive")
    assert fw.inspect(data)["verdict"] == "ACCEPT"


def test_exact_rst_with_valid_checksum_closes_flow(tmp_path):
    fw = make_fw(tmp_path)
    handshake(fw)
    rst = wire(IP(src=SERVER, dst=CLIENT) /
               TCP(sport=SPORT, dport=CPORT, flags="R", seq=5001))
    r = fw.inspect(rst)
    assert r["verdict"] == "ACCEPT"
    assert fw.table.lookup(CLIENT, SERVER, CPORT, SPORT, "TCP") is None


def test_rst_policy_permissive_keeps_legacy_teardown(tmp_path):
    fw = make_fw(tmp_path, rules_yaml=(
        "default_policy: ACCEPT\n"
        "rst_policy: permissive\n"))
    handshake(fw)
    forged = wire(IP(src=SERVER, dst=CLIENT) /
                  TCP(sport=SPORT, dport=CPORT, flags="R", seq=5101))
    assert fw.inspect(forged)["verdict"] == "ACCEPT"
    assert fw.table.lookup(CLIENT, SERVER, CPORT, SPORT, "TCP") is None


def test_rst_policy_strict_drops_nonexact_with_reason(tmp_path):
    fw = make_fw(tmp_path, rules_yaml=(
        "default_policy: ACCEPT\n"
        "rst_policy: strict\n"))
    handshake(fw)
    forged = wire(IP(src=SERVER, dst=CLIENT) /
                  TCP(sport=SPORT, dport=CPORT, flags="R", seq=5101))
    r = fw.inspect(forged)
    assert (r["verdict"], r["reason"]) == ("DROP", "RST_NOT_EXACT")
    flow = fw.table.lookup(CLIENT, SERVER, CPORT, SPORT, "TCP")
    assert flow is not None and flow.state == "ESTABLISHED"


def test_nonexact_syn_on_established_does_not_reset_state(tmp_path):
    """RFC 5961 §4: an in-window non-exact SYN must not reset the flow."""
    fw = make_fw(tmp_path)
    flow = handshake(fw)
    expected_before = flow.directions[True].expected_seq
    retrans = wire(IP(src=CLIENT, dst=SERVER) /
                   TCP(sport=CPORT, dport=SPORT, flags="S", seq=1000))
    r = fw.inspect(retrans)
    assert r["verdict"] == "ACCEPT"
    flow = fw.table.lookup(CLIENT, SERVER, CPORT, SPORT, "TCP")
    assert flow is not None and flow.state == "ESTABLISHED"
    assert flow.directions[True].expected_seq == expected_before, (
        "non-exact SYN must not re-baseline expected_seq")


# ---------------------------------------------------------------- SEC-2

def test_bad_checksum_data_leaves_state_untouched_then_retransmit_ok(tmp_path):
    fw = make_fw(tmp_path)
    flow = handshake(fw)
    d = flow.directions[True]
    before = (d.expected_seq, d.window, d.packets, d.bytes, d.last_seen,
              flow.last_seen)
    bad = wire(IP(src=CLIENT, dst=SERVER) /
               TCP(sport=CPORT, dport=SPORT, flags="PA", seq=1001, ack=5001,
                   chksum=0xBEEF) / (b"x" * 100))
    r = fw.inspect(bad)
    assert (r["verdict"], r["reason"]) == ("DROP", "BAD_CHECKSUM")
    after = (d.expected_seq, d.window, d.packets, d.bytes, d.last_seen,
             flow.last_seen)
    assert after == before, (
        f"bad-checksum data mutated state: {before} -> {after}")
    # The same segment, retransmitted with a valid checksum, is accepted.
    good = wire(IP(src=CLIENT, dst=SERVER) /
                TCP(sport=CPORT, dport=SPORT, flags="PA", seq=1001, ack=5001) /
                (b"x" * 100))
    assert fw.inspect(good)["verdict"] == "ACCEPT"
    assert d.expected_seq == (1001 + 100) & 0xFFFFFFFF
    assert d.bytes == 100 and d.packets == before[2] + 1


def test_bad_checksum_packets_not_counted_by_scan_or_limits(tmp_path):
    fw = make_fw(
        tmp_path,
        scan={"window_seconds": 10, "distinct_ports": 3, "block_seconds": 60},
        limits={"rate_limit": {"rate": 1.0, "burst": 2.0}})
    for i, port in enumerate((80, 81, 82)):
        bad = wire(IP(src="198.51.100.9", dst=SERVER) /
                   TCP(sport=40000 + i, dport=port, flags="S",
                       seq=1000 + i, chksum=0xBAD0 + i))
        assert fw.inspect(bad)["reason"] == "BAD_CHECKSUM"
    # Port-scan detector saw nothing...
    assert "198.51.100.9" not in fw.scan._seen
    assert not fw.scan.is_blocked("198.51.100.9")
    # ...the rate-limit bucket was never charged...
    assert "198.51.100.9" not in fw._rate_buckets
    # ...and no half-open flow was created.
    assert fw.table.half_open("198.51.100.9") == 0
    # A legitimate SYN from the same source is still accepted.
    ok = wire(IP(src="198.51.100.9", dst=SERVER) /
              TCP(sport=41000, dport=80, flags="S", seq=7))
    assert fw.inspect(ok)["verdict"] == "ACCEPT"


# ----------------------------------------------------- scapy equivalence

def _ip_str(n: int) -> str:
    return socket.inet_ntoa(struct.pack("!I", n))


def _expected_wire_checksum(raw_sum: int, proto_sel: int) -> int:
    """Map a raw ones-complement sum to the value that belongs on the wire.

    RFC 768 (IPv4 UDP): a checksum that computes to 0 is transmitted as
    0xFFFF, because 0 means "not computed". RFC 2460 §8.1 does the same
    for IPv6 UDP (0 is illegal there). scapy's ``UDP.post_build`` applies
    the identical rewrite (``if ck == 0: ck = 0xFFFF``). TCP, ICMP and the
    IPv4 header have no such rule, so their wire value is the raw sum.
    ``proto_sel`` selects the branch of ``test_checksum_agrees_with_scapy``
    (2 = IPv4 UDP); extend here if a v6-UDP branch is ever added.
    """
    if proto_sel == 2 and raw_sum == 0:
        return 0xFFFF
    return raw_sum


@given(
    st.integers(0, 2**32 - 1),
    st.integers(0, 2**32 - 1),
    st.integers(0, 2**32 - 1),
    st.integers(0, 2**32 - 1),
    st.integers(1, 65535),
    st.integers(1, 65535),
    st.sampled_from(["S", "SA", "A", "PA", "FA", "R", "RA"]),
    st.binary(min_size=0, max_size=40),
    st.integers(0, 3),
)
@settings(max_examples=10000, deadline=None)
def test_checksum_agrees_with_scapy(src_n, dst_n, seq, ack, sport, dport,
                                    flags, payload, proto_sel):
    """10k fuzzed packets: our checksum must equal scapy's computed value."""
    if proto_sel == 3:
        pkt = IPv6(src="2001:db8::1", dst="2001:db8::2") / \
            TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack) / payload
        raw = bytes(pkt)
        seg = raw[40:]
        pseudo = raw[8:40] + struct.pack("!I", len(seg)) + b"\x00\x00\x00\x06"
        scapy_field = seg[16:18]
        offset = 16
    elif proto_sel == 2:
        pkt = IP(src=_ip_str(src_n), dst=_ip_str(dst_n)) / \
            UDP(sport=sport, dport=dport) / payload
        raw = bytes(pkt)
        seg = raw[20:]
        pseudo = raw[12:20] + b"\x00\x11" + struct.pack("!H", len(seg))
        scapy_field = seg[6:8]
        offset = 6
    elif proto_sel == 1:
        pkt = IP(src=_ip_str(src_n), dst=_ip_str(dst_n)) / \
            ICMP(type=8) / payload
        raw = bytes(pkt)
        seg = raw[20:]
        pseudo = b""
        scapy_field = seg[2:4]
        offset = 2
    else:
        pkt = IP(src=_ip_str(src_n), dst=_ip_str(dst_n)) / \
            TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack) / payload
        raw = bytes(pkt)
        seg = raw[20:]
        pseudo = raw[12:20] + b"\x00\x06" + struct.pack("!H", len(seg))
        scapy_field = seg[16:18]
        offset = 16
    # IPv4 header checksum must agree too.
    if raw[0] >> 4 == 4:
        hdr = raw[:20]
        scapy_ip_field = hdr[10:12]
        mine_ip = internet_checksum(hdr[:10] + b"\x00\x00" + hdr[12:])
        assert mine_ip == int.from_bytes(scapy_ip_field, "big")
    seg_zeroed = seg[:offset] + b"\x00\x00" + seg[offset + 2:]
    mine = internet_checksum(pseudo + seg_zeroed)
    # Compare against the *wire encoding* of our sum: for IPv4 UDP a raw
    # sum of 0 goes on the wire as 0xFFFF (RFC 768), which is exactly what
    # scapy stored -- comparing the raw sum directly failed CI with
    # "assert 0 == 65535" when hypothesis drew such a packet.
    assert _expected_wire_checksum(mine, proto_sel) == \
        int.from_bytes(scapy_field, "big")
    # And the verifier accepts the untouched wire bytes (both encodings of
    # a zero-sum checksum fold to 0xFFFF, so the validator accepts each).
    from core.checksum import validate_ip_checksums
    assert validate_ip_checksums(raw) is None


def test_udp_zero_checksum_wire_encoding_rfc768():
    """Deterministic pin for the RFC 768 zero-UDP case CI hit on main.

    Craft an IPv4/UDP datagram whose checksum computes to exactly 0:
    scapy puts 0xFFFF on the wire while the raw sum is 0. The equivalence
    test must compare the wire encodings, and the production validator
    must accept the packet (it does -- both encodings verify).
    """

    def _ip(n: int) -> str:
        return socket.inet_ntoa(struct.pack("!I", n))

    def _fold(data: bytes) -> int:
        if len(data) % 2:
            data += b"\x00"
        s = sum(int.from_bytes(data[i:i + 2], "big")
                for i in range(0, len(data), 2))
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return s

    src_n, dst_n, sport, dport = 0, 3084012, 65535, 65535
    # Zero payload first, then choose the payload word W = ~base_sum so the
    # final ones-complement sum folds to 0xFFFF, i.e. checksum 0.
    base = bytes(IP(src=_ip(src_n), dst=_ip(dst_n)) /
                 UDP(sport=sport, dport=dport) / b"\x00\x00\x00\x00")
    seg0 = base[20:]
    pseudo0 = base[12:20] + b"\x00\x11" + struct.pack("!H", len(seg0))
    word = (~_fold(pseudo0 + seg0[:6] + b"\x00\x00" + seg0[8:])) & 0xFFFF

    payload = struct.pack("!H", word) + b"\x00\x00"
    raw = bytes(IP(src=_ip(src_n), dst=_ip(dst_n)) /
                UDP(sport=sport, dport=dport) / payload)
    seg = raw[20:]
    pseudo = raw[12:20] + b"\x00\x11" + struct.pack("!H", len(seg))
    seg_zeroed = seg[:6] + b"\x00\x00" + seg[8:]
    mine = internet_checksum(pseudo + seg_zeroed)
    wire_field = int.from_bytes(seg[6:8], "big")

    assert mine == 0, f"raw sum should be 0, got {mine}"
    assert wire_field == 0xFFFF, f"scapy should store 0xFFFF, got {wire_field:#06x}"
    assert _expected_wire_checksum(mine, 2) == wire_field
    from core.checksum import validate_ip_checksums
    assert validate_ip_checksums(raw) is None, "validator must accept RFC 768 encoding"
