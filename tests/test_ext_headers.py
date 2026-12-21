"""SEC-5: IPv6 extension-header chain policy and IPv4 source routing.

RFC 5095 deprecated IPv6 Routing Header type 0 (RH0) for amplification and
firewall-bypass reasons; this suite reproduces the review findings (RH0 SYN
accepted, hop-by-hop not first, unbounded chains, IPv4 LSRR/SSRR accepted)
and pins the required drops: IPV6_RH0, IPV6_EXT_CHAIN_TOO_LONG,
IPV6_EXT_ORDER, IPV6_ROUTING_HEADER, IPV4_SOURCE_ROUTE.

Every packet is built with scapy and re-parsed from its wire bytes.
"""
import pytest
from scapy.all import IP, TCP, IPv6, conf
from scapy.layers.inet import IPOption_LSRR, IPOption_RR, IPOption_SSRR
from scapy.layers.inet6 import IPv6ExtHdrDestOpt, IPv6ExtHdrHopByHop, IPv6ExtHdrRouting

from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine

conf.verb = 0

V6SRC, V6DST = "2001:db8::1", "2001:db8::2"


def wire(pkt):
    raw = bytes(pkt)
    return IPv6(raw) if raw[0] >> 4 == 6 else IP(raw)


def make_fw(tmp_path, rules_yaml=None):
    if rules_yaml is not None:
        cfg = tmp_path / "rules.yaml"
        cfg.parent.mkdir(parents=True, exist_ok=True)
        cfg.write_text(rules_yaml, encoding="utf-8")
        engine = RuleEngine.from_file(cfg)
    else:
        engine = RuleEngine([], "ACCEPT")
    return PacketInterceptor(engine, event_path=tmp_path / "events.jsonl")


# ------------------------------------------------------------- IPv6 policy

def test_rh0_syn_dropped(tmp_path):
    """SEC-5 repro: RH0 SYN to an allowed port must not be accepted."""
    fw = make_fw(tmp_path)
    pkt = wire(IPv6(src=V6SRC, dst=V6DST) /
               IPv6ExtHdrRouting(type=0, segleft=1,
                                 addresses=["2001:db8::9"]) /
               TCP(sport=40000, dport=443, flags="S", seq=1))
    r = fw.inspect(pkt)
    assert (r["verdict"], r["reason"]) == ("DROP", "IPV6_RH0")
    assert len(fw.table) == 0, "no flow may be created for an RH0 packet"


def test_rh_type1_nimrod_always_dropped(tmp_path):
    # Unconditional: even a config that tries to allow type1 cannot -- the
    # schema rejects it (asserted in allow_types_rejects) and the policy
    # drops it under the default config.
    fw = make_fw(tmp_path)
    pkt = wire(IPv6(src=V6SRC, dst=V6DST) /
               IPv6ExtHdrRouting(type=1, segleft=1,
                                 addresses=["2001:db8::9"]) /
               TCP(sport=40000, dport=443, flags="S", seq=1))
    r = fw.inspect(pkt)
    assert (r["verdict"], r["reason"]) == ("DROP", "IPV6_ROUTING_HEADER")


def test_rh_type2_dropped_by_default_then_allowed(tmp_path):
    fw = make_fw(tmp_path)
    pkt = wire(IPv6(src=V6SRC, dst=V6DST) /
               IPv6ExtHdrRouting(type=2, segleft=1,
                                 addresses=["2001:db8::9"]) /
               TCP(sport=40000, dport=443, flags="S", seq=1))
    r = fw.inspect(pkt)
    assert (r["verdict"], r["reason"]) == ("DROP", "IPV6_ROUTING_HEADER")

    fw2 = make_fw(tmp_path / "allow", rules_yaml=(
        "default_policy: ACCEPT\n"
        "ipv6_routing_header:\n"
        "  allow_types: [2]\n"))
    pkt2 = wire(IPv6(src=V6SRC, dst=V6DST) /
                IPv6ExtHdrRouting(type=2, segleft=1,
                                  addresses=["2001:db8::9"]) /
                TCP(sport=40000, dport=443, flags="S", seq=1))
    r2 = fw2.inspect(pkt2)
    assert r2["verdict"] == "ACCEPT", "allow_types: [2] follows normal rules"
    assert len(fw2.table) == 1


def test_allow_types_rejects_type0_and_unknown_values(tmp_path):
    # NOTE: match on the schema prefix, never a bare substring -- tmp_path
    # contains this test's name ("allow_types"), which would otherwise make
    # any path-bearing exception message appear to match.
    with pytest.raises(Exception, match=r"ipv6_routing_header\.allow_types"):
        make_fw(tmp_path, rules_yaml=(
            "default_policy: ACCEPT\n"
            "ipv6_routing_header:\n"
            "  allow_types: [0]\n"))     # RH0 can never be allowed
    with pytest.raises(Exception, match=r"ipv6_routing_header\.allow_types"):
        make_fw(tmp_path, rules_yaml=(
            "default_policy: ACCEPT\n"
            "ipv6_routing_header:\n"
            "  allow_types: [9]\n"))     # only types 2/3/4 are configurable
    with pytest.raises(Exception, match=r"ipv6_routing_header\.allow_types"):
        make_fw(tmp_path, rules_yaml=(
            "default_policy: ACCEPT\n"
            "ipv6_routing_header:\n"
            "  allow_types: [1]\n"))     # Nimrod can never be allowed either


def test_ext_chain_too_long_dropped(tmp_path):
    fw = make_fw(tmp_path)
    pkt = IPv6(src=V6SRC, dst=V6DST)
    # Hop-by-hop first, then 9 destination-options headers = chain of 10.
    pkt = pkt / IPv6ExtHdrHopByHop()
    for _ in range(9):
        pkt = pkt / IPv6ExtHdrDestOpt()
    pkt = pkt / TCP(sport=40000, dport=443, flags="S", seq=1)
    r = fw.inspect(wire(pkt))
    assert (r["verdict"], r["reason"]) == ("DROP", "IPV6_EXT_CHAIN_TOO_LONG")


def test_hop_by_hop_not_first_dropped(tmp_path):
    fw = make_fw(tmp_path)
    pkt = wire(IPv6(src=V6SRC, dst=V6DST) /
               IPv6ExtHdrDestOpt() /
               IPv6ExtHdrHopByHop() /
               TCP(sport=40000, dport=443, flags="S", seq=1))
    r = fw.inspect(pkt)
    assert (r["verdict"], r["reason"]) == ("DROP", "IPV6_EXT_ORDER")


def test_normal_ipv6_tcp_flow_unchanged(tmp_path):
    """Regression guard: plain IPv6 handshakes still work end to end."""
    fw = make_fw(tmp_path)
    syn = wire(IPv6(src=V6SRC, dst=V6DST) /
               TCP(sport=40000, dport=443, flags="S", seq=1000,
                   options=[("SAckOK", b""), ("WScale", 7)]))
    assert fw.inspect(syn)["verdict"] == "ACCEPT"
    sa = wire(IPv6(src=V6DST, dst=V6SRC) /
              TCP(sport=443, dport=40000, flags="SA", seq=5000, ack=1001,
                  options=[("SAckOK", b""), ("WScale", 8)]))
    assert fw.inspect(sa)["verdict"] == "ACCEPT"
    ack = wire(IPv6(src=V6SRC, dst=V6DST) /
               TCP(sport=40000, dport=443, flags="A", seq=1001, ack=5001))
    r = fw.inspect(ack)
    assert r["verdict"] == "ACCEPT"
    flow = fw.table.lookup(V6SRC, V6DST, 40000, 443, "TCP")
    assert flow is not None and flow.state == "ESTABLISHED"
    data = wire(IPv6(src=V6SRC, dst=V6DST) /
                TCP(sport=40000, dport=443, flags="PA", seq=1001,
                    ack=5001) / b"hello")
    assert fw.inspect(data)["verdict"] == "ACCEPT"


def test_static_policy_precedes_checksum_gate(tmp_path):
    """Both gates are side-effect-free; the policy reason wins (SEC-5)."""
    fw = make_fw(tmp_path)
    pkt = wire(IPv6(src=V6SRC, dst=V6DST) /
               IPv6ExtHdrRouting(type=0, segleft=1,
                                 addresses=["2001:db8::9"]) /
               TCP(sport=40000, dport=443, flags="S", seq=1, chksum=0xDEAD))
    r = fw.inspect(pkt)
    assert (r["verdict"], r["reason"]) == ("DROP", "IPV6_RH0")
    # For a normal packet the SEC-1 checksum gate still reports BAD_CHECKSUM.
    plain = wire(IPv6(src=V6SRC, dst=V6DST) /
                 TCP(sport=40000, dport=443, flags="S", seq=1, chksum=0xDEAD))
    r2 = fw.inspect(plain)
    assert (r2["verdict"], r2["reason"]) == ("DROP", "BAD_CHECKSUM")


# ------------------------------------------------------------ IPv4 options

def test_ipv4_lsrr_dropped_by_default(tmp_path):
    fw = make_fw(tmp_path)
    pkt = wire(IP(src="10.0.0.1", dst="10.0.0.2",
                  options=[IPOption_LSRR(pointer=4, routers=["192.0.2.1"])]) /
               TCP(sport=40000, dport=80, flags="S", seq=1))
    r = fw.inspect(pkt)
    assert (r["verdict"], r["reason"]) == ("DROP", "IPV4_SOURCE_ROUTE")


def test_ipv4_ssrr_and_record_route_dropped(tmp_path):
    fw = make_fw(tmp_path)
    ssrr = wire(IP(src="10.0.0.1", dst="10.0.0.2",
                   options=[IPOption_SSRR(pointer=4, routers=["192.0.2.1"])]) /
                TCP(sport=40000, dport=80, flags="S", seq=1))
    assert fw.inspect(ssrr)["reason"] == "IPV4_SOURCE_ROUTE"
    rr = wire(IP(src="10.0.0.1", dst="10.0.0.2",
                 options=[IPOption_RR(pointer=4, routers=["192.0.2.1"])]) /
              TCP(sport=40000, dport=80, flags="S", seq=1))
    assert fw.inspect(rr)["reason"] == "IPV4_SOURCE_ROUTE"


def test_ipv4_source_route_allow_config(tmp_path):
    fw = make_fw(tmp_path, rules_yaml=(
        "default_policy: ACCEPT\n"
        "ipv4_source_route: allow\n"))
    pkt = wire(IP(src="10.0.0.1", dst="10.0.0.2",
                  options=[IPOption_LSRR(pointer=4, routers=["192.0.2.1"])]) /
               TCP(sport=40000, dport=80, flags="S", seq=1))
    assert fw.inspect(pkt)["verdict"] == "ACCEPT"


def test_plain_ipv4_options_still_accepted(tmp_path):
    """Timestamp/NOP options are not source routing and stay allowed."""
    fw = make_fw(tmp_path)
    from scapy.layers.inet import IPOption_NOP
    pkt = wire(IP(src="10.0.0.1", dst="10.0.0.2",
                  options=[IPOption_NOP(), IPOption_NOP()]) /
               TCP(sport=40000, dport=80, flags="S", seq=1))
    assert fw.inspect(pkt)["verdict"] == "ACCEPT"
