"""Hypothesis property tests: seq arithmetic, canonical flow keys, rule matching,
direction classification, and conntrack counter invariants."""
import ipaddress

from hypothesis import given, settings
from hypothesis import strategies as st

from core.conntrack import ConntrackTable, canonical_key
from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine
from core.tcp_fsm import seq_near

IPV4 = st.integers(0, 2**32 - 1).map(
    lambda n: f"{(n >> 24) & 255}.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}")
PORTS = st.integers(0, 65535)
PROTOS = st.sampled_from(["TCP", "UDP", "ICMP", "ICMPV6"])

# --- 1. TCP sequence-number arithmetic (wraparound) -------------------------


@settings(max_examples=200, deadline=None)
@given(st.integers(0, 2**32 - 1), st.integers(-2000, 2000))
def test_seq_near_is_symmetric_within_window(a, d):
    b = (a + d) % 2**32
    assert seq_near(a, b, 4096) == seq_near(b, a, 4096)
    assert seq_near(a, b, 4096), f"{a} -> {b} must be within 4096 of the wrap"


@settings(max_examples=200, deadline=None)
@given(st.integers(0, 2**32 - 1), st.integers(100_000, 2**30))
def test_seq_far_apart_is_not_near(a, d):
    b = (a + d) % 2**32
    assert not seq_near(a, b, 65535)
    assert not seq_near(b, a, 65535)


@settings(max_examples=100, deadline=None)
@given(st.integers(0, 2**32 - 1))
def test_seq_never_near_itself_at_zero_window(a):
    assert seq_near(a, a, 0)
    assert seq_near(a, a, 10)

# --- 2. canonical_key is direction-invariant (symmetry) ---------------------


@settings(max_examples=300, deadline=None)
@given(IPV4, PORTS, IPV4, PORTS, PROTOS)
def test_canonical_key_symmetric(a_ip, a_port, b_ip, b_port, proto):
    k1 = canonical_key(a_ip, b_ip, a_port, b_port, proto)
    k2 = canonical_key(b_ip, a_ip, b_port, a_port, proto)
    assert k1 == k2


@settings(max_examples=200, deadline=None)
@given(IPV4, PORTS, IPV4, PORTS, PROTOS)
def test_canonical_key_differs_by_tuple(a_ip, a_port, b_ip, b_port, proto):
    base = canonical_key(a_ip, b_ip, a_port, b_port, proto)
    assert canonical_key(a_ip, b_ip, a_port, (b_port + 1) % 65536, proto) != base
    other = "UDP" if proto != "UDP" else "TCP"
    assert canonical_key(a_ip, b_ip, a_port, b_port, other) != base

# --- 3. Port-rule matching semantics (set, explicit ranges, wildcards) ------


@settings(max_examples=300, deadline=None)
@given(PORTS, st.lists(PORTS, min_size=1, max_size=8, unique=True))
def test_port_list_is_set_membership(port, allowed):
    engine = RuleEngine.__new__(RuleEngine)  # only _port_match is needed
    assert engine._port_match(allowed, port) == (port in set(allowed))
    assert engine._port_match(list(allowed), port) == (port in set(allowed))


@settings(max_examples=300, deadline=None)
@given(st.integers(1, 64000), st.integers(1, 64000), PORTS)
def test_port_explicit_range(lo, hi, port):
    engine = RuleEngine.__new__(RuleEngine)
    lo, hi = sorted((lo, hi))
    expected = lo <= port <= hi
    assert engine._port_match(f"{lo}-{hi}", port) == expected
    assert engine._port_match({"from": lo, "to": hi}, port) == expected


@settings(max_examples=100, deadline=None)
@given(PORTS)
def test_port_wildcards(port):
    engine = RuleEngine.__new__(RuleEngine)
    assert engine._port_match("any", port)
    assert engine._port_match(None, port)
    assert engine._port_match([], port) is False  # empty set matches nothing


# --- 4. Direction classification -------------------------------------------


def classify(src, dst, internal):
    fw = PacketInterceptor.__new__(PacketInterceptor)
    fw.internal_networks = [ipaddress.ip_network(n, strict=False) for n in internal]
    fw._internal_cache = {}
    return fw._classify_direction(src, dst)


@settings(max_examples=300, deadline=None)
@given(st.sampled_from(["10.0.0.5", "192.168.1.7", "8.8.8.8", "1.1.1.1"]),
       st.sampled_from(["10.1.1.1", "172.16.0.9", "9.9.9.9", "203.0.113.5"]))
def test_direction_is_consistent(src, dst):
    internal = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    src_in = src.startswith(("10.", "172.16.", "192.168."))
    dst_in = dst.startswith(("10.", "172.16.", "192.168."))
    result = classify(src, dst, internal)
    expected = ("INTERNAL" if src_in and dst_in else
                "INBOUND" if dst_in else
                "OUTBOUND" if src_in else "EXTERNAL")
    assert result == expected

# --- 5. Conntrack counter invariants under random operations ----------------


@settings(max_examples=150, deadline=None)
@given(st.lists(st.tuples(st.integers(1, 50), st.integers(1, 65535),
                          st.sampled_from(["create", "est", "remove"])),
                min_size=1, max_size=40))
def test_half_open_counters_consistent(ops):
    table = ConntrackTable(max_flows=None)
    flows = {}
    for i, (src_id, port, op) in enumerate(ops):
        key = (src_id, port)
        if op == "create":
            flow = table.create(f"10.0.0.{src_id}", "10.1.1.1", port, 80, "TCP")
            if flow is not None:
                flows[key] = flow
        elif op == "est":
            flow = flows.get(key) or table.lookup(f"10.0.0.{src_id}", "10.1.1.1", port, 80, "TCP")
            if flow is not None:
                table.mark_established(flow)
                flows[key] = flow
        else:
            flow = flows.pop(key, None) or table.lookup(f"10.0.0.{src_id}", "10.1.1.1", port, 80, "TCP")
            if flow is not None:
                table.remove(flow)
    # Invariant: the per-source counter equals recomputation from the table.
    expected = {}
    for flow in table.snapshot():
        src = flow.initiator[0]
        expected[src] = expected.get(src, 0) + (1 if flow.half_open else 0)
    actual = {src: table.half_open(src) for src in expected}
    assert actual == expected
    assert table.half_open("10.0.0.99") == 0
