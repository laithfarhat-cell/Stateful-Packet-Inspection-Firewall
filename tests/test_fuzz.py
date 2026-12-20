"""Fuzzing: normalize() and inspect() must never raise on hostile input, and
malformed input must end in a logged DROP (the invariant the spec requires)."""
import math

from hypothesis import given, settings
from hypothesis import strategies as st

from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine

RULES = RuleEngine([{"priority": 1, "protocol": "TCP", "dst_port": [80, 443],
                     "state": "NEW", "action": "ACCEPT"},
                    {"priority": 50, "protocol": "UDP", "dst_port": [53],
                     "state": "NEW", "action": "ACCEPT"}], "DROP")


def make_fw():
    return PacketInterceptor(RULES, event_path=None)  # in-memory events only


# Raw bytes: the parse path (truncated headers, junk lengths, bad versions...).
@settings(max_examples=150, deadline=None)
@given(st.binary(min_size=0, max_size=512))
def test_fuzz_raw_bytes_never_raise(data):
    fw = make_fw()
    result = fw.inspect(data)  # must not raise
    assert result["verdict"] in ("ACCEPT", "DROP")
    if result["reason"] == "MALFORMED_PACKET":
        assert result["verdict"] == "DROP"
        assert fw.events, "malformed packets must be logged"
        assert fw.events[-1]["reason"] == "MALFORMED_PACKET"


# Dict packets with arbitrary types/values: the normalized path (bad ports,
# negative seqs, weird flags, missing keys, non-numeric fields...).
PORTISH = st.one_of(
    st.integers(-(2**31), 2**32),
    st.text(max_size=8),
    st.floats(allow_nan=True, allow_infinity=True),
    st.none(),
)

@settings(max_examples=200, deadline=None)
@given(st.dictionaries(
    st.sampled_from(["src_ip", "dst_ip", "src_port", "dst_port", "protocol",
                     "direction", "flags", "seq", "ack", "window", "payload_len",
                     "non_first_fragment", "junk_key"]),
    st.one_of(PORTISH, st.sampled_from(["TCP", "UDP", "ICMP", "SCTP", "", None]),
              st.booleans()),
    max_size=12))
def test_fuzz_dict_packets_never_raise(fields):
    fw = make_fw()
    result = fw.inspect(dict(fields))  # must not raise
    assert result["verdict"] in ("ACCEPT", "DROP")
    if result["reason"] == "MALFORMED_PACKET":
        assert result["verdict"] == "DROP"


# NaN/Infinity edge cases in numeric fields (JSON/YAML can produce these).
@settings(max_examples=100, deadline=None)
@given(st.sampled_from([math.nan, math.inf, -math.inf, -1e308, 1e308]))
def test_fuzz_extreme_numbers_never_raise(value):
    fw = make_fw()
    packet = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": value,
              "dst_port": value, "protocol": "TCP", "direction": "INBOUND",
              "flags": value, "seq": value, "ack": value, "window": value,
              "payload_len": value}
    result = fw.inspect(packet)  # must not raise
    assert result["verdict"] in ("ACCEPT", "DROP")


# Deeply nested / hostile scapy-like objects and wrong types entirely.
@settings(max_examples=100, deadline=None)
@given(st.one_of(
    st.none(), st.integers(), st.text(max_size=20), st.lists(st.integers(), max_size=5),
    st.tuples(st.text(max_size=5)),
    st.recursive(st.integers(), lambda s: st.lists(s, max_size=3), max_leaves=8)))
def test_fuzz_arbitrary_objects_never_raise(value):
    fw = make_fw()
    result = fw.inspect(value)  # must not raise
    assert result["verdict"] in ("ACCEPT", "DROP")
    if result["verdict"] == "DROP" and result.get("reason") == "MALFORMED_PACKET":
        assert fw.events, "logged drop required"
