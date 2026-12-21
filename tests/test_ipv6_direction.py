"""G2: IPv6 direction parity.

The direction classifier already handles IPv6 (probe verified); these tests
pin that behaviour, extend it to the shipped policy (ULA fc00::/7), and add a
mixed-family property test over sampled v4/v6 address pairs.
"""
import ipaddress
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from scapy.layers.inet import TCP
from scapy.layers.inet6 import IPv6

from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine

REPO = Path(__file__).resolve().parents[1]

INTERNAL_V4 = ["10.0.0.1", "172.16.0.1", "192.168.1.1"]
EXTERNAL_V4 = ["8.8.8.8", "93.184.216.34"]
INTERNAL_V6 = ["fd00::1", "fc00::1"]
EXTERNAL_V6 = ["2001:db8::1", "2606:4700:4700::1111"]

ALL_ADDRS = INTERNAL_V4 + EXTERNAL_V4 + INTERNAL_V6 + EXTERNAL_V6

INTERNAL_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                 "fc00::/7", "fd00::/8"]
NETS = [ipaddress.ip_network(n) for n in INTERNAL_NETS]


def _is_internal(addr: str) -> bool:
    ip = ipaddress.ip_address(addr)
    return any(ip in net for net in NETS if net.version == ip.version)


def _fw() -> PacketInterceptor:
    return PacketInterceptor(RuleEngine(internal_networks=INTERNAL_NETS),
                             event_path=None)


@pytest.mark.parametrize("src,dst,expected", [
    # pure IPv6 matrix
    ("fd00::1", "fd00::2", "INTERNAL"),
    ("fd00::1", "2001:db8::1", "OUTBOUND"),
    ("2001:db8::1", "fd00::1", "INBOUND"),
    ("2001:db8::1", "2001:db8::2", "EXTERNAL"),
    # mixed-family pairs (dual-stack host)
    ("10.0.0.1", "fd00::1", "INTERNAL"),
    ("fd00::1", "10.0.0.1", "INTERNAL"),
    ("8.8.8.8", "fd00::1", "INBOUND"),
    ("fd00::1", "8.8.8.8", "OUTBOUND"),
])
def test_direction_matrix_v4_v6(src, dst, expected):
    assert _fw()._classify_direction(src, dst) == expected


@given(st.sampled_from(ALL_ADDRS), st.sampled_from(ALL_ADDRS))
def test_mixed_family_direction_is_membership_consistent(src, dst):
    """Property: direction is exactly the (src_internal, dst_internal) pair."""
    src_in, dst_in = _is_internal(src), _is_internal(dst)
    expected = ("INTERNAL" if src_in and dst_in else
                "OUTBOUND" if src_in else
                "INBOUND" if dst_in else "EXTERNAL")
    assert _fw()._classify_direction(src, dst) == expected


def test_shipped_rules_treat_ula_as_internal():
    """rules.yaml ships fc00::/7: ULA addresses are internal (like RFC1918)."""
    engine = RuleEngine.from_file(REPO / "rules.yaml")
    assert any(net.version == 6 for net in engine.internal_networks), \
        "shipped internal_networks must include a v6 CIDR (ULA fc00::/7)"


def test_shipped_rules_v6_inbound_denied_for_unlisted_port():
    """external v6 -> internal v6 on a non-allowed port is denied (G2)."""
    engine = RuleEngine.from_file(REPO / "rules.yaml")
    fw = PacketInterceptor(engine, event_path=None)
    pkt = IPv6(src="2001:db8::53", dst="fd00:1::10") / TCP(dport=3333, flags="S", seq=1000)
    result = fw.inspect(pkt)
    assert result["packet"]["direction"] == "INBOUND"
    assert result["verdict"] == "DROP"
    assert result["reason"] == "POLICY_DEFAULT_DENY"


def test_shipped_rules_v6_inbound_allowed_port_parity():
    """v6 external -> internal dport 443 is accepted like its v4 twin."""
    engine = RuleEngine.from_file(REPO / "rules.yaml")
    fw = PacketInterceptor(engine, event_path=None)
    pkt = IPv6(src="2001:db8::53", dst="fd00:1::10") / TCP(dport=443, flags="S", seq=1000)
    result = fw.inspect(pkt)
    assert result["packet"]["direction"] == "INBOUND"
    assert result["verdict"] == "ACCEPT"


def test_cli_accepts_v6_internal_net(capsys, tmp_path):
    """--internal-net fd00::/8 parses and runs the synthetic showcase."""
    import main as main_module
    rc = main_module.main(["--mode", "replay", "--internal-net", "fd00::/8",
                           "--events", str(tmp_path / "events.jsonl")])
    assert rc == 0
    out = capsys.readouterr().out
    assert "valid SYN" in out
