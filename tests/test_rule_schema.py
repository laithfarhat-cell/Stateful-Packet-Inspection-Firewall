"""Regression tests: port lists are SETS, ranges are explicit, schema is validated.

Bug 1.3: dst_port: [80, 443] silently meant the RANGE 80-443, so the shipped policy
opened every port from 80 to 443 (a SYN to port 300 was accepted). A YAML list now
means a set of ports; ranges must be written "8000-8100" or {from: 8000, to: 8100}.
Invalid rules are rejected at load time with the rule index -- never ignored.
"""
import pytest

from core.rule_engine import RuleEngine, RuleValidationError


def engine_with(rule, default="DROP"):
    return RuleEngine([rule], default)


def match_dst(rule, port, **packet_overrides):
    packet = {"src_ip": "10.0.0.1", "dst_ip": "192.0.2.10", "src_port": 40000,
              "dst_port": port, "protocol": "TCP", "direction": "INBOUND"}
    packet.update(packet_overrides)
    return engine_with(rule).evaluate(packet, packet_overrides.get("state", "NEW"))


# ---------------------------------------------------------------- set semantics

def test_port_list_is_a_set_not_a_range():
    """[80, 443] must match 80 and 443 only -- NOT the range 80..443 (security)."""
    rule = {"priority": 1, "dst_port": [80, 443], "action": "ACCEPT"}
    assert match_dst(rule, 80) == "ACCEPT"
    assert match_dst(rule, 443) == "ACCEPT"
    # Port 300 was accepted before the fix because [80,443] was read as a range.
    assert match_dst(rule, 300) == "DROP"
    assert match_dst(rule, 79) == "DROP"
    assert match_dst(rule, 444) == "DROP"


def test_explicit_range_string_and_dict():
    rule_str = {"priority": 1, "dst_port": "8000-8100", "action": "ACCEPT"}
    assert match_dst(rule_str, 8000) == "ACCEPT"
    assert match_dst(rule_str, 8050) == "ACCEPT"
    assert match_dst(rule_str, 8100) == "ACCEPT"
    assert match_dst(rule_str, 7999) == "DROP"
    assert match_dst(rule_str, 8101) == "DROP"

    rule_dict = {"priority": 1, "dst_port": {"from": 9000, "to": 9100}, "action": "ACCEPT"}
    assert match_dst(rule_dict, 9000) == "ACCEPT"
    assert match_dst(rule_dict, 9100) == "ACCEPT"
    assert match_dst(rule_dict, 9101) == "DROP"


def test_mixed_list_of_ports_and_ranges():
    rule = {"priority": 1, "dst_port": [22, "8000-8100", {"from": 9000, "to": 9100}], "action": "ACCEPT"}
    assert match_dst(rule, 22) == "ACCEPT"
    assert match_dst(rule, 8050) == "ACCEPT"
    assert match_dst(rule, 9050) == "ACCEPT"
    assert match_dst(rule, 500) == "DROP"


def test_three_element_list_no_longer_crashes():
    """Pre-fix, lists with != 2 elements crashed evaluate() with int(list)."""
    rule = {"priority": 1, "dst_port": [22, 80, 443], "action": "ACCEPT"}
    assert match_dst(rule, 80) == "ACCEPT"
    assert match_dst(rule, 8080) == "DROP"


def test_src_port_list_is_a_set_too():
    rule = {"priority": 1, "src_port": [53, 123], "action": "ACCEPT"}
    assert match_dst(rule, 80, src_port=53, dst_port=9999) == "ACCEPT"
    assert match_dst(rule, 80, src_port=999, dst_port=9999) == "DROP"


def test_single_int_any_and_default_still_work():
    assert match_dst({"priority": 1, "dst_port": 22, "action": "ACCEPT"}, 22) == "ACCEPT"
    assert match_dst({"priority": 1, "dst_port": 22, "action": "ACCEPT"}, 23) == "DROP"
    assert match_dst({"priority": 1, "dst_port": "any", "action": "ACCEPT"}, 31337) == "ACCEPT"
    assert match_dst({"priority": 1, "action": "ACCEPT"}, 31337) == "ACCEPT"


# ------------------------------------------------------------ schema validation

def write_rules(tmp_path, text):
    path = tmp_path / "rules.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def assert_rejected(tmp_path, text, *needles):
    path = write_rules(tmp_path, text)
    with pytest.raises(RuleValidationError) as exc:
        RuleEngine.from_file(path)
    msg = str(exc.value)
    for needle in needles:
        assert needle in msg, f"expected {needle!r} in error: {msg}"
    return msg


def test_unknown_rule_key_rejected_with_index(tmp_path):
    assert_rejected(tmp_path, """
default_policy: DROP
rules:
  - priority: 10
    protocol: TCP
    actionn: ACCEPT
""", "rules[0]", "actionn")


def test_unknown_top_level_key_rejected(tmp_path):
    assert_rejected(tmp_path, """
default_policy: DROP
rulez: []
""", "rulez")


def test_bad_cidr_rejected_with_index(tmp_path):
    assert_rejected(tmp_path, """
default_policy: DROP
rules:
  - priority: 1
    src: "10.0.0.0/99"
    action: ACCEPT
""", "rules[0]", "src")


def test_bad_port_rejected_with_index(tmp_path):
    assert_rejected(tmp_path, """
default_policy: DROP
rules:
  - priority: 1
    dst_port: 70000
    action: ACCEPT
""", "rules[0]", "dst_port")
    assert_rejected(tmp_path, """
default_policy: DROP
rules:
  - priority: 1
    dst_port: [80, 99999]
    action: ACCEPT
""", "rules[0]", "dst_port")
    assert_rejected(tmp_path, """
default_policy: DROP
rules:
  - priority: 1
    dst_port: "8000-abc"
    action: ACCEPT
""", "rules[0]", "dst_port")


def test_bad_action_rejected_with_index(tmp_path):
    assert_rejected(tmp_path, """
default_policy: DROP
rules:
  - priority: 10
    action: ACCEPTT
  - priority: 20
    action: DROP
""", "rules[0]", "ACCEPTT")


def test_bad_default_policy_rejected(tmp_path):
    assert_rejected(tmp_path, """
default_policy: PEPE
rules: []
""", "default_policy")


def test_bad_internal_network_cidr_rejected(tmp_path):
    assert_rejected(tmp_path, """
default_policy: DROP
internal_networks:
  - "300.1.1.1/8"
rules: []
""", "internal_networks")


def test_bad_protocol_state_direction_rejected(tmp_path):
    assert_rejected(tmp_path, """
default_policy: DROP
rules:
  - protocol: SCTP
    action: ACCEPT
""", "rules[0]", "protocol")
    assert_rejected(tmp_path, """
default_policy: DROP
rules:
  - state: HALFOPEN
    action: ACCEPT
""", "rules[0]", "state")
    assert_rejected(tmp_path, """
default_policy: DROP
rules:
  - direction: SIDEWAYS
    action: ACCEPT
""", "rules[0]", "direction")


def test_valid_shipped_rules_load():
    from pathlib import Path
    engine = RuleEngine.from_file(Path(__file__).resolve().parents[1] / "rules.yaml")
    assert engine.default == "DROP"
    assert len(engine.rules) == 3
    assert [str(n) for n in engine.internal_networks] == ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
