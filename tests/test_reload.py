"""Part 3: hot reload of rules on file change / SIGHUP.

Invalid files are rejected with a logged event and the old rules stay active;
existing flows (including ESTABLISHED) survive a reload.
"""
from pathlib import Path

from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine
from core.rule_watcher import RuleWatcher

REPO_ROOT = Path(__file__).resolve().parents[1]

DENY = """
default_policy: DROP
rules: []
"""
ALLOW_HTTP = """
default_policy: DROP
rules:
  - priority: 10
    protocol: TCP
    dst_port: [80]
    state: NEW
    action: ACCEPT
"""


def handshake(fw):
    assert fw.inspect({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 40000,
                       "dst_port": 80, "protocol": "TCP", "direction": "INBOUND",
                       "flags": 2, "seq": 100})["verdict"] == "ACCEPT"
    assert fw.inspect({"src_ip": "10.0.0.2", "dst_ip": "10.0.0.1", "src_port": 80,
                       "dst_port": 40000, "protocol": "TCP", "direction": "OUTBOUND",
                       "flags": 18, "seq": 900, "ack": 101})["verdict"] == "ACCEPT"
    assert fw.inspect({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 40000,
                       "dst_port": 80, "protocol": "TCP", "direction": "INBOUND",
                       "flags": 16, "seq": 101, "ack": 901})["verdict"] == "ACCEPT"


def new_syn(port=80, src_port=40001):
    return {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": src_port,
            "dst_port": port, "protocol": "TCP", "direction": "INBOUND",
            "flags": 2, "seq": 555}


def test_reload_swaps_rules_and_keeps_flows(tmp_path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(ALLOW_HTTP, encoding="utf-8")
    fw = PacketInterceptor(RuleEngine.from_file(rules_path),
                           event_path=tmp_path / "events.json")
    handshake(fw)
    assert fw.inspect(new_syn())["verdict"] == "ACCEPT"
    flows_before = len(fw.table)
    assert flows_before == 2  # handshake flow + the fresh SYN above
    # Reload to DENY: new SYNs denied, existing flow keeps working.
    assert fw.reload_rules(RuleEngine.from_file(_write(tmp_path, DENY))) is True
    assert fw.inspect(new_syn(src_port=40002))["verdict"] == "DROP"
    data = fw.inspect({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 40000,
                       "dst_port": 80, "protocol": "TCP", "direction": "INBOUND",
                       "flags": 24, "seq": 101, "ack": 901, "payload_len": 5})
    assert data["verdict"] == "ACCEPT", "ESTABLISHED flow must survive reload"
    assert len(fw.table) == flows_before
    assert any(e.get("event") == "rules_reloaded" for e in fw.events)


def _write(tmp_path, text):
    path = tmp_path / "rules.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_watcher_keeps_old_rules_on_invalid_file(tmp_path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(ALLOW_HTTP, encoding="utf-8")
    fw = PacketInterceptor(RuleEngine.from_file(rules_path),
                           event_path=tmp_path / "events.json")
    watcher = RuleWatcher(rules_path, fw)
    assert fw.inspect(new_syn())["verdict"] == "ACCEPT"
    engine_before = fw.rules

    # Break the file: unknown key -> validation error.
    rules_path.write_text("default_policy: DROP\nrulez: []\n", encoding="utf-8")
    assert watcher.check_once() == "error"
    assert fw.rules is engine_before, "invalid reload must keep the old rules"
    assert fw.inspect(new_syn(src_port=40002))["verdict"] == "ACCEPT", "old rules still active"
    failures = [e for e in fw.events if e.get("event") == "rules_reload_failed"]
    assert failures and "rulez" in failures[0]["error"]


def test_watcher_reloads_on_valid_change(tmp_path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(ALLOW_HTTP, encoding="utf-8")
    fw = PacketInterceptor(RuleEngine.from_file(rules_path),
                           event_path=tmp_path / "events.json")
    watcher = RuleWatcher(rules_path, fw)
    assert watcher.check_once() is None  # no change yet
    rules_path.write_text(DENY, encoding="utf-8")
    assert watcher.check_once() == "reloaded"
    assert fw.inspect(new_syn(port=80))["verdict"] == "DROP"
    assert any(e.get("event") == "rules_reloaded" for e in fw.events)


def test_cli_overrides_survive_reload(tmp_path):
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(DENY, encoding="utf-8")
    fw = PacketInterceptor(RuleEngine.from_file(rules_path),
                           event_path=tmp_path / "events.json",
                           internal_networks=["192.0.2.0/24"], tcp_loose=True)
    fw.reload_rules(RuleEngine.from_file(_write(tmp_path, """
default_policy: DROP
internal_networks: ["10.0.0.0/8"]
tcp_loose: false
rules: []
""")))
    # CLI overrides win over the new file.
    assert fw._classify_direction("10.0.0.10", "8.8.8.8") == "EXTERNAL"
    assert fw._classify_direction("192.0.2.5", "8.8.8.8") == "OUTBOUND"
    assert fw.tcp_loose is True
