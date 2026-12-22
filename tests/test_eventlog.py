"""Part 3 (logging): buffered writer, size rotation, ECS fields, rate limiting."""
import json

from core.eventlog import EventLog, ecs_event
from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine


def drop_event(i=0):
    return {"timestamp": "2026-01-01T00:00:00+00:00", "event": "packet_drop",
            "reason": "POLICY_DEFAULT_DENY", "state": "NEW", "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2", "src_port": 40000, "dst_port": 80, "protocol": "TCP"}


def test_buffered_writes_flush_when_buffer_fills(tmp_path):
    path = tmp_path / "events.json"
    log = EventLog(path, buffer_size=4, rate=0)
    for i in range(3):
        log.write(drop_event(i))
    # Buffered: nothing on disk yet.
    assert not path.exists()
    log.write(drop_event(3))  # 4th fills the buffer
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 4
    log.close()


def test_flush_interval_via_clock(tmp_path):
    now = [0.0]
    path = tmp_path / "events.json"
    log = EventLog(path, buffer_size=1000, flush_interval=1.0, rate=0, clock=lambda: now[0])
    log.write(drop_event())
    assert not path.exists()
    now[0] += 2.0
    log.write(drop_event(1))  # interval elapsed -> previous write flushed first
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    log.close()


def test_size_based_rotation(tmp_path):
    path = tmp_path / "events.json"
    log = EventLog(path, max_bytes=400, backups=2, buffer_size=1, rate=0)
    for i in range(30):
        log.write(drop_event(i))
    log.close()
    assert path.exists()
    backup = tmp_path / "events.json.1"
    assert backup.exists(), "rotation must create a .1 backup"
    # Original file rotated, not grown unbounded.
    assert path.stat().st_size < 400
    # Rotated content is preserved as valid JSON records.
    backup_records = [json.loads(l) for l in backup.read_text(encoding="utf-8").strip().splitlines()]
    assert backup_records, "backup must contain rotated events"
    assert all(r["event"]["reason"] == "POLICY_DEFAULT_DENY" for r in backup_records)


def test_ecs_field_format(tmp_path):
    path = tmp_path / "events.json"
    log = EventLog(path, buffer_size=1, rate=0)
    log.write(drop_event())
    log.close()
    record = json.loads(path.read_text(encoding="utf-8").strip().splitlines()[-1])
    assert record["@timestamp"] == "2026-01-01T00:00:00+00:00"
    assert record["event"]["reason"] == "POLICY_DEFAULT_DENY"
    assert record["event"]["category"] == ["network"]
    assert record["event"]["type"] == ["denied"]
    assert record["source"] == {"ip": "10.0.0.1", "port": 40000}
    assert record["destination"] == {"ip": "10.0.0.2", "port": 80}
    assert record["network"]["transport"] == "tcp"
    assert record["observer"]["type"] == "firewall"


def test_rate_limit_suppresses_and_summarizes(tmp_path):
    now = [0.0]
    path = tmp_path / "events.json"
    log = EventLog(path, buffer_size=1000, rate=2.0, burst=2.0, clock=lambda: now[0])
    assert log.write(drop_event(0)) is True
    assert log.write(drop_event(1)) is True
    for i in range(3):
        assert log.write(drop_event(i + 2)) is False, "burst exhausted"
    assert log.total_suppressed == 3
    # After 1s two tokens refill: the summary of suppressed events is emitted first.
    now[0] += 1.0
    assert log.write(drop_event(9)) is True
    log.close()
    records = [json.loads(l) for l in path.read_text(encoding="utf-8").strip().splitlines()]
    assert len(records) == 4  # 2 allowed + 1 summary + 1 new after refill
    kinds = [r["event"]["action"] for r in records]
    assert "log_rate_limited" in kinds
    summary = next(r for r in records if r["event"]["action"] == "log_rate_limited")
    assert summary["spi"]["suppressed"] == 3
    assert log.total_written == 4


def test_interceptor_drops_go_through_event_log(tmp_path):
    """Firewall drops are written as ECS lines by the buffered log."""
    engine = RuleEngine([], "DROP")
    fw = PacketInterceptor(engine, event_path=tmp_path / "events.json")
    result = fw.inspect({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 1,
                         "dst_port": 2, "protocol": "TCP", "flags": 2, "seq": 1})
    assert result["verdict"] == "DROP"
    # In-memory record stays flat for tests/dashboard:
    assert fw.events[0]["reason"] == "POLICY_DEFAULT_DENY"
    # ...while the file is ECS-formatted.
    fw.event_log.close()
    record = json.loads((tmp_path / "events.json").read_text(encoding="utf-8").strip().splitlines()[-1])
    assert record["event"]["reason"] == "POLICY_DEFAULT_DENY"
    assert record["source"]["ip"] == "10.0.0.1"


def test_ecs_icmp_and_port_scan_shapes():
    icmp = ecs_event({"event": "packet_drop", "reason": "POLICY_DEFAULT_DENY",
                      "src_ip": "8.8.8.8", "dst_ip": "10.0.0.1", "protocol": "ICMP",
                      "icmp_type": 8, "icmp_code": 0, "icmp_id": 5, "state": "ICMP"})
    assert icmp["spi"]["icmp"] == {"type": 8, "code": 0, "id": 5}
    assert "port" not in icmp.get("source", {})
    scan = ecs_event({"event": "port_scan", "reason": "PORT_SCAN_SUSPECTED",
                      "src_ip": "198.51.100.7", "distinct_ports": 25,
                      "window_seconds": 10.0, "blocked_seconds": 60.0})
    assert scan["event"]["kind"] == "alert"
    assert scan["event"]["category"] == ["intrusion-detection"]
    assert scan["spi"]["distinct_ports"] == 25


def test_cli_replay_flushes_events_on_exit(tmp_path):
    """CLI replays must persist buffered drops: main() closes the event log."""
    import subprocess
    import sys
    from pathlib import Path

    from scapy.all import IP, TCP, Ether, conf, wrpcap

    conf.verb = 0
    repo = Path(__file__).resolve().parents[1]
    pcap = tmp_path / "deny.pcap"
    wrpcap(str(pcap), [
        Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff") /
        IP(src="198.51.100.9", dst="10.0.0.5") /
        TCP(sport=55555, dport=4444, flags="S", seq=1),
    ])
    events = tmp_path / "events.json"
    r = subprocess.run(
        [sys.executable, "main.py", "--pcap", str(pcap),
         "--events", str(events), "--rules", "rules.yaml"],
        cwd=repo, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "DROP" in r.stdout
    # Without an explicit close/flush this file never appears for short replays.
    assert events.exists(), "events file must exist after the CLI exits"
    lines = [l for l in events.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert lines, "buffered drop events must be flushed on exit"
    import json
    last = json.loads(lines[-1])
    assert last["event"]["action"] == "drop"
    assert last["event"]["reason"] == "POLICY_DEFAULT_DENY"
