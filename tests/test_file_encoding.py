"""A3: file encoding -- BOM, non-ASCII text, clean decode errors, JSON.

Windows runs the test suite with the locale codec (cp1252), so every
read/write path must pin UTF-8 explicitly; a rules file written by a
Windows editor may carry a UTF-8 BOM, and ``from_file`` must strip it
(``utf-8-sig``) instead of turning the first key into ``ï»¿default_policy``.
"""
import json

import pytest

from core.eventlog import EventLog
from core.rule_engine import RuleEngine, RuleValidationError


def test_rules_file_with_bom_loads(tmp_path):
    cfg = tmp_path / "rules.yaml"
    cfg.write_bytes(b"\xef\xbb\xbf" +
                    "default_policy: DROP\nrules: []\n".encode("utf-8"))
    engine = RuleEngine.from_file(cfg)
    assert engine.default == "DROP"


def test_rules_file_with_arabic_comment_loads(tmp_path):
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        "# قاعدة السماح للويب\ndefault_policy: DROP\nrules: []\n",
        encoding="utf-8")
    engine = RuleEngine.from_file(cfg)
    assert engine.default == "DROP"


def test_invalid_utf8_gives_clean_rule_validation_error(tmp_path):
    payload = b"default_policy: DROP\nrules: []\n\xff\xfe not utf-8\n"
    bad_at = payload.index(b"\xff")
    cfg = tmp_path / "rules.yaml"
    cfg.write_bytes(payload)
    with pytest.raises(RuleValidationError) as excinfo:
        RuleEngine.from_file(cfg)
    message = str(excinfo.value)
    assert str(cfg) in message, f"error must name the file: {message}"
    assert f"byte offset {bad_at}" in message, message


def test_event_log_non_ascii_round_trip(tmp_path):
    path = tmp_path / "events.jsonl"
    log = EventLog(path, rate=0)
    # `error` is one of the fields ecs_event() passes through verbatim.
    log.write({"event": "packet_drop", "reason": "POLICY_DEFAULT_DENY",
               "error": "رفض الاتصال", "src_port": 443})
    log.close()
    raw = path.read_bytes()
    # human-readable: the Arabic text itself, not \uXXXX escapes
    assert "رفض الاتصال".encode("utf-8") in raw, raw[:400]
    # ...and still one valid JSON document per line
    obj = json.loads(raw.decode("utf-8").strip().splitlines()[-1])
    assert obj["spi"]["error"] == "رفض الاتصال"
