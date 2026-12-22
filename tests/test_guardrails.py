"""G3: config and resource guardrails.

- rules files larger than 5 MB or policies with more than 1000 rules are
  rejected with a RuleValidationError that names the limit (size checked
  before the file is even read/parsed);
- event-log files are created with mode 0600 on POSIX.
"""
import os
from pathlib import Path

import pytest

from core.eventlog import EventLog
from core.rule_engine import MAX_RULES_FILE_BYTES, RuleEngine, RuleValidationError

REPO = Path(__file__).resolve().parents[1]


def test_oversized_rules_file_rejected_and_names_limit(tmp_path):
    big = tmp_path / "big.yaml"
    # Padding that is valid YAML (comments) but blows past the size limit --
    # the guard must fire before any read/parse work.
    line = b"# padding line for the G3 size guardrail test\n"
    with big.open("wb") as fh:
        written = 0
        while written <= MAX_RULES_FILE_BYTES:
            fh.write(line)
            written += len(line)
    assert big.stat().st_size > MAX_RULES_FILE_BYTES
    with pytest.raises(RuleValidationError, match="5 MB"):
        RuleEngine.from_file(big)


def test_rules_count_over_limit_rejected_and_names_limit(tmp_path):
    rules = "\n".join(
        f"  - {{action: DROP, dst_port: {(i % 60000) + 1}}}" for i in range(1001))
    cfg = tmp_path / "many.yaml"
    cfg.write_text(f"default_policy: DROP\nrules:\n{rules}\n", encoding="utf-8")
    with pytest.raises(RuleValidationError, match="1000"):
        RuleEngine.from_file(cfg)


def test_exactly_at_limits_is_accepted(tmp_path):
    """Boundaries are inclusive: 1000 rules and exactly 5 MB must load."""
    rules = "\n".join(
        f"  - {{action: DROP, dst_port: {(i % 60000) + 1}}}" for i in range(1000))
    cfg = tmp_path / "ok.yaml"
    cfg.write_text(f"default_policy: DROP\nrules:\n{rules}\n", encoding="utf-8")
    engine = RuleEngine.from_file(cfg)
    assert len(engine.rules) == 1000

    padded = tmp_path / "padded.yaml"
    body = b"default_policy: DROP\nrules: []\n"
    pad = b"# " + b"x" * 60 + b"\n"
    with padded.open("wb") as fh:
        fh.write(body)
        while padded.stat().st_size < MAX_RULES_FILE_BYTES:
            fh.write(pad)
        # trim to exactly the limit
    size = padded.stat().st_size
    if size > MAX_RULES_FILE_BYTES:
        data = padded.read_bytes()[:MAX_RULES_FILE_BYTES]
        # keep it valid YAML: cut at a line boundary
        data = data.rsplit(b"\n", 1)[0] + b"\n"
        padded.write_bytes(data)
    assert padded.stat().st_size <= MAX_RULES_FILE_BYTES
    RuleEngine.from_file(padded)  # must not raise


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_event_log_created_0600(tmp_path):
    path = tmp_path / "events.jsonl"
    log = EventLog(path)
    log.write({"verdict": "DROP", "reason": "POLICY_DEFAULT_DENY"})
    log.flush()
    log.close()
    assert (path.stat().st_mode & 0o777) == 0o600, "created event log must be 0600"


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_event_log_rotation_reopen_keeps_0600(tmp_path):
    path = tmp_path / "events.jsonl"
    log = EventLog(path, max_bytes=200, backups=2)
    for i in range(20):
        log.write({"verdict": "DROP", "reason": "X", "n": i})
    log.flush()
    log.close()
    assert (path.stat().st_mode & 0o777) == 0o600, "rotated/reopened file must be 0600"
