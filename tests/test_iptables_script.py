"""Part 3: live-mode safety wrapper -- setup_iptables.sh --apply/--rollback-after.

Runs the script in DRYRUN=1 mode (prints iptables commands instead of running
them), so no root or iptables is required.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "setup_iptables.sh"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32",
    reason="the safety wrapper is a POSIX shell script")


def run_script(tmp_path, *args, env_extra=None):
    env = {**os.environ, "DRYRUN": "1",
           "ROLLBACK_PID_FILE": str(tmp_path / "rollback.pid")}
    env.update(env_extra or {})
    return subprocess.run(["bash", str(SCRIPT), *args], env=env,
                          capture_output=True, text=True, timeout=30)


def test_setup_dryrun_prints_queue_rule(tmp_path):
    r = run_script(tmp_path, "setup")
    assert r.returncode == 0, r.stderr
    assert "NFQUEUE --queue-num 0" in r.stdout
    assert "iptables -I INPUT 1 -j SPI_FIREWALL_TEST" in r.stdout


def test_queue_bypass_flag(tmp_path):
    r = run_script(tmp_path, "setup", "--queue-bypass")
    assert r.returncode == 0, r.stderr
    assert "--queue-bypass" in r.stdout


def test_apply_sets_auto_rollback_timer(tmp_path):
    r = run_script(tmp_path, "--apply", "--rollback-after", "60")
    assert r.returncode == 0, r.stderr
    assert "Auto-rollback in 60s" in r.stdout
    assert "--confirm" in r.stdout
    assert (tmp_path / "rollback.pid").exists()
    # Confirm keeps the rules and kills the timer.
    r2 = run_script(tmp_path, "--confirm")
    assert r2.returncode == 0, r2.stderr
    assert "Auto-rollback cancelled" in r2.stdout
    assert not (tmp_path / "rollback.pid").exists()


def test_teardown_cancels_pending_rollback(tmp_path):
    r = run_script(tmp_path, "--apply", "--rollback-after", "60")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "rollback.pid").exists()
    r2 = run_script(tmp_path, "teardown")
    assert r2.returncode == 0, r2.stderr
    assert "removed" in r2.stdout
    assert not (tmp_path / "rollback.pid").exists()


def test_rollback_after_zero_means_no_timer(tmp_path):
    r = run_script(tmp_path, "--apply", "--rollback-after", "0")
    assert r.returncode == 0, r.stderr
    assert "No auto-rollback" in r.stdout
    assert not (tmp_path / "rollback.pid").exists()


def test_invalid_arguments_exit_2(tmp_path):
    r = run_script(tmp_path, "--nonsense")
    assert r.returncode == 2
    r2 = run_script(tmp_path, "--rollback-after", "abc")
    assert r2.returncode == 2


def test_confirm_without_timer_fails(tmp_path):
    r = run_script(tmp_path, "--confirm")
    assert r.returncode == 1
