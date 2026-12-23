#!/usr/bin/env python3
"""B7: fail-mode & recovery -- fw death, restart, auto-rollback, queue-bypass.

Phases (short traffic legs through the inline path, b1 sender/receiver):

  A sanity     rules + fw up -> delivery ok
  B fw killed  SIGKILL the fw mid-run -> WITHOUT --queue-bypass the kernel
               drops queued packets: delivery ~0 (fail-closed, documented)
  C fw restart spawn fw again (+ warmup) -> delivery resumes (recovery)
  D rollback   wrapper --apply --rollback-after 15 with NO fw: after the
               timer the rules are gone -> bare-forward delivery resumes
               (the safety wrapper's auto-rollback is the recovery path)
  E bypass     wrapper --apply --queue-bypass with NO fw: the kernel
               ACCEPTs when the firewall process is gone (documented
               fail-open flag) -> delivery ok, then teardown

Safety: every rule change goes through scripts/setup_iptables.sh (each
phase tears down before the next; the rollback timer also covers crashes).

Exit: 0 PASS, 1 FAIL, 2 setup error, 3 NOT RUNNABLE (venue: CI live-lab).
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
B1 = REPO / "lab" / "b1_throughput.py"
WRAPPER = REPO / "scripts" / "setup_iptables.sh"
RATE = 2000
LEG_SECONDS = 4.0


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=False, text=True, capture_output=True, **kw)


def _spawn(cmd: list[str], log: Path) -> subprocess.Popen:
    log.parent.mkdir(parents=True, exist_ok=True)
    fh = open(log, "ab")
    return subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, cwd=REPO)


def _stop(proc, timeout: float = 30.0) -> int:
    if proc is None:
        return 0
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    return proc.returncode or 0


def _leg(tag: str, out_dir: Path) -> dict:
    """One measured traffic leg: receiver + sender for LEG_SECONDS."""
    recv_out = out_dir / f"{tag}-recv.json"
    send_out = out_dir / f"{tag}-send.json"
    for f in (recv_out, send_out):
        f.unlink(missing_ok=True)
    recv = _spawn(["ip", "netns", "exec", "spi-server", sys.executable, str(B1),
                   "--role", "receiver", "--duration", str(LEG_SECONDS),
                   "--grace", "1.0", "--out", str(recv_out)],
                  out_dir / f"{tag}-recv.log")
    time.sleep(0.5)
    send = _spawn(["ip", "netns", "exec", "spi-client", sys.executable, str(B1),
                   "--role", "sender", "--duration", str(LEG_SECONDS),
                   "--rate", str(RATE), "--out", str(send_out)],
                  out_dir / f"{tag}-send.log")
    # Wait for the NATURAL exit of both workers (deadline + grace) before any
    # SIGTERM -- _stop() terminates immediately, and a term during the run
    # kills the receiver before it writes its stats file (same race as B6).
    try:
        send.wait(timeout=LEG_SECONDS + 15)
    except subprocess.TimeoutExpired:
        pass
    _stop(send, timeout=10)
    try:
        recv.wait(timeout=LEG_SECONDS + 15)
    except subprocess.TimeoutExpired:
        pass
    _stop(recv, timeout=10)
    try:
        sent = json.loads(send_out.read_text(encoding="utf-8"))["sent"]
        recvd = json.loads(recv_out.read_text(encoding="utf-8"))["pkts"]
    except (OSError, ValueError, KeyError):
        return {"sent": -1, "received": -1, "ratio": 0.0}
    ratio = (recvd / sent) if sent > 0 else 0.0
    return {"sent": sent, "received": recvd, "ratio": ratio}


def _start_fw(events: Path, out_log: Path) -> subprocess.Popen:
    return _spawn(["ip", "netns", "exec", "spi-fw", sys.executable, "main.py",
                   "--mode", "live", "--queue", "0", "--queue-direction", "0=FORWARD",
                   "--events", str(events), "--drop-privileges", "",
                   "--rules", "lab/rules-lab.yaml", "--metrics-port", "0"],
                  out_log)


def _wrapper(*flags: str) -> subprocess.CompletedProcess:
    return _run(["ip", "netns", "exec", "spi-fw", str(WRAPPER), *flags])


def role_orchestrator(args) -> int:
    if os.geteuid() != 0:
        print("B7: must run as root (sudo)", file=sys.stderr)
        return 2
    for ns in ("spi-client", "spi-fw", "spi-server", "spi-attacker"):
        if _run(["ip", "netns", "list"]).stdout.find(ns) < 0:
            print(f"B7: namespace {ns} missing -- run lab/setup.sh first",
                  file=sys.stderr)
            return 2
    if importlib.util.find_spec("netfilterqueue") is None:
        print("B7: NOT RUNNABLE here -- NetfilterQueue not installed "
              "(venue: CI live-lab; see lab/README.md)", file=sys.stderr)
        return 3

    out_dir = Path("/tmp/b7")
    out_dir.mkdir(exist_ok=True)
    events = out_dir / "events.jsonl"
    events.unlink(missing_ok=True)
    checks: list[tuple[str, bool, str]] = []
    fail = False

    def check(label: str, ok: bool, detail: str = ""):
        nonlocal fail
        checks.append((label, ok, detail))
        if not ok:
            fail = True

    fw = None
    try:
        # ---- A: sanity with rules + fw up
        applied = _wrapper("--apply", "--rollback-after", "600")
        print(applied.stdout.strip(), flush=True)
        check("A: wrapper applied", applied.returncode == 0)
        fw = _start_fw(events, out_dir / "fw.log")
        time.sleep(1.5)
        check("A: fw running", fw.poll() is None)
        _run(["ip", "netns", "exec", "spi-client", sys.executable, str(B1),
              "--role", "warmup"])
        time.sleep(1.0)
        leg = _leg("a-sanity", out_dir)
        check("A: delivery with fw inline", leg["ratio"] >= 0.98,
              json.dumps(leg))

        # ---- B: SIGKILL the fw -> fail-closed (no --queue-bypass)
        fw.kill()          # SIGKILL: no graceful drain, the harshest case
        fw.wait(timeout=10)
        leg = _leg("b-dead", out_dir)
        check("B: fw death fails closed (delivery ~0 without bypass)",
              leg["sent"] > 0 and leg["ratio"] <= 0.05, json.dumps(leg))

        # ---- C: restart the fw -> recovery
        fw = _start_fw(events, out_dir / "fw-restart.log")
        time.sleep(1.5)
        check("C: fw restarted", fw.poll() is None)
        _run(["ip", "netns", "exec", "spi-client", sys.executable, str(B1),
              "--role", "warmup"])
        time.sleep(1.0)
        leg = _leg("c-restart", out_dir)
        check("C: delivery resumes after fw restart", leg["ratio"] >= 0.98,
              json.dumps(leg))
        _stop(fw, timeout=20)
        fw = None
        _wrapper("teardown")

        # ---- D: auto-rollback with NO fw -> rules vanish, bare forward works
        applied = _wrapper("--apply", "--rollback-after", "12")
        print(applied.stdout.strip(), flush=True)
        check("D: wrapper applied with 12s auto-rollback",
              applied.returncode == 0)
        time.sleep(14)      # let the timer fire
        still = _run(["ip", "netns", "exec", "spi-fw", "iptables", "-C",
                      "FORWARD", "-j", "SPI_FIREWALL_TEST"])
        check("D: auto-rollback removed the rules", still.returncode != 0,
              f"iptables -C rc={still.returncode}")
        leg = _leg("d-rollback", out_dir)
        check("D: bare-forward delivery after rollback", leg["ratio"] >= 0.98,
              json.dumps(leg))

        # ---- E: --queue-bypass with NO fw -> documented fail-open
        applied = _wrapper("--apply", "--queue-bypass", "--rollback-after", "120")
        print(applied.stdout.strip(), flush=True)
        check("E: wrapper applied with --queue-bypass",
              applied.returncode == 0)
        leg = _leg("e-bypass", out_dir)
        check("E: queue-bypass keeps delivery with no fw (fail-open flag)",
              leg["ratio"] >= 0.98, json.dumps(leg))
    finally:
        if fw is not None:
            _stop(fw, timeout=20)
        _wrapper("teardown")
        # belt: cancel any timer left behind
        _wrapper("teardown")

    print("--- B7 fail-mode results ---")
    for label, ok, detail in checks:
        print(f"{'PASS' if ok else 'FAIL'}: {label}" + (f" [{detail}]" if detail else ""))
    print(f"B7: {'FAIL' if fail else 'PASS'}")
    return 1 if fail else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--role", choices=("orchestrator",), default="orchestrator")
    args = ap.parse_args()
    return role_orchestrator(args)


if __name__ == "__main__":
    raise SystemExit(main())
