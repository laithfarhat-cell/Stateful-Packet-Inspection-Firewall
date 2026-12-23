#!/usr/bin/env python3
"""B6: 30-minute soak -- sustained inline traffic + periodic attacks.

Continuous benign UDP (2000 pps, b1 plain-UDP sender) through the inline
NFQUEUE product firewall for 30 minutes, with one crafted attack packet
every minute (alternating BAD_CHECKSUM and IPV4_SOURCE_ROUTE via the b3
attacker role). Asserts at the end:

  * fw process alive for the whole soak (no crash, no restart)
  * delivery >= 98% of offered (the fw kept up with the flow all along)
  * zero INTERNAL_ERROR events over 30 minutes
  * both attack reasons still logged at the END (gates did not degrade)
  * fw RSS stayed bounded (<= 3x the first sample -- leak guard)

Safety: rules only via scripts/setup_iptables.sh --apply --rollback-after
2100 (auto-rollback outlives the soak if this process dies); attacks are
single crafted packets once per minute (rate-capped by count, nothing like
a flood); bench traffic is ordinary endpoint UDP.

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
B3 = REPO / "lab" / "b3_attacks.py"
WRAPPER = REPO / "scripts" / "setup_iptables.sh"
SOAK_RATE = 2000          # benign pps (well under inline capacity ~5k)
SOAK_SECONDS = 1800       # 30 minutes
ATTACK_EVERY = 60         # one crafted packet per minute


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


def _count_reason(events_text: str, reason: str) -> int:
    n = 0
    for line in events_text.splitlines():
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if (doc.get("event") or {}).get("reason") == reason:
            n += 1
    return n


def _rss_kb(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except OSError:
        pass
    return -1


def role_orchestrator(args) -> int:
    if os.geteuid() != 0:
        print("B6: must run as root (sudo)", file=sys.stderr)
        return 2
    for ns in ("spi-client", "spi-fw", "spi-server", "spi-attacker"):
        if _run(["ip", "netns", "list"]).stdout.find(ns) < 0:
            print(f"B6: namespace {ns} missing -- run lab/setup.sh first",
                  file=sys.stderr)
            return 2
    if importlib.util.find_spec("netfilterqueue") is None:
        print("B6: NOT RUNNABLE here -- NetfilterQueue not installed "
              "(venue: CI live-lab; see lab/README.md)", file=sys.stderr)
        return 3

    py = sys.executable
    seconds = int(args.minutes * 60)
    events = Path("/tmp/b6-events.jsonl")
    events.unlink(missing_ok=True)
    for stale in ("/tmp/b6-send.json", "/tmp/b6-recv.json"):
        Path(stale).unlink(missing_ok=True)

    checks: list[tuple[str, bool, str]] = []
    fail = False

    def check(label: str, ok: bool, detail: str = ""):
        nonlocal fail
        checks.append((label, ok, detail))
        if not ok:
            fail = True

    applied = _run(["ip", "netns", "exec", "spi-fw", str(WRAPPER),
                    "--apply", "--rollback-after", str(seconds + 300)])
    print(applied.stdout.strip(), flush=True)
    if applied.returncode != 0:
        print("B6: safety wrapper failed", file=sys.stderr)
        return 2

    fw = _spawn(["ip", "netns", "exec", "spi-fw", py, "main.py",
                 "--mode", "live", "--queue", "0", "--queue-direction", "0=FORWARD",
                 "--events", str(events), "--drop-privileges", "",
                 "--rules", "lab/rules-lab.yaml", "--metrics-port", "0"],
                Path("/tmp/b6-fw.log"))
    time.sleep(1.5)
    if fw.poll() is not None:
        print("B6: fw died at startup: "
              + Path("/tmp/b6-fw.log").read_text(encoding="utf-8",
                                                 errors="replace")[-500:],
              file=sys.stderr)
        _run(["ip", "netns", "exec", "spi-fw", str(WRAPPER), "teardown"])
        return 2

    _run(["ip", "netns", "exec", "spi-client", py, str(B1), "--role", "warmup"])
    time.sleep(1.5)

    receiver = _spawn(["ip", "netns", "exec", "spi-server", py, str(B1),
                       "--role", "receiver", "--duration", str(seconds),
                       "--grace", "5", "--out", "/tmp/b6-recv.json"],
                      Path("/tmp/b6-recv.log"))
    sender = _spawn(["ip", "netns", "exec", "spi-client", py, str(B1),
                     "--role", "sender", "--duration", str(seconds),
                     "--rate", str(SOAK_RATE), "--out", "/tmp/b6-send.json"],
                    Path("/tmp/b6-send.log"))
    time.sleep(2.0)

    rss_samples: list[int] = []
    attacks_fired = {"bad_udp_csum": 0, "ipv4_lsrr": 0}
    start = time.monotonic()
    next_attack = start + ATTACK_EVERY
    next_rss = start + 30
    rounds = 0
    while time.monotonic() - start < seconds:
        now = time.monotonic()
        if fw.poll() is not None:
            check("fw stayed alive for the whole soak", False,
                  f"died after {now - start:.0f}s: "
                  + Path("/tmp/b6-fw.log").read_text(encoding="utf-8",
                                                     errors="replace")[-300:])
            break
        if now >= next_rss:
            rss = _rss_kb(fw.pid)
            if rss > 0:
                rss_samples.append(rss)
            next_rss = now + 30
        if now >= next_attack:
            case = "bad_udp_csum" if rounds % 2 == 0 else "ipv4_lsrr"
            atk = _run(["ip", "netns", "exec", "spi-attacker", py, str(B3),
                        "--role", "attacker", "--case", case])
            attacks_fired[case] += 1
            if atk.returncode != 0:
                check(f"attack round {rounds} ({case}) ran", False,
                      (atk.stderr or atk.stdout or "").strip()[:200])
            rounds += 1
            next_attack = now + ATTACK_EVERY
        time.sleep(0.5)

    alive_at_end = fw.poll() is None
    check("fw stayed alive for the whole soak", alive_at_end,
          f"rc={fw.poll()}")
    # Both workers were spawned ~2.5 s before the timer started and exit on
    # their own deadline+grace; give them that window so the receiver can
    # write its stats file BEFORE any SIGTERM (a term during the grace window
    # kills it before the write -- seen as a missing /tmp/b6-recv.json).
    time.sleep(6)
    _stop(sender, timeout=30)
    _stop(receiver, timeout=30)
    _stop(fw, timeout=30)
    _run(["ip", "netns", "exec", "spi-fw", str(WRAPPER), "teardown"])

    sent = recv = -1
    try:
        sent = json.loads(Path("/tmp/b6-send.json").read_text(encoding="utf-8"))["sent"]
        recv = json.loads(Path("/tmp/b6-recv.json").read_text(encoding="utf-8"))["pkts"]
    except (OSError, ValueError, KeyError) as exc:
        check("sender/receiver stats readable", False, str(exc))
    delivered_ratio = (recv / sent) if sent > 0 else 0.0
    check(f"delivery >= 98% over the soak (offered={sent} received={recv})",
          sent > 0 and delivered_ratio >= 0.98,
          f"ratio={delivered_ratio:.4f}")

    ev_text = events.read_text(encoding="utf-8", errors="replace") if events.exists() else ""
    n_err = _count_reason(ev_text, "INTERNAL_ERROR")
    check("zero INTERNAL_ERROR events in 30 minutes", n_err == 0, f"n={n_err}")
    n_cs = _count_reason(ev_text, "BAD_CHECKSUM")
    n_sr = _count_reason(ev_text, "IPV4_SOURCE_ROUTE")
    check("BAD_CHECKSUM attacks still logged at the end", n_cs >= 10,
          f"n={n_cs} fired={attacks_fired['bad_udp_csum']}")
    check("IPV4_SOURCE_ROUTE attacks still logged at the end", n_sr >= 10,
          f"n={n_sr} fired={attacks_fired['ipv4_lsrr']}")

    if rss_samples:
        first, peak = rss_samples[0], max(rss_samples)
        check("fw RSS bounded (<= 3x first sample)", peak <= first * 3,
              f"first={first}kB peak={peak}kB samples={len(rss_samples)} "
              f"trend={rss_samples[::max(1, len(rss_samples)//8)]}")
    else:
        check("fw RSS samples collected", False, "no samples")

    print("--- B6 soak results ---")
    for label, ok, detail in checks:
        print(f"{'PASS' if ok else 'FAIL'}: {label}" + (f" [{detail}]" if detail else ""))
    print(f"B6: {'FAIL' if fail else 'PASS'} "
          f"({args.minutes} min, offered={SOAK_RATE}pps benign, "
          f"attacks={sum(attacks_fired.values())} single packets)")
    if fail:
        for log in ("/tmp/b6-fw.log", "/tmp/b6-send.log", "/tmp/b6-recv.log"):
            lp = Path(log)
            if lp.exists():
                tail = lp.read_text(encoding="utf-8",
                                    errors="replace").splitlines()[-6:]
                print(f"--- tail {log} ---")
                for line in tail:
                    print(line)
    return 1 if fail else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--role", choices=("orchestrator",), default="orchestrator")
    ap.add_argument("--minutes", type=float, default=30.0)
    args = ap.parse_args()
    return role_orchestrator(args)


if __name__ == "__main__":
    raise SystemExit(main())
