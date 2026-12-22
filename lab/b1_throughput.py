#!/usr/bin/env python3
"""B1: short netns throughput baseline (offered load, with/without inline fw).

Runs the lab fabric at a fixed, rate-capped offered load and reports what the
server side actually receives, once without any firewall rules (bare forward)
and once with the SPI firewall inline on NFQUEUE 0 (FORWARD).

* Everything executes inside the spi-* namespaces via ``ip netns exec``.
* Rule changes go ONLY through scripts/setup_iptables.sh with its
  auto-rollback timer (never --confirm; teardown always reverts).
* The fw leg needs a kernel with xt_NFQUEUE + the NetfilterQueue package;
  ``--legs baseline`` runs on hosts without either (documented venue split).

Usage:
  sudo lab/b1_throughput.py --legs baseline            # any root host
  sudo lab/b1_throughput.py --legs baseline,fw         # CI live-lab
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SERVER_IP = "203.0.113.10"
SERVER_PORT = 9999


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=False, text=True, capture_output=True, **kw)


# --------------------------------------------------------------- receiver
def role_receiver(args) -> int:
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    srv.bind(("0.0.0.0", SERVER_PORT))
    srv.settimeout(0.5)
    deadline = time.monotonic() + args.duration
    grace = args.grace
    pkts = 0
    octets = 0
    while True:
        now = time.monotonic()
        if now >= deadline + grace:
            break
        try:
            data, _addr = srv.recvfrom(65535)
        except socket.timeout:
            continue
        if data.startswith(b"WARMUP"):
            continue  # readiness probes are not traffic under measurement
        pkts += 1
        octets += len(data)
        if now >= deadline:
            # keep counting only through the grace window (in-flight packets)
            pass
    srv.close()
    Path(args.out).write_text(json.dumps({"pkts": pkts, "octets": octets}),
                               encoding="utf-8")
    print(f"receiver: pkts={pkts} octets={octets}", flush=True)
    return 0


# ----------------------------------------------------------------- sender
def role_sender(args) -> int:
    # Plain UDP, not scapy: this sandbox costs ~33 ms per scapy send() call
    # (measured: scapy per-call 30 pps vs plain UDP 360,699 pps in
    # spi-client). The wire path is identical -- the fw inspects raw bytes
    # off NFQUEUE regardless of who built them. B3 (attacker) keeps scapy.
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dst = (SERVER_IP, SERVER_PORT)
    payload_len = args.payload
    deadline = time.monotonic() + args.duration
    rate = float(args.rate)
    burst_cap = max(1, int(rate / 100))  # never build batches >10 ms of traffic
    start = time.monotonic()
    sent = 0
    seq = 0
    body = b"SPI-B1" + b"." * max(0, payload_len - 6)
    while True:
        now = time.monotonic()
        if now >= deadline:
            break
        # Absolute schedule from t0: catch-up is bounded by burst_cap per
        # iteration (an accrue-during-burst bucket explodes exponentially).
        target = int(rate * (now - start))
        n = min(target - sent, burst_cap, args.max_packets - sent)
        if n <= 0:
            time.sleep(0.0005)
            continue
        for _ in range(n):
            sock.sendto(body + seq.to_bytes(4, "big"), dst)
            sent += 1
            seq += 1
    sock.close()
    elapsed = time.monotonic() - start
    Path(args.out).write_text(json.dumps({"sent": sent, "elapsed": args.duration}),
                               encoding="utf-8")
    print(f"sender: sent={sent} in {elapsed:.2f}s ({sent / elapsed:.0f} pps achieved)", flush=True)
    return 0


# ----------------------------------------------------------------- warmup
def role_warmup(args) -> int:
    """Burst that forces the fw's first NFQUEUE callback to fully warm up
    (lazy scapy import etc.) BEFORE the measured window. 500 packets fit in
    the default queue (maxlen 1024), so nothing is lost while it warms."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dst = (SERVER_IP, SERVER_PORT)
    body = b"WARMUP" + b"." * 58
    for i in range(500):
        sock.sendto(body + i.to_bytes(4, "big"), dst)
    sock.close()
    print("warmup: 500 probe packets sent (pre-warms fw callback)", flush=True)
    return 0


# ------------------------------------------------------------ orchestrator
def _spawn(cmd: list[str], log: Path) -> subprocess.Popen:
    log.parent.mkdir(parents=True, exist_ok=True)
    fh = open(log, "ab")
    return subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, cwd=REPO)


def _stop(proc: subprocess.Popen, timeout: float = 20.0) -> int:
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    return proc.returncode or 0


def role_orchestrator(args) -> int:
    if os.geteuid() != 0:
        print("B1: must run as root (sudo)", file=sys.stderr)
        return 2
    for ns in ("spi-client", "spi-fw", "spi-server"):
        if _run(["ip", "netns", "list"]).stdout.find(ns) < 0:
            print(f"B1: namespace {ns} missing -- run lab/setup.sh first", file=sys.stderr)
            return 2

    wrapper = REPO / "scripts" / "setup_iptables.sh"
    py = sys.executable
    results: dict[str, dict] = {}
    out_lines: list[str] = []
    fail = False

    for leg in [x.strip() for x in args.legs.split(",") if x.strip()]:
        print(f"=== B1 leg: {leg} ===", flush=True)
        recv_out = Path(f"/tmp/b1-recv-{leg}.json")
        send_out = Path(f"/tmp/b1-send-{leg}.json")
        recv_out.unlink(missing_ok=True)
        send_out.unlink(missing_ok=True)

        fw = None
        events = Path(f"/tmp/b1-{leg}-events.jsonl")
        events.unlink(missing_ok=True)
        if leg == "fw":
            # fw FIRST, then a warm-up burst + drain: the first queue callback
            # lazily imports scapy and would otherwise stall the queue while
            # the measured sender is already running (that stall ate 17-51% of
            # the traffic in runs 51016813954/51017662073 with fw_drops=0 --
            # the drops happened kernel-side at queue overflow).
            if importlib.util.find_spec("netfilterqueue") is None:
                print("B1: fw leg NOT RUNNABLE here -- NetfilterQueue package "
                      "not installed (venue: CI live-lab; see lab/README.md)", file=sys.stderr)
                return 3
            applied = _run(["ip", "netns", "exec", "spi-fw", str(wrapper),
                            "--apply", "--rollback-after", "300"])
            print(applied.stdout.strip(), flush=True)
            if applied.returncode != 0:
                print(f"B1: safety wrapper failed: {applied.stderr}", file=sys.stderr)
                return 2
            fw = _spawn(
                ["ip", "netns", "exec", "spi-fw", py, "main.py",
                 "--mode", "live", "--queue", "0", "--queue-direction", "0=FORWARD",
                 "--events", str(events), "--drop-privileges", "",
                 "--metrics-port", "0", "--rules", "lab/rules-lab.yaml"],
                Path(f"/tmp/b1-{leg}-fw.log"))
            time.sleep(1.5)
            if fw.poll() is not None:
                print(f"B1: fw died: {Path(f'/tmp/b1-{leg}-fw.log').read_text(encoding='utf-8', errors='replace')}", file=sys.stderr)
                _run(["ip", "netns", "exec", "spi-fw", str(wrapper), "teardown"])
                return 2
            warm = _run(["ip", "netns", "exec", "spi-client", py, __file__,
                         "--role", "warmup"])
            print(warm.stdout.strip(), flush=True)
            if warm.returncode != 0:
                print(f"B1: warmup failed: {warm.stderr}", file=sys.stderr)
                _stop(fw)
                _run(["ip", "netns", "exec", "spi-fw", str(wrapper), "teardown"])
                return 2
            time.sleep(1.5)  # let the warmed queue drain the probes

        receiver = _spawn(
            ["ip", "netns", "exec", "spi-server", py, __file__,
             "--role", "receiver", "--duration", str(args.duration),
             "--grace", "1.5", "--out", str(recv_out)],
            Path(f"/tmp/b1-{leg}-receiver.log"))
        time.sleep(0.7)
        if receiver.poll() is not None:
            print(f"B1: receiver died: {Path(f'/tmp/b1-{leg}-receiver.log').read_text(encoding='utf-8', errors='replace')}", file=sys.stderr)
            if fw is not None:
                _stop(fw)
                _run(["ip", "netns", "exec", "spi-fw", str(wrapper), "teardown"])
            return 2

        sender = _spawn(
            ["ip", "netns", "exec", "spi-client", py, __file__,
             "--role", "sender", "--duration", str(args.duration),
             "--rate", str(args.rate), "--payload", str(args.payload),
             "--out", str(send_out)],
            Path(f"/tmp/b1-{leg}-sender.log"))
        rc_sender = sender.wait(timeout=args.duration + 60)
        rc_recv = receiver.wait(timeout=args.duration + 30)

        fw_rc = None
        if leg == "fw":
            fw_rc = _stop(fw)
            torn = _run(["ip", "netns", "exec", "spi-fw", str(wrapper), "teardown"])
            print(torn.stdout.strip(), flush=True)
            # Keep the full event log for post-mortems: results carry the digest.
            if events.exists():
                (REPO / "lab-out").mkdir(exist_ok=True)
                dst_ev = REPO / "lab-out" / f"b1-fw-events-{leg}.jsonl"
                dst_ev.write_bytes(events.read_bytes())
                print(f"event log kept: {dst_ev}", flush=True)

        if rc_sender != 0 or rc_recv != 0:
            print(f"B1: leg {leg} worker failed sender={rc_sender} receiver={rc_recv}",
                  file=sys.stderr)
            fail = True
            continue

        s = json.loads(send_out.read_text(encoding='utf-8'))
        r = json.loads(recv_out.read_text(encoding='utf-8'))
        sent, recv = s["sent"], r["pkts"]
        loss = (sent - recv) / sent * 100 if sent else 100.0
        events_written = 0
        drops = 0
        suppressed = 0
        reasons: dict[str, int] = {}
        if leg == "fw" and events.exists():
            for line in events.read_text(encoding='utf-8').splitlines():
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                events_written += 1
                ev = obj.get("event") if isinstance(obj.get("event"), dict) else {}
                # ECS schema: drop records nest under event.action / event.reason;
                # rate-limited bursts become LOG_RATE_LIMITED summary lines.
                # ecs_event() drops the numeric `suppressed` field, so we count
                # the summaries themselves and say so in the output.
                if ev.get("action") == "drop":
                    drops += 1
                    reason = ev.get("reason") or "?"
                    reasons[reason] = reasons.get(reason, 0) + 1
                if ev.get("reason") == "LOG_RATE_LIMITED":
                    suppressed += 1
        row = {
            "leg": leg, "sent": sent, "received": recv,
            "loss_pct": round(loss, 3),
            "offered_pps": round(sent / args.duration),
            "delivered_pps": round(recv / args.duration),
            "fw_exit": fw_rc, "fw_events": events_written, "fw_drops": drops,
            "fw_drops_rate_limited": suppressed,
            "fw_drop_reasons": reasons,
        }
        results[leg] = row
        line = (f"leg={leg} sent={sent} received={recv} loss={loss:.3f}% "
                f"offered_pps={row['offered_pps']} delivered_pps={row['delivered_pps']}"
                + (f" fw_exit={fw_rc} fw_events={events_written} fw_drops={drops}"
                   f" (rate_limited_summaries={suppressed}) reasons={reasons}"
                   if leg == "fw" else ""))
        print(line, flush=True)
        out_lines.append(line)
        if leg == "fw" and fw_rc != 0:
            fail = True
        if args.saturation:
            # Declared saturation probe: offered load EXCEEDS inline capacity
            # on purpose to MEASURE it. Loss is the measurement, not a defect;
            # only a crashed fw still fails the run.
            if leg == "fw" and recv:
                out_lines.append(
                    f"saturation: fw sustained {row['delivered_pps']} pps "
                    f"under {row['offered_pps']} pps offered "
                    f"(queue-side overflow accounted for the rest; "
                    f"fw_drops={drops + suppressed})")
                print(out_lines[-1], flush=True)
            continue
        if loss > args.max_loss_pct:
            fail = True
        if leg == "fw" and (drops or suppressed):
            # Any fw drop on the baseline flow fails B1 even under the loss
            # threshold -- drops mean the firewall is rejecting clean traffic.
            fail = True

    print("--- B1 summary ---")
    for line in out_lines:
        print(line)
    baseline = results.get("baseline")
    fwleg = results.get("fw")
    if baseline and fwleg and baseline["delivered_pps"]:
        ratio = fwleg["delivered_pps"] / baseline["delivered_pps"]
        note = f"fw/baseline delivered ratio = {ratio:.3f}"
        print(note)
        out_lines.append(note)
    verdict = "FAIL" if fail else "PASS"
    print(f"B1: {verdict}")
    return 1 if fail else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--role", choices=("orchestrator", "receiver", "sender", "warmup"),
                    default="orchestrator")
    ap.add_argument("--legs", default="baseline,fw")
    ap.add_argument("--duration", type=float, default=10.0)
    ap.add_argument("--grace", type=float, default=1.5)
    ap.add_argument("--rate", type=int, default=20000)
    ap.add_argument("--payload", type=int, default=64)
    ap.add_argument("--max-packets", type=int, default=5_000_000)
    ap.add_argument("--max-loss-pct", type=float, default=0.5)
    ap.add_argument("--saturation", action="store_true",
                    help="declared capacity probe: report sustained pps "
                         "instead of enforcing the loss gate (crashes still fail)")
    ap.add_argument("--out", default="/tmp/b1-worker.json")
    args = ap.parse_args()
    if args.role == "receiver":
        return role_receiver(args)
    if args.role == "sender":
        return role_sender(args)
    if args.role == "warmup":
        return role_warmup(args)
    return role_orchestrator(args)


if __name__ == "__main__":
    raise SystemExit(main())
