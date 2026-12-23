#!/usr/bin/env python3
"""B5: deployment-mode benchmark -- inline NFQUEUE vs nftables-mirror vs
connmark offload (numbers feed docs/adr/0001-deployment-mode.md).

Modes (same offered load: 10000 pps x 8 s, same b1 plain-UDP sender):

  baseline  bare forward, no rules (reference line rate)
  inline    current product: wrapper NFQUEUE + main.py fw (SEC gates in the
            path for EVERY packet) -- b1 --legs fw runs its own wrapper+fw
  mirror    nftables netdev-ingress `dup to fw-s` on the bench flow: packets
            are FORWARDED in-kernel, a copy is mirrored to the server side
            (observer on s-eth counts inbound duplicates); the "SIEM" sees
            copies while nothing sits in the data path
  connmark  wrapper --connmark: first packet of the flow queues to the lab
            mini-fw (lab/b5_connmark_fw.py), which validates with the REAL
            engine and stamps verdict mark 0x53500001; an nft post-hook
            copies meta mark -> ct mark; the wrapper's ct-mark rule ACCEPTs
            every later packet of the flow (queue bypass). SEC-1..SEC-5
            protections apply only to the first packet of each flow --
            documented in ADR 0001 as the tradeoff.

Safety: queue rules only via scripts/setup_iptables.sh (auto-rollback,
never --confirm); the two nft tables (netdev/inet spi_b5) are created and
deleted here with try/finally and a belt-and-braces delete in lab/teardown.sh;
spoofed sources stay in documentation ranges; floods capped (sender pacing).

Exit: 0 benchmark completed, 1 assertion failed, 2 setup error,
3 NOT RUNNABLE here (venue: CI live-lab).
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
B1 = REPO / "lab" / "b1_throughput.py"
WRAPPER = REPO / "scripts" / "setup_iptables.sh"
BENCH_RATE = 10000
BENCH_DURATION = 8
SERVER_IP = "203.0.113.10"
BENCH_PORT = 9999  # b1_throughput.SERVER_PORT
CONNMARK_VALUE = "0x53500001"


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=False, text=True, capture_output=True, **kw)


def _spawn(cmd: list[str], log: Path) -> subprocess.Popen:
    log.parent.mkdir(parents=True, exist_ok=True)
    fh = open(log, "ab")
    return subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, cwd=REPO)


def _stop(proc, timeout: float = 20.0) -> int:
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


def _parse_b1(stdout: str, leg: str) -> dict:
    """Extract the leg=... summary line b1_throughput prints."""
    for line in stdout.splitlines():
        if line.startswith(f"leg={leg} "):
            m = re.search(
                r"sent=(\d+) received=(\d+) loss=([\d.]+)% "
                r"offered_pps=(\d+) delivered_pps=(\d+)", line)
            if m:
                return {"leg": leg, "sent": int(m.group(1)),
                        "received": int(m.group(2)), "loss": float(m.group(3)),
                        "offered_pps": int(m.group(4)),
                        "delivered_pps": int(m.group(5))}
    return {}


def _run_b1(leg: str) -> tuple[dict, str]:
    res = _run([sys.executable, str(B1), "--legs", leg,
                "--duration", str(BENCH_DURATION), "--rate", str(BENCH_RATE)],
               timeout=180)
    out = (res.stdout or "") + (res.stderr or "")
    return _parse_b1(out, leg.split(",")[0] if leg == "baseline" else "fw"), out


def _nft(args: list[str]) -> subprocess.CompletedProcess:
    # hooks reference devices/forwarding that only exist inside spi-fw
    return _run(["ip", "netns", "exec", "spi-fw", "nft"] + args)


def _clean_state() -> tuple[bool, str]:
    problems = []
    if _run(["iptables", "-C", "FORWARD", "-j", "SPI_FIREWALL_TEST"]).returncode == 0:
        problems.append("SPI_FIREWALL_TEST still installed")
    tables = _run(["ip", "netns", "exec", "spi-fw", "nft",
                   "list", "tables"]).stdout
    if "spi_b5" in tables:
        problems.append(f"spi_b5 tables remain: {tables.strip()}")
    return (not problems, "; ".join(problems))


# --------------------------------------------------------------- observer
def role_mirror_observer(args) -> int:
    """Count inbound bench UDP on s-eth (AF_PACKET, no libpcap needed).

    Mirrored copies arrive as PACKET_HOST just like the originals, so the
    total is ~2x delivery when `dup` works (that ratio is the B5 assertion).
    """
    sock = socket_module.socket(socket_module.AF_PACKET,
                                socket_module.SOCK_RAW,
                                socket_module.htons(0x0003))
    sock.bind(("s-eth", 0))
    sock.settimeout(0.5)
    count = 0
    deadline = time.monotonic() + args.duration
    last_save = 0.0

    def save():
        tmp = Path(args.out + ".tmp")
        tmp.write_text(str(count), encoding="utf-8")
        os.replace(tmp, args.out)

    while time.monotonic() < deadline:
        if time.monotonic() - last_save >= 0.5:
            save()               # survive an abrupt SIGTERM mid-benchmark
            last_save = time.monotonic()
        try:
            data, addr = sock.recvfrom(65535)
        except socket_module.timeout:
            continue
        except OSError:
            break
        # 0 = PACKET_HOST (originals), 3 = PACKET_OTHERHOST (mirrored
        # copies keep the original next-hop MAC = fw-s, so the server
        # interface flags them as not-for-us -- still a real arrival)
        if addr[2] not in (0, 3):
            continue
        if len(data) < 38 or data[12:14] != b"\x08\x00":
            continue
        ihl = (data[14] & 0x0F) * 4
        if data[23] != 17:          # UDP
            continue
        off = 14 + ihl
        if len(data) < off + 4:
            continue
        dport = int.from_bytes(data[off + 2:off + 4], "big")
        if dport == args.port:
            count += 1
    save()
    print(f"mirror observer: inbound dport={args.port} count={count}", flush=True)
    return 0


import socket as socket_module  # noqa: E402  (used by role_mirror_observer)


# ------------------------------------------------------------ orchestrator
def role_orchestrator(args) -> int:
    if os.geteuid() != 0:
        print("B5: must run as root (sudo)", file=sys.stderr)
        return 2
    for ns in ("spi-client", "spi-fw", "spi-server", "spi-attacker"):
        if _run(["ip", "netns", "list"]).stdout.find(ns) < 0:
            print(f"B5: namespace {ns} missing -- run lab/setup.sh first",
                  file=sys.stderr)
            return 2
    if importlib.util.find_spec("netfilterqueue") is None:
        print("B5: NOT RUNNABLE here -- NetfilterQueue not installed "
              "(venue: CI live-lab; see lab/README.md)", file=sys.stderr)
        return 3

    py = sys.executable
    results: dict[str, dict] = {}
    fail = False

    def check(label: str, ok: bool, detail: str = ""):
        nonlocal fail
        print(f"{'PASS' if ok else 'FAIL'}: {label}" + (f" [{detail}]" if detail else ""))
        if not ok:
            fail = True

    def clean(label: str):
        ok, why = _clean_state()
        check(f"clean state after {label}", ok, why)

    print(f"--- B5 deployment benchmark: {BENCH_RATE} pps x {BENCH_DURATION}s "
          f"(offered) ---")

    # ---- 1) baseline (bare forward)
    b, out = _run_b1("baseline")
    results["baseline"] = b
    check("baseline leg produced numbers", bool(b), out[-300:])
    clean("baseline")

    # ---- 2) inline NFQUEUE (b1 applies wrapper + product fw itself)
    b, out = _run_b1("fw")
    results["inline"] = b
    check("inline leg produced numbers", bool(b), out[-300:])
    clean("inline")

    # ---- 3) nftables mirror (in-kernel forward + dup to server side)
    mirror_ok = True
    obs = None
    try:
        for cmd in (["add", "table", "netdev", "spi_b5"],
                    ["add", "chain", "netdev", "spi_b5", "m",
                     "{ type filter hook ingress device \"fw-c\" priority 0; }"],
                    ["add", "rule", "netdev", "spi_b5", "m",
                     "ip", "daddr", SERVER_IP, "udp", "dport", str(BENCH_PORT),
                     "counter", "dup", "to", "fw-s"]):
            r = _nft(cmd)
            if r.returncode != 0:
                mirror_ok = False
                print(f"nft {' '.join(cmd)}: {r.stderr.strip()[:200]}")
        check("mirror nft rules installed", mirror_ok)
        if mirror_ok:
            obs = _spawn(["ip", "netns", "exec", "spi-server", py, __file__,
                          "--role", "mirror_observer",
                          "--duration", "40", "--port", str(BENCH_PORT),
                          "--out", "/tmp/b5-mirror-count.txt"],
                         Path("/tmp/b5-mirror-obs.log"))
            time.sleep(1.0)
            b, out = _run_b1("baseline")
            results["mirror"] = b
            check("mirror leg produced numbers", bool(b), out[-300:])
            _stop(obs, timeout=45)
            obs = None
            try:
                dup = int(Path("/tmp/b5-mirror-count.txt").read_text(encoding="utf-8"))
            except (ValueError, OSError):
                dup = -1
            delivered = b.get("received", 0)
            results["mirror"]["mirror_count"] = dup
            # originals + duplicates both land inbound: expect ~2x delivery
            check("mirror delivered ~baseline (in-kernel path)",
                  b.get("loss", 100) <= 1.0,
                  f"loss={b.get('loss')} delivered={delivered}")
            check("mirror observer saw duplicates (>=1.5x delivery)",
                  dup >= int(delivered * 1.5),
                  f"observer={dup} delivered={delivered}")
            # nft counter cross-check
            j = _nft(["-j", "list", "table", "netdev", "spi_b5"])
            try:
                pkts = 0
                for ent in json.loads(j.stdout).get("nftables", []):
                    for expr in ent.get("rule", {}).get("expr", []):
                        if "counter" in expr:
                            pkts += int(expr["counter"].get("packets", 0))
                results["mirror"]["nft_counter"] = pkts
                check("nft mirror counter counted packets", pkts > 0,
                      f"packets={pkts}")
            except (ValueError, KeyError, TypeError):
                check("nft mirror counter parsed", False, j.stdout[:200])
    finally:
        _stop(obs, timeout=10)
        _nft(["delete", "table", "netdev", "spi_b5"])
    clean("mirror")

    # ---- 4) connmark offload (first packet queues, flow bypasses after)
    applied = _run(["ip", "netns", "exec", "spi-fw", str(WRAPPER),
                    "--apply", "--connmark", "--rollback-after", "300"])
    print(applied.stdout.strip(), flush=True)
    check("wrapper --connmark applied", applied.returncode == 0,
          applied.stderr.strip()[:200])
    chain_rules = _run(["ip", "netns", "exec", "spi-fw", "iptables", "-S",
                        "SPI_FIREWALL_TEST"])
    check("connmark bypass rule present before queue rule",
          "-m connmark --mark 0x53500001 -j ACCEPT" in (chain_rules.stdout or ""),
          (chain_rules.stdout or "").strip().replace("\n", " | ")[:300])
    post_hook = _nft(["add", "table", "inet", "spi_b5"])
    post_hook = _nft(["add", "chain", "inet", "spi_b5", "post",
                      "{ type filter hook forward priority 10; policy accept; }"])
    post_hook = _nft(["add", "rule", "inet", "spi_b5", "post",
                      "meta", "mark", CONNMARK_VALUE,
                      "ct", "mark", "set", "meta", "mark"])
    check("nft post-hook (meta mark -> ct mark) installed",
          post_hook.returncode == 0, post_hook.stderr.strip()[:200])
    # nfqueue bindings are per-netns: the mini-fw MUST bind inside spi-fw
    # (same class of bug as b3's server/victim spawns)
    mini = _spawn(["ip", "netns", "exec", "spi-fw", py,
                   str(REPO / "lab" / "b5_connmark_fw.py"),
                   "--queue", "0", "--rules", "lab/rules-lab.yaml",
                   "--out", "/tmp/b5-connmark-fw.json"],
                  Path("/tmp/b5-mini-fw.log"))
    time.sleep(1.5)
    mini_alive = mini.poll() is None
    check("connmark mini-fw running", mini_alive,
          Path("/tmp/b5-mini-fw.log").read_text(encoding="utf-8",
                                                errors="replace")[-300:]
          if not mini_alive else "")
    # pre-warm the callback (first inspect lazy-imports scapy; without this
    # the queue fills to maxlen=1024 before the first verdict -- same
    # cold-start as B1). Warmup uses its own ephemeral port = its own flow.
    _run(["ip", "netns", "exec", "spi-client", py, str(B1), "--role", "warmup"])
    time.sleep(1.5)
    try:
        b, out = _run_b1("baseline")
        results["connmark"] = b
        check("connmark leg produced numbers", bool(b), out[-300:])
    finally:
        _stop(mini, timeout=15)
        _run(["ip", "netns", "exec", "spi-fw", str(WRAPPER), "teardown"])
        _nft(["delete", "table", "inet", "spi_b5"])
    try:
        mini_counts = json.loads(Path("/tmp/b5-connmark-fw.json")
                                 .read_text(encoding="utf-8"))
    except (ValueError, OSError):
        mini_counts = {}
    results["connmark"]["mini_fw"] = mini_counts
    clean("connmark")

    # ---- comparison + assertions
    print("--- B5 summary (delivered pps at offered "
          f"{BENCH_RATE} pps) ---")
    for mode in ("baseline", "inline", "mirror", "connmark"):
        r = results.get(mode) or {}
        print(f"{mode:>9}: delivered_pps={r.get('delivered_pps', 'n/a')} "
              f"loss={r.get('loss', 'n/a')}% received={r.get('received', 'n/a')}"
              + (f" mirror_count={r['mirror_count']}" if "mirror_count" in r else "")
              + (f" nft_counter={r['nft_counter']}" if "nft_counter" in r else "")
              + (f" mini_fw={r['mini_fw']}" if "mini_fw" in r else ""))

    base = results.get("baseline", {}).get("delivered_pps", 0)
    inl = results.get("inline", {}).get("delivered_pps", 0)
    mir = results.get("mirror", {}).get("delivered_pps", 0)
    cm = results.get("connmark", {}).get("delivered_pps", 0)
    queued = sum(mini_counts.values()) if mini_counts else -1

    check("baseline near offered rate", base >= BENCH_RATE * 0.8,
          f"{base}/{BENCH_RATE}")
    check("mirror near offered rate", mir >= BENCH_RATE * 0.8,
          f"{mir}/{BENCH_RATE}")
    check("connmark near offered rate", cm >= BENCH_RATE * 0.8,
          f"{cm}/{BENCH_RATE}")
    check("inline is capacity-limited below baseline", 0 < inl < base,
          f"inline={inl} baseline={base}")
    # Floor 1.1x, not 1.5x: inline capacity moves with the runner CPU
    # (measured 4108 / 5187 / 7333 pps on runs 51078166474 / 51085500265 /
    # 51283662298 -> speedups 2.40x / 1.93x / 1.36x), and NFQUEUE's own
    # overhead floor vs bare forward is ~12% (SEC-1 benchmark), so a very
    # fast runner caps the achievable ratio near 1.14x. The absolute checks
    # above (connmark = full offered rate, inline capacity-limited, queued
    # <= 5%) carry the offload claim; this floor only proves it is material.
    check("connmark speedup over inline >= 1.1x",
          inl > 0 and cm >= inl * 1.1, f"connmark={cm} inline={inl}")
    # queued = warmup flow's packets + the bench flow's first packets while
    # the verdict/mark propagates; anything close to bench_sent means the
    # bypass is NOT working (inline would be 100%).
    bench_sent = results.get("connmark", {}).get("sent", 0)
    check("mini-fw queued only a tiny fraction of traffic (<=5% of bench)",
          0 <= queued <= max(10, int(bench_sent * 0.05)),
          f"queued_total={queued} bench_sent={bench_sent}")

    if fail:
        for log in ("/tmp/b5-mini-fw.log", "/tmp/b5-mirror-obs.log"):
            lp = Path(log)
            if lp.exists():
                tail = lp.read_text(encoding="utf-8",
                                    errors="replace").splitlines()[-10:]
                print(f"--- tail {log} ---")
                for line in tail:
                    print(line)
        rules_now = _run(["ip", "netns", "exec", "spi-fw", "iptables", "-S"])
        print(f"--- iptables -S (post-run) ---\n{rules_now.stdout.strip()[:600]}")
    print(f"B5: {'FAIL' if fail else 'PASS'}")
    return 1 if fail else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--role", choices=("orchestrator", "mirror_observer"),
                    default="orchestrator")
    ap.add_argument("--duration", type=float, default=40.0)
    ap.add_argument("--port", type=int, default=BENCH_PORT)
    ap.add_argument("--out", default="/tmp/b5-mirror-count.txt")
    args = ap.parse_args()
    if args.role == "mirror_observer":
        return role_mirror_observer(args)
    return role_orchestrator(args)


if __name__ == "__main__":
    raise SystemExit(main())
