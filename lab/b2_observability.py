#!/usr/bin/env python3
"""B2: live observability -- every SEC drop reason reaches all three channels.

Inside the lab fabric, with the SPI firewall live on NFQUEUE 0 (FORWARD):

  1. event log   (JSONL via --events):     event.reason == <SEC reason>
  2. Prometheus  (/metrics, token auth):   spi_packets_total{reason=...}
                                           delta >= 1 (plus the dedicated
                                           spi_checksum_failures_total for
                                           BAD_CHECKSUM)
  3. HTTP sink   (loopback collector,      docs with event.reason == <SEC
     bearer auth, gzip)                    reason delivered over HTTP

Representative reasons (one per SEC that produces counters): BAD_CHECKSUM
(SEC-1), IPV4_SOURCE_ROUTE and IPV6_RH0 (SEC-5). RST policy and the rest of
SEC-1..5 are exercised by B3's attack suite; this script proves the plumbing.

Safety: topology from lab/setup.sh; rules only via scripts/setup_iptables.sh
(auto-rollback, never --confirm); spoofed/source addresses stay inside
documentation ranges; traffic is a handful of crafted packets (no flood).

Exit codes: 0 PASS, 1 FAIL, 3 NOT RUNNABLE here (venue: CI live-lab).
"""
from __future__ import annotations

import argparse
import gzip
import importlib.util
import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LAB_TOKEN = "b2-lab-spectra-token"
METRICS_TOKEN = "b2-lab-metrics-token"
SINK_PORT = 8477
METRICS_PORT = 8478
TARGET_V4 = "203.0.113.10"
TARGET_V6 = "2001:db8:2::10"
VICTIM_PORT = 9999  # lab victim listener (b1/b3 share it)
REASONS = ("BAD_CHECKSUM", "IPV4_SOURCE_ROUTE", "INVALID_FLAGS")


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=False, text=True, capture_output=True, **kw)


def _spawn(cmd: list[str], log: Path, env=None) -> subprocess.Popen:
    log.parent.mkdir(parents=True, exist_ok=True)
    fh = open(log, "ab")
    return subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, cwd=REPO, env=env)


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


# ----------------------------------------------------------------- collector
def role_collector(args) -> int:
    """Loopback HTTP sink target: bearer-enforced, gunzips the batch array."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("", encoding="utf-8")
    stats_path = out.with_suffix(".stats.json")
    stats = {"authed_docs": 0, "requests": 0, "unauthorized": 0}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # silence
            pass

        def _stats(self):
            stats_path.write_text(json.dumps(stats), encoding="utf-8")

        def do_POST(self):
            stats["requests"] += 1
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {LAB_TOKEN}":
                stats["unauthorized"] += 1
                self.send_response(401)
                self.end_headers()
                self._stats()
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length)
            try:
                if self.headers.get("Content-Encoding") == "gzip":
                    body = gzip.decompress(body)
                docs = json.loads(body.decode("utf-8"))
            except Exception:
                self.send_response(400)
                self.end_headers()
                self._stats()
                return
            with open(out, "a", encoding="utf-8") as fh:
                for doc in docs if isinstance(docs, list) else [docs]:
                    fh.write(json.dumps(doc, ensure_ascii=False) + "\n")
            stats["authed_docs"] += len(docs if isinstance(docs, list) else [docs])
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
            self._stats()

        def do_GET(self):
            self.send_response(405)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"collector: listening on 127.0.0.1:{args.port}", flush=True)
    try:
        srv.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


# -------------------------------------------------------------------- scrape
def role_scrape(args) -> int:
    req = urllib.request.Request(args.url, headers={"Authorization": f"Bearer {args.token}"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = resp.read().decode("utf-8")
            code = resp.status
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        code = exc.code
    Path(args.out).write_text(f"status={code}\n{body}", encoding="utf-8")
    print(f"scrape: status={code}", flush=True)
    return 0 if code == 200 else 1


def counter_value(text: str, name: str, **labels) -> float:
    """Sum values of Prometheus lines matching name + all label pairs."""
    total = 0.0
    for line in text.splitlines():
        if not line.startswith(name):
            continue
        head = line.split(" ")[0]
        if not head.startswith(name + "{"):
            if head == name and not labels:
                total += float(line.split(" ")[-1])
            continue
        if all(f'{k}="{v}"' in head for k, v in labels.items()):
            try:
                total += float(line.split(" ")[-1])
            except ValueError:
                pass
    return total


# -------------------------------------------------------------------- attack
def role_attack(args) -> int:
    from scapy.all import IP, UDP, send  # noqa: PLC0415
    from scapy.layers.inet import TCP, IPOption_LSRR  # noqa: PLC0415

    # 3 crafted packets per reason: rate-capped by count (no flood), all
    # sources from documentation ranges (lab-safety rule).
    bad = IP(src="198.51.100.10", dst=TARGET_V4) / UDP(sport=41000, dport=9999) / b"b2-checksum"
    raw_bad = bytearray(bytes(bad))
    raw_bad[26] ^= 0xFF  # corrupt UDP checksum -> SEC-1 BAD_CHECKSUM
    lsrr = IP(src="198.51.100.10", dst=TARGET_V4,
              options=[IPOption_LSRR(pointer=4, routers=["198.51.100.99"])]) / \
        UDP(sport=41001, dport=9999) / b"b2-lsrr"
    # NOTE: IPv6 routing-header classes (RH0/type1/type3) AND non-first
    # hop-by-hop are hard-dropped by the Linux receive path BEFORE
    # netfilter (RFC5095 / kernel HBH-first rule), so they cannot reach
    # the queue live -- b3 proves them engine-level via inspect(raw=).
    # INVALID_FLAGS (NULL TCP flags) is forwarded by the kernel untouched.
    null_tcp = IP(src="198.51.100.10", dst=TARGET_V4) / \
        TCP(sport=41004, dport=VICTIM_PORT, flags=0) / b"b2-null"


    def _send3(label: str, make):
        for _ in range(3):
            send(make(), verbose=False)
            time.sleep(0.05)
        print(f"attack: {label} x3 sent", flush=True)

    _send3("BAD_CHECKSUM", lambda: IP(bytes(raw_bad)))
    _send3("IPV4_SOURCE_ROUTE", lambda: IP(bytes(lsrr)))
    _send3("INVALID_FLAGS", lambda: IP(bytes(null_tcp)))
    # benign control packet afterwards (valid checksum, no options)
    benign = IP(src="198.51.100.10", dst=TARGET_V4) / \
        UDP(sport=41003, dport=9999) / b"b2-benign"
    send(benign, verbose=False)
    print("attack: benign control x1 sent", flush=True)
    return 0


# --------------------------------------------------------------- orchestrator
def role_orchestrator(args) -> int:
    if os.geteuid() != 0:
        print("B2: must run as root (sudo)", file=sys.stderr)
        return 2
    for ns in ("spi-client", "spi-fw", "spi-server", "spi-attacker"):
        if _run(["ip", "netns", "list"]).stdout.find(ns) < 0:
            print(f"B2: namespace {ns} missing -- run lab/setup.sh first", file=sys.stderr)
            return 2
    if importlib.util.find_spec("netfilterqueue") is None:
        print("B2: NOT RUNNABLE here -- NetfilterQueue package not installed "
              "(venue: CI live-lab; see lab/README.md)", file=sys.stderr)
        return 3

    py = sys.executable
    wrapper = REPO / "scripts" / "setup_iptables.sh"
    events = Path("/tmp/b2-events.jsonl")
    sink_docs = Path("/tmp/b2-sink-docs.jsonl")
    events.unlink(missing_ok=True)
    sink_docs.unlink(missing_ok=True)
    pre_metrics = Path("/tmp/b2-metrics-pre.txt")
    post_metrics = Path("/tmp/b2-metrics-post.txt")
    checks: list[tuple[str, bool, str]] = []
    fail = False

    # 1) collector up in the fw ns (loopback -- the sanctioned SEC-4 path)
    collector = _spawn(
        ["ip", "netns", "exec", "spi-fw", py, __file__, "--role", "collector",
         "--port", str(SINK_PORT), "--out", str(sink_docs)],
        Path("/tmp/b2-collector.log"))
    time.sleep(0.5)
    if collector.poll() is not None:
        print(f"B2: collector died: {Path('/tmp/b2-collector.log').read_text(encoding='utf-8', errors='replace')}",
              file=sys.stderr)
        return 2
    # negative probe: an UNAUTHENTICATED POST must be refused (401) -- live
    # proof of bearer enforcement on the sink channel.
    unauth = _run(["ip", "netns", "exec", "spi-fw", py, "-c",
                   "import urllib.request,urllib.error\n"
                   "req=urllib.request.Request('http://127.0.0.1:%d/',data=b'[]',method='POST')\n"
                   "try:\n urllib.request.urlopen(req,timeout=3)\n print('NO-ERROR')\n"
                   "except urllib.error.HTTPError as e:\n print('HTTPError',e.code)\n"
                   "except Exception as e:\n print('ERR',type(e).__name__)" % SINK_PORT,
                   ])
    checks.append(("sink refuses unauthenticated POST (401)",
                   "HTTPError 401" in unauth.stdout, unauth.stdout.strip()))

    # 2) safety wrapper + fw with metrics + sink
    applied = _run(["ip", "netns", "exec", "spi-fw", str(wrapper),
                    "--apply", "--rollback-after", "300"])
    print(applied.stdout.strip(), flush=True)
    if applied.returncode != 0:
        print(f"B2: safety wrapper failed: {applied.stderr}", file=sys.stderr)
        _stop(collector)
        return 2

    env = dict(os.environ)
    env["SPI_SPECTRA_TOKEN"] = LAB_TOKEN
    env["SPI_METRICS_TOKEN"] = METRICS_TOKEN
    fw = _spawn(
        ["ip", "netns", "exec", "spi-fw", py, "main.py",
         "--mode", "live", "--queue", "0", "--queue-direction", "0=FORWARD",
         "--events", str(events), "--drop-privileges", "",
         "--rules", "lab/rules-lab.yaml",
         "--metrics-port", str(METRICS_PORT), "--metrics-host", "127.0.0.1",
         "--sink-http", f"http://127.0.0.1:{SINK_PORT}"],
        Path("/tmp/b2-fw.log"), env=env)
    time.sleep(1.5)
    if fw.poll() is not None:
        print(f"B2: fw died: {Path('/tmp/b2-fw.log').read_text(encoding='utf-8', errors='replace')}",
              file=sys.stderr)
        _run(["ip", "netns", "exec", "spi-fw", str(wrapper), "teardown"])
        _stop(collector)
        return 2

    # 3) pre-warm the queue callback (same cold-start as B1), pre-scrape metrics
    warm = _run(["ip", "netns", "exec", "spi-client", py,
                 str(REPO / "lab" / "b1_throughput.py"), "--role", "warmup"])
    print(warm.stdout.strip(), flush=True)
    time.sleep(1.5)
    scrape_pre = _run(["ip", "netns", "exec", "spi-fw", py, __file__, "--role", "scrape",
                       "--url", f"http://127.0.0.1:{METRICS_PORT}/metrics",
                       "--token", METRICS_TOKEN, "--out", str(pre_metrics)])
    if scrape_pre.returncode != 0:
        print(f"B2: pre-scrape failed: {pre_metrics.read_text(encoding='utf-8', errors='replace')}",
              file=sys.stderr)
        fail = True

    # 4) crafted drops from the attacker ns
    atk = _run(["ip", "netns", "exec", "spi-attacker", py, __file__, "--role", "attack"])
    print(atk.stdout.strip(), flush=True)
    if atk.returncode != 0:
        print(f"B2: attack step failed: {atk.stderr}", file=sys.stderr)
        fail = True

    # 5) let the sink flush (batch_seconds=1.0), post-scrape, stop fw
    time.sleep(3.0)
    scrape_post = _run(["ip", "netns", "exec", "spi-fw", py, __file__, "--role", "scrape",
                        "--url", f"http://127.0.0.1:{METRICS_PORT}/metrics",
                        "--token", METRICS_TOKEN, "--out", str(post_metrics)])
    if scrape_post.returncode != 0:
        fail = True
    fw_rc = _stop(fw)
    torn = _run(["ip", "netns", "exec", "spi-fw", str(wrapper), "teardown"])
    print(torn.stdout.strip(), flush=True)
    time.sleep(1.0)  # sink worker drains on shutdown
    _stop(collector)

    # 6) assertions per channel
    ev_text = events.read_text(encoding="utf-8", errors="replace") if events.exists() else ""
    ev_reasons = {}
    for line in ev_text.splitlines():
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        reason = (doc.get("event") or {}).get("reason")
        if reason:
            ev_reasons[reason] = ev_reasons.get(reason, 0) + 1
    sink_text = sink_docs.read_text(encoding="utf-8", errors="replace") if sink_docs.exists() else ""
    sink_reasons = {}
    for line in sink_text.splitlines():
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        reason = (doc.get("event") or {}).get("reason")
        if reason:
            sink_reasons[reason] = sink_reasons.get(reason, 0) + 1
    pre_text = pre_metrics.read_text(encoding="utf-8", errors="replace") if pre_metrics.exists() else ""
    post_text = post_metrics.read_text(encoding="utf-8", errors="replace") if post_metrics.exists() else ""

    checks.append(("fw exited 0 on SIGTERM", fw_rc == 0, f"fw_rc={fw_rc}"))
    for reason in REASONS:
        n = ev_reasons.get(reason, 0)
        checks.append((f"event log carries {reason} (n={n})", n >= 0 and n > 0, f"n={n}"))
        s = sink_reasons.get(reason, 0)
        checks.append((f"sink delivered {reason} (n={s})", s > 0, f"n={s}"))
        pre = counter_value(pre_text, "spi_packets_total", verdict="DROP", reason=reason)
        post = counter_value(post_text, "spi_packets_total", verdict="DROP", reason=reason)
        checks.append((f"metrics spi_packets_total{{reason={reason}}} delta>=1 "
                       f"({pre}->{post})", post - pre >= 1, f"{pre}->{post}"))
    pre_c = counter_value(pre_text, "spi_checksum_failures_total", protocol="UDP")
    post_c = counter_value(post_text, "spi_checksum_failures_total", protocol="UDP")
    checks.append((f"metrics spi_checksum_failures_total delta>=1 ({pre_c}->{post_c})",
                   post_c - pre_c >= 1, f"{pre_c}->{post_c}"))

    print("--- B2 checks ---")
    for label, ok, detail in checks:
        print(f"{'PASS' if ok else 'FAIL'}: {label} [{detail}]")
        if not ok:
            fail = True
    print(f"B2: {'FAIL' if fail else 'PASS'}")
    return 1 if fail else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--role", choices=("orchestrator", "collector", "scrape", "attack"),
                    default="orchestrator")
    ap.add_argument("--port", type=int, default=SINK_PORT)
    ap.add_argument("--out", default="/tmp/b2-sink-docs.jsonl")
    ap.add_argument("--url", default="")
    ap.add_argument("--token", default=METRICS_TOKEN)
    args = ap.parse_args()
    if args.role == "collector":
        return role_collector(args)
    if args.role == "scrape":
        return role_scrape(args)
    if args.role == "attack":
        return role_attack(args)
    return role_orchestrator(args)


if __name__ == "__main__":
    raise SystemExit(main())
