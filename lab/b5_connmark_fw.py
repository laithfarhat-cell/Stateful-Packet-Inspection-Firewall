#!/usr/bin/env python3
"""B5 prototype: connmark offload mini-fw -- SPI validates, then stamps.

First packet of a flow hits NFQUEUE (rules installed by
scripts/setup_iptables.sh --connmark); this process validates it with the
REAL product engine (core.interceptor + lab/rules-lab.yaml) and, on ACCEPT,
sets the NFQUEUE verdict mark 0x53500001 (NetfilterQueue.set_mark). The nft
post-hook written by lab/b5_deployment_bench.py copies meta mark -> ct mark,
and the wrapper's first rule (ct mark match -> ACCEPT) then bypasses the
queue for every later packet of that flow.

This is a LAB PROTOTYPE for ADR 0001 -- not wired into main.py (documented
as a future phase there).

Exit: writes {"accepted": N, "dropped": M} JSON to --out on SIGTERM/SIGINT.
"""
from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
from pathlib import Path

MARK = 0x53500001


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--queue", type=int, default=0)
    ap.add_argument("--rules", default="lab/rules-lab.yaml")
    ap.add_argument("--out", default="/tmp/b5-connmark-fw.json")
    args = ap.parse_args()

    try:
        from netfilterqueue import NetfilterQueue
    except ImportError:
        print("b5 mini-fw: NetfilterQueue not installed (venue: CI live-lab)",
              file=sys.stderr)
        return 3

    from core.interceptor import PacketInterceptor
    from core.rule_engine import RuleEngine

    engine = RuleEngine.from_file(args.rules)
    fw = PacketInterceptor(engine, table=None, event_path=None)
    counts = {"accepted": 0, "dropped": 0}
    nfq = NetfilterQueue()

    def handle(pkt):
        raw = pkt.get_payload()   # lib Packet is not bytes()-convertible
        try:
            res = fw.inspect(raw, raw=raw)
        except Exception:  # noqa: BLE001 -- a validation crash must fail closed
            counts["dropped"] += 1
            pkt.drop()
            return
        if res.get("verdict") == "ACCEPT":
            pkt.set_mark(MARK)   # SPI-validated -> nft copies to ct mark
            pkt.accept()
            counts["accepted"] += 1
        else:
            pkt.drop()
            counts["dropped"] += 1

    stop = threading.Event()

    def on_term(signum, frame):
        stop.set()          # main thread unbinds; never inside nfq.run()

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    nfq.bind(args.queue, handle)
    print(f"b5 mini-fw: bound queue {args.rules} q={args.queue} mark=0x{MARK:08x}",
          flush=True)
    worker = threading.Thread(target=nfq.run, name="nfq-run", daemon=True)
    worker.start()
    try:
        while not stop.wait(timeout=0.5):
            if not worker.is_alive():
                break       # run() died on its own (traceback in the log)
    finally:
        try:
            nfq.unbind()
        except Exception:  # noqa: BLE001
            pass
        worker.join(timeout=5)
        Path(args.out).write_text(json.dumps(counts), encoding="utf-8")
        print(f"b5 mini-fw: {counts}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
