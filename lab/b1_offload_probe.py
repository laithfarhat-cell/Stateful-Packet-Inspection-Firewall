#!/usr/bin/env python3
"""B1/B4: prove what SEC-1's validator sees at the forwarder's capture point.

Sniffs the forwarded UDP flow on spi-fw's fw-c (the exact L3 bytes an NFQUEUE
verdict would get) and runs core.checksum.validate_ip_checksums -- the same
function the live firewall uses -- over them. No NFQUEUE needed, so this runs
anywhere with root + the lab topology.

Context: veth TX-checksum offload leaves CHECKSUM_PARTIAL/incorrect bytes on
the wire for the middlebox to read; the receiver host completes them, which is
why baseline-throughput looks fine while an inline firewall enforcing
checksum_validation: strict drops everything.
"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core.checksum import validate_ip_checksums  # noqa: E402

DURATION = 4.0
RATE = 5000


def main() -> int:
    from scapy.all import IP, UDP, AsyncSniffer  # noqa: PLC0415

    captured: list[bytes] = []

    def collect(pkt):
        if IP in pkt and UDP in pkt and pkt[IP].dst == "203.0.113.10":
            captured.append(bytes(pkt[IP]))

    sniffer = AsyncSniffer(iface="fw-c", prn=collect, store=False)
    sniffer.start()
    time.sleep(0.3)

    sender = subprocess.Popen(
        ["ip", "netns", "exec", "spi-client", sys.executable, __file__,
         "--sender", "--duration", str(DURATION), "--rate", str(RATE)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sender.wait(timeout=DURATION + 30)
    time.sleep(0.5)
    sniffer.stop()

    total = len(captured)
    if total == 0:
        print("PROBE FAIL: captured 0 packets -- topology/sender problem")
        return 2
    reasons: dict[str, int] = {}
    bad_examples: list[str] = []
    udp_zero = 0
    good = 0
    for raw in captured:
        if len(raw) >= 28 and raw[9] == 17:
            # raw UDP checksum==0 (IPv4 'not computed') counter
            udp_len = int.from_bytes(raw[24:26], "big")
            if udp_len >= 8 and raw[26:28] == b"\x00\x00":
                udp_zero += 1
        reason = validate_ip_checksums(raw)
        if reason is None:
            good += 1
        else:
            reasons[reason] = reasons.get(reason, 0) + 1
            if len(bad_examples) < 3:
                bad_examples.append(raw[:44].hex())

    print("### b1_offload_probe: SEC-1 validator at fw capture point (fw-c)")
    print(f"packets={total} valid={good} invalid={total - good} udp_checksum_field_zero={udp_zero}")
    for reason, count in sorted(reasons.items(), key=lambda kv: -kv[1]):
        print(f"reason {reason}: {count}")
    for i, ex in enumerate(bad_examples, 1):
        print(f"bad[{i}] first44={ex}")
    verdict = "OFFLOAD-CONFIRMED (middlebox sees bad checksums)" if total - good > 0 else \
              "all-valid (offload not interfering on this host)"
    print(f"verdict: {verdict}")
    return 0


def sender_main(args) -> int:
    import socket

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dst = ("203.0.113.10", 9999)
    body = b"PROBE" + b"." * 59
    start = time.monotonic()
    deadline = start + args.duration
    sent = 0
    while time.monotonic() < deadline:
        target = int(args.rate * (time.monotonic() - start))
        n = min(target - sent, max(1, args.rate // 100))
        if n <= 0:
            time.sleep(0.0005)
            continue
        for _ in range(n):
            sock.sendto(body, dst)
            sent += 1
    sock.close()
    print(f"probe-sender sent={sent}")
    return 0


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--sender", action="store_true")
    ap.add_argument("--duration", type=float, default=DURATION)
    ap.add_argument("--rate", type=int, default=RATE)
    a = ap.parse_args()
    if a.sender:
        raise SystemExit(sender_main(a))
    raise SystemExit(main())
