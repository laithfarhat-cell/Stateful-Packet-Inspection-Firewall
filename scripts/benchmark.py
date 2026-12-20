#!/usr/bin/env python3
"""Benchmark the inspect() hot path: 100k-packet PCAP, pps + latency percentiles.

Usage:
  python scripts/benchmark.py --packets 100000 --pcap /tmp/bench.pcap
  python scripts/benchmark.py --profile          # cProfile hot-path report

Generates a representative PCAP (handshakes, established data, DNS, ICMP,
policy-denied SYNs, malformed frames) if none is supplied, then replays it
through PacketInterceptor measuring per-packet latency.
"""
from __future__ import annotations

import argparse
import cProfile
import io
import pstats
import statistics
import sys
import time
from pathlib import Path

# Allow running as `python scripts/benchmark.py` from any directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def build_pcap(path: Path, n: int = 100_000) -> Path:
    """Write a mixed-traffic PCAP with roughly n packets."""
    from scapy.all import ICMP, IP, TCP, UDP, Ether, conf, wrpcap

    conf.verb = 0
    # Explicit MACs avoid scapy's ARP resolution (slow + noisy in containers).
    def eth():
        return Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff")

    packets = []
    # Interleave scenario families until we reach n.
    i = 0
    while len(packets) < n:
        k = i % 5
        if k == 0:  # outbound DNS query (accepted) + reply
            packets.append(eth() / IP(src="10.0.0.5", dst="8.8.8.8") /
                           UDP(sport=40000 + (i % 20000), dport=53) / b"\x12\x34\x01\x00")
            packets.append(eth() / IP(src="8.8.8.8", dst="10.0.0.5") /
                           UDP(sport=53, dport=40000 + (i % 20000)) / b"\x12\x34\x81\x80")
        elif k == 1:  # TCP handshake + data
            sp = 20000 + (i % 30000)
            packets.append(eth() / IP(src="10.0.0.5", dst="93.184.216.34") /
                           TCP(sport=sp, dport=80, flags="S", seq=1000))
            packets.append(eth() / IP(src="93.184.216.34", dst="10.0.0.5") /
                           TCP(sport=80, dport=sp, flags="SA", seq=5000, ack=1001))
            packets.append(eth() / IP(src="10.0.0.5", dst="93.184.216.34") /
                           TCP(sport=sp, dport=80, flags="A", seq=1001, ack=5001))
            packets.append(eth() / IP(src="10.0.0.5", dst="93.184.216.34") /
                           TCP(sport=sp, dport=80, flags="PA", seq=1001, ack=5001) /
                           b"GET / HTTP/1.0\r\n\r\n")
        elif k == 2:  # ICMP echo
            packets.append(eth() / IP(src="10.0.0.5", dst="1.1.1.1") /
                           ICMP(type=8, id=1, seq=i) / b"ping")
            packets.append(eth() / IP(src="1.1.1.1", dst="10.0.0.5") /
                           ICMP(type=0, id=1, seq=i) / b"ping")
        elif k == 3:  # unsolicited inbound SYN (denied)
            packets.append(eth() / IP(src="198.51.100.9", dst="10.0.0.5") /
                           TCP(sport=50000 + (i % 15000), dport=3333, flags="S", seq=7))
        else:  # malformed frame (truncated)
            packets.append(eth() / IP(src="10.0.0.5", dst="10.0.0.6") / b"\x00\x01")
        i += 1
    path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(path), packets[:n])
    return path


def percentile(sorted_values, p: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, max(0, int(round(p / 100.0 * (len(sorted_values) - 1)))))
    return sorted_values[idx]


def run_benchmark(pcap: Path, profile: bool = False) -> dict:
    """Replay every packet, return stats: count, seconds, pps, latency percentiles."""
    from scapy.all import PcapReader

    from core.interceptor import PacketInterceptor
    from core.rule_engine import RuleEngine

    rules = RuleEngine.from_file(Path(__file__).resolve().parents[1] / "rules.yaml")
    fw = PacketInterceptor(rules, event_path=None)
    # Inspect the dissected scapy objects, exactly like replay_pcap does.
    with PcapReader(str(pcap)) as reader:
        packets = list(reader)

    latencies = []
    start = time.perf_counter()
    profiler = cProfile.Profile() if profile else None
    if profiler:
        profiler.enable()
    for pkt in packets:
        t0 = time.perf_counter()
        fw.inspect(pkt)
        latencies.append(time.perf_counter() - t0)
    if profiler:
        profiler.disable()
    elapsed = time.perf_counter() - start

    latencies.sort()
    stats = {
        "packets": len(packets),
        "seconds": elapsed,
        "pps": len(packets) / elapsed if elapsed else 0.0,
        "p50_us": percentile(latencies, 50) * 1e6,
        "p95_us": percentile(latencies, 95) * 1e6,
        "p99_us": percentile(latencies, 99) * 1e6,
        "max_us": (latencies[-1] * 1e6) if latencies else 0.0,
        "mean_us": statistics.fmean(latencies) * 1e6 if latencies else 0.0,
        "profile_text": None,
    }
    if profiler:
        buf = io.StringIO()
        pstats.Stats(profiler, stream=buf).sort_stats("cumulative").print_stats(15)
        stats["profile_text"] = buf.getvalue()
    return stats


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--packets", type=int, default=100_000)
    ap.add_argument("--pcap", type=Path, default=None,
                    help="Existing PCAP to replay (default: generate one)")
    ap.add_argument("--profile", action="store_true", help="Print cProfile hot path")
    args = ap.parse_args()

    pcap = args.pcap or Path("/tmp/spi_bench.pcap")
    if not pcap.exists():
        print(f"Generating {args.packets}-packet PCAP at {pcap} ...")
        build_pcap(pcap, args.packets)
    stats = run_benchmark(pcap, profile=args.profile)
    print(f"packets : {stats['packets']}")
    print(f"wall    : {stats['seconds']:.3f} s")
    print(f"throughput: {stats['pps']:,.0f} packets/s")
    print(f"latency : mean {stats['mean_us']:.1f} us | p50 {stats['p50_us']:.1f} us | "
          f"p95 {stats['p95_us']:.1f} us | p99 {stats['p99_us']:.1f} us | "
          f"max {stats['max_us']:.1f} us")
    if stats["profile_text"]:
        print(stats["profile_text"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
