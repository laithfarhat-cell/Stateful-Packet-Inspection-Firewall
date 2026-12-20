"""Smoke test for scripts/benchmark.py (small packet count, no profile)."""
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "benchmark.py"


def test_benchmark_smoke(tmp_path):
    pcap = tmp_path / "bench.pcap"
    r = subprocess.run([sys.executable, str(SCRIPT), "--packets", "250",
                        "--pcap", str(pcap)],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    assert "packets : 250" in r.stdout
    assert "throughput:" in r.stdout
    assert "p99" in r.stdout
    assert pcap.exists() and pcap.stat().st_size > 0
