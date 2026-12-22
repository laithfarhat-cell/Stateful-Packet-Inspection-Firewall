#!/usr/bin/env python3
"""B4: NIC-offload state -- assert every lab veth runs with TX offloads OFF.

Why this matters (SEC-1): a veth leaves CHECKSUM_PARTIAL bytes on the wire;
the receiver completes them, but a middlebox reading raw payload sees an
invalid checksum and SEC-1 correctly drops the packet. Before setup.sh
disabled TX offload, 14435/14435 crafted-bad UDP packets were visible as
invalid at fw-c while valid traffic ALSO read as invalid
(lab/results/b1_offload_probe_local.txt). With `ethtool -K ... tx off`,
valid traffic reads valid (B1 fw_drops=0 in CI) and crafted-bad traffic
still reads bad (SEC-1 keeps working).

This script asserts the OFF state on all six lab veths:
  tx-checksum-ip-generic: off
  tx-checksum-segmentation: off

Scope note (honest boundary): veth is a virtual device. The same question
on a REAL NIC/VM is NOT VERIFIED in this repository's sandbox (no NIC/VM) --
run lab/vm_offload_test.sh there; CI verifies the virtual venue only.

Exit codes: 0 all off, 1 feature on (or missing), 2 setup error,
3 NOT RUNNABLE here (ethtool missing -- venue note printed).
"""
from __future__ import annotations

import shutil
import subprocess
import sys

VETHS = (
    ("spi-client", "c-eth"),
    ("spi-fw", "fw-c"),
    ("spi-server", "s-eth"),
    ("spi-fw", "fw-s"),
    ("spi-attacker", "a-eth"),
    ("spi-fw", "fw-a"),
)
# Exact features lab/setup.sh controls: `ethtool -K <if> tx off` flips the
# whole tx-checksumming group; tx-tcp-segmentation ends up "off [requested
# on]" (first token is what counts).
FEATURES = ("tx-checksumming", "tx-checksum-ip-generic", "tx-tcp-segmentation")


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=False, text=True, capture_output=True)


def main() -> int:
    if sys.platform != "linux":
        print("B4: linux only", file=sys.stderr)
        return 3
    if shutil.which("ethtool") is None:
        print("B4: NOT RUNNABLE here -- ethtool missing "
              "(venue: CI live-lab installs it; real-NIC/VM = "
              "lab/vm_offload_test.sh)", file=sys.stderr)
        return 3
    ns_list = _run(["ip", "netns", "list"]).stdout
    for ns, _ifn in VETHS:
        if ns not in ns_list:
            print(f"B4: namespace {ns} missing -- run lab/setup.sh first",
                  file=sys.stderr)
            return 2

    fail = False
    print("--- B4 offload state (ethtool -k per lab veth) ---")
    for ns, ifn in VETHS:
        res = _run(["ip", "netns", "exec", ns, "ethtool", "-k", ifn])
        if res.returncode != 0:
            print(f"FAIL: {ns}/{ifn}: ethtool -k failed "
                  f"[{res.stderr.strip()[:120]}]")
            fail = True
            continue
        lines = {}
        for line in res.stdout.splitlines():
            stripped = line.strip()          # ethtool indents subfeatures
            for feat in FEATURES:
                if stripped.startswith(feat + ":"):
                    # value may carry state suffixes: "off [requested on]"
                    lines[feat] = stripped.split(":", 1)[1].strip().split()[0]
        detail = ", ".join(f"{f}={lines.get(f, 'MISSING')}" for f in FEATURES)
        ok = all(lines.get(f) == "off" for f in FEATURES)
        print(f"{'PASS' if ok else 'FAIL'}: {ns}/{ifn}: {detail}")
        if not ok:
            fail = True
    print(f"B4: {'FAIL' if fail else 'PASS'} "
          "(virtual-device venue; real NIC/VM = lab/vm_offload_test.sh, "
          "NOT VERIFIED here)")
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
