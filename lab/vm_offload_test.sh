#!/usr/bin/env bash
# B4 -- real NIC / VM offload verification.
#
# NOT VERIFIED in this repository's sandbox: there is no physical NIC or
# virtual machine here (veth-only, no /lib/modules, no xt_NFQUEUE), so the
# offload question is only proven on CI's virtual venue by
# lab/b4_offload_check.py. Run THIS script by hand on an isolated Ubuntu
# 22.04/24.04 VM with a real interface to close that gap.
#
# Safety rules (same as the rest of the lab):
#   * host-only / internal VM networking only -- never a production NIC;
#   * spoofed addresses only from TEST-NET (192.0.2.0/24, 198.51.100.0/24,
#     203.0.113.0/24, 2001:db8::/32);
#   * floods stay capped (hping3 -i u1000 or slower) and time-limited
#     (timeout 60);
#   * every firewall-rule change goes through scripts/setup_iptables.sh
#     with auto-rollback (never --confirm).
#
# Usage:
#   sudo bash lab/vm_offload_test.sh [REAL_IFACE]   # default: first non-lo
#
# What it produces (paste into the PR / final report):
#   1. ethtool -k <iface> BEFORE any change      (record the tx offloads)
#   2. ethtool -k <iface> after `tx off`         (proof the toggle worked)
#   3. the repo lab on the same kernel: lab/setup.sh -> b4_offload_check ->
#      b1_offload_probe -> b1_throughput fw leg   (SEC-1 behavior intact)
#
# Expected results:
#   * tx-checksum-* ON  -> b1_offload_probe reports OFFLOAD-CONFIRMED
#     (crafted-bad AND valid-looking traffic read as invalid checksums to a
#     middlebox; SEC-1 would drop valid flows -- the bug this repo fixes);
#   * tx-checksum-* OFF -> b4_offload_check PASS on every veth, probe keeps
#     reporting crafted-bad as invalid (SEC-1 still drops forgeries), and
#     lab/b1_throughput.py --legs fw delivers with fw_drops=0.
set -euo pipefail

IFACE="${1:-}"
if [ -z "$IFACE" ]; then
  IFACE="$(ip -o link show | awk -F': ' '$2 != "lo" {print $2; exit}' | cut -d'@' -f1)"
fi
[ -n "$IFACE" ] || { echo "no interface given/found" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 2; }

cd "$(dirname "$0")/.."

echo "== 1. ethtool -k $IFACE (BEFORE) =="
ethtool -k "$IFACE" | grep -E 'tx-checksum|generic-segmentation|tcp-segmentation' || true

echo "== 2. disable TX checksum offload on $IFACE (isolated VM only) =="
ethtool -K "$IFACE" tx off
echo "== 2b. ethtool -k $IFACE (AFTER) =="
ethtool -k "$IFACE" | grep -E 'tx-checksum|generic-segmentation|tcp-segmentation' || true

echo "== 3. repo lab on this kernel (topology uses veth; asserts SEC-1 path) =="
bash lab/setup.sh
sudo "$(command -v python3)" lab/b4_offload_check.py || true
sudo "$(command -v python3)" lab/b1_offload_probe.py || true
echo "-- strict throughput leg through the inline queue (loss must be ~0) --"
sudo "$(command -v python3)" lab/b1_throughput.py \
  --legs baseline,fw --duration 5 --rate 1000 || true

echo "== 4. teardown (zero leftovers) =="
bash lab/teardown.sh
echo "ip netns list (expect empty):"; ip netns list || true
echo "nft list ruleset (expect empty test chains):"; nft list ruleset 2>/dev/null || true

echo "B4-VM: done -- attach sections 1/2/3 output to the report."
