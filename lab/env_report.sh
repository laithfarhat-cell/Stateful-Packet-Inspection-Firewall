#!/usr/bin/env bash
# Environment fingerprint for Phase-B results. EVERY lab result file starts
# with the output of this script (kernel/distro/CPU/RAM/Python/deps/
# offload state/ruleset/commit SHA) so numbers are never context-free.
set -uo pipefail
export PATH="$PATH:/usr/sbin:/sbin"

echo "### spi-lab env_report $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo
echo "-- kernel --"
uname -a
echo
echo "-- distro --"
cat /etc/os-release 2>/dev/null | grep -E '^(PRETTY_NAME|VERSION_ID)=' || echo "n/a"
echo
echo "-- cpu --"
if command -v lscpu >/dev/null; then
  lscpu | grep -E '^(Architecture|CPU\(s\)|Model name|Thread|Core|Socket|CPU max MHz|CPU min MHz):' || lscpu | head -8
else
  grep -m4 -E 'model name|processor' /proc/cpuinfo
fi
echo
echo "-- ram --"
free -h 2>/dev/null || grep -E 'MemTotal|MemAvailable' /proc/meminfo
echo
echo "-- python --"
python3 -V 2>&1
"${VIRTUAL_ENV:+$VIRTUAL_ENV/bin/}python" -V 2>&1 || true
if command -v pip >/dev/null; then pip -V 2>&1; fi
echo
echo "-- python deps --"
python3 - <<'PY'
import importlib
for name in ("scapy", "cryptography", "pytest", "netfilterqueue", "yaml"):
    try:
        m = importlib.import_module(name)
        print(f"{name}: {getattr(m, '__version__', 'installed')}")
    except Exception as exc:
        print(f"{name}: NOT AVAILABLE ({type(exc).__name__})")
PY
echo
echo "-- OS packages (dpkg) --"
if command -v dpkg >/dev/null; then
  dpkg -l 2>/dev/null | grep -E '^ii +(iproute2|nftables|iptables|netfilter-promptless|python3|ethtool|hping3|libnetfilter-queue-dev|netfilterqueue) ' | awk '{print $2, $3}' || true
else
  echo "(no dpkg)"
fi
echo
echo "-- tool availability --"
for t in ip nft iptables ethtool hping3 tcpdump git sudo sysctl unshare; do
  if command -v "$t" >/dev/null; then
    echo "$t: $(command -v $t)"
  else
    echo "$t: MISSING"
  fi
done
echo
echo "-- ethtool -i/-k (per iface; skipped when ethtool missing) --"
if command -v ethtool >/dev/null; then
  for iface in $(ls /sys/class/net | grep -vE 'lo'); do
    echo "iface: $iface"
    sudo -n ethtool -i "$iface" 2>/dev/null | grep -E 'driver|version|firmware' || echo "  (ethtool -i unavailable)"
    sudo -n ethtool -k "$iface" 2>/dev/null | grep -E 'tx-checksum|generic-segmentation|generic-receive|tcp-segmentation|rx-vlan' || echo "  (ethtool -k unavailable)"
  done
else
  echo "ethtool: MISSING on this host (offload state NOT VERIFIED here)"
fi
echo
echo "-- lab-ns offload state (spi-fw; B4-relevant) --"
if [[ ${EUID} -eq 0 ]] && ip netns list 2>/dev/null | grep -q spi-fw; then
  if command -v ethtool >/dev/null; then
    for ifn in fw-c fw-s fw-a; do
      echo "iface: spi-fw/$ifn"
      ip netns exec spi-fw ethtool -i "$ifn" 2>/dev/null | grep -E 'driver|version' || true
      ip netns exec spi-fw ethtool -k "$ifn" 2>/dev/null | grep -E 'tx-checksum|generic-segmentation|generic-receive|tcp-segmentation' || true
    done
  else
    echo "ethtool: MISSING -> lab offload state NOT VERIFIED here"
  fi
else
  echo "(spi-fw not present)"
fi
echo
echo "-- namespaces --"
if [[ ${EUID} -eq 0 ]]; then ip netns list 2>/dev/null || echo "(none)"; else echo "(requires root)"; fi
echo
echo "-- nft ruleset --"
if [[ ${EUID} -eq 0 ]]; then nft list ruleset 2>&1; else sudo -n nft list ruleset 2>&1 || echo "(requires root)"; fi
echo
echo "-- git --"
git rev-parse HEAD 2>/dev/null || echo "not a git checkout"
git status --porcelain 2>/dev/null | head -5
echo "### end env_report"
