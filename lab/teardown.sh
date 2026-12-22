#!/usr/bin/env bash
# Tear down the Phase-B lab: namespaces, veths (die with their ns), and any
# firewall rules this repo could have installed (via the safety wrapper).
# Proves zero leftovers: `ip netns list` must show no spi-* ns and
# `nft list ruleset` must contain no lab artifact.
set -euo pipefail

export PATH="$PATH:/usr/sbin:/sbin"

QUIET=0
[[ "${1:-}" == "--quiet" ]] && QUIET=1

if [[ ${EUID} -eq 0 ]]; then
  # Safety wrapper owns rule removal (idempotent, also cancels rollback timers).
  "$(dirname "$0")/../scripts/setup_iptables.sh" teardown >/dev/null 2>&1 || true

  for ns in spi-client spi-fw spi-server spi-attacker; do
    ip netns del "$ns" 2>/dev/null || true
  done
fi

LEFTOVER_NS=$(ip netns list 2>/dev/null | grep -E '^spi-' || true)

if [[ "$QUIET" -eq 0 ]]; then
  echo "== ip netns list (spi-* leftovers) =="
  if [[ -n "$LEFTOVER_NS" ]]; then
    echo "$LEFTOVER_NS"
    echo "teardown.sh: FAIL -- namespaces remain"
    exit 1
  fi
  echo "(none)"
  echo "== nft list ruleset (lab leftovers) =="
  if nft list ruleset 2>/dev/null | grep -qiE 'SPI_FIREWALL_TEST|spi-fw|192\.0\.2\.|203\.0\.113\.|198\.51\.100\.'; then
    nft list ruleset | grep -iE 'SPI_FIREWALL_TEST|spi-fw|192\.0\.2\.|203\.0\.113\.|198\.51\.100\.'
    echo "teardown.sh: FAIL -- lab rule leftovers in ruleset"
    exit 1
  fi
  echo "(no lab artifacts)"
  echo "teardown.sh: OK -- zero leftovers"
fi
