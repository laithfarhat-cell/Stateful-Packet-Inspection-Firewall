#!/usr/bin/env bash
# Differential test vs Linux conntrack. Requires docker (privileged container).
# Exit codes: 0 = pass, 1 = unexpected differences, 77 = skipped (no docker).
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v docker >/dev/null 2>&1; then
  echo "SKIP: docker not available -- differential test NOT VERIFIED on this host." >&2
  exit 77
fi

echo "Building test image..."
docker build -q -t spi-firewall-diff .

echo "Running differential scenarios (privileged)..."
docker run --privileged --rm --entrypoint bash spi-firewall-diff -c '
  set -e
  apt-get update -q >/dev/null
  apt-get install -y -q iptables iproute2 >/dev/null
  ip addr add 10.66.0.10/32 dev lo 2>/dev/null || true
  ip addr add 10.66.0.11/32 dev lo 2>/dev/null || true
  python scripts/differential_scenarios.py
'
