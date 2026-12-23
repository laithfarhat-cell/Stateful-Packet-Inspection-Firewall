#!/usr/bin/env bash
# Phase-B lab topology: four network namespaces + veth fabric, dual-stack.
#
#   [client-ns]---(c-eth/fw-c)---+          +---(s-eth/fw-s)---[server-ns]
#                                [fw-ns]
#   [attacker-ns]-(a-eth/fw-a)---+          +------------------(fa0/fw fabric)
#
# Addresses use only documentation ranges (lab-safety rule):
#   client  segment  192.0.2.0/24      2001:db8:1::/64
#   server  segment  203.0.113.0/24    2001:db8:2::/64
#   attacker segment 198.51.100.0/24   2001:db8:3::/64
#
# Properties: idempotent (re-run tears down first), set -euo pipefail,
# prints the topology when done. Creates NO firewall rules -- every rule
# change goes through scripts/setup_iptables.sh (the safety wrapper).
set -euo pipefail

export PATH="$PATH:/usr/sbin:/sbin"

NS_CLIENT=spi-client
NS_FW=spi-fw
NS_SERVER=spi-server
NS_ATTACKER=spi-attacker
NS_ALL=("$NS_CLIENT" "$NS_FW" "$NS_SERVER" "$NS_ATTACKER")

die() { echo "setup.sh: $*" >&2; exit 1; }

[[ ${EUID} -eq 0 ]] || die "must run as root (sudo lab/setup.sh)"
command -v ip >/dev/null || die "iproute2 not installed"
command -v nft >/dev/null || die "nft not installed"

# Idempotency: a pre-existing lab is torn down first (never stacks up).
if ip netns list 2>/dev/null | grep -qE "^spi-(client|fw|server|attacker)"; then
  echo "existing spi-* namespaces found -> tearing down first"
  "$(dirname "$0")/teardown.sh" --quiet
fi

echo "== creating namespaces =="
for ns in "${NS_ALL[@]}"; do
  ip netns add "$ns"
done

# Sysctls BEFORE addresses/links so DAD never makes an address tentative and
# the fw fabric forwards from the first packet.
ip netns exec "$NS_FW" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$NS_FW" sysctl -qw net.ipv6.conf.all.forwarding=1
# Source-routing OPTIONS must reach the NFQUEUE: ip_rcv_options() drops
# LSRR/RR when accept_source_route=0, so the fw gates would never see them
# (B2/B3 observed n=0 events until this was set).
for ns in "$NS_CLIENT" "$NS_FW" "$NS_SERVER" "$NS_ATTACKER"; do
  ip netns exec "$ns" sysctl -qw net.ipv4.conf.all.accept_source_route=1
  ip netns exec "$ns" sysctl -qw net.ipv4.conf.default.accept_source_route=1
done
for ns in "${NS_ALL[@]}"; do
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.accept_dad=0
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.default.accept_dad=0
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.router_solicitations=0
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.default.router_solicitations=0
done

echo "== veth pairs =="
ip link add c-eth  type veth peer name fw-c
ip link add s-eth  type veth peer name fw-s
ip link add a-eth  type veth peer name fw-a
ip link set c-eth netns "$NS_CLIENT"
ip link set s-eth netns "$NS_SERVER"
ip link set a-eth netns "$NS_ATTACKER"
for ifn in fw-c fw-s fw-a; do ip link set "$ifn" netns "$NS_FW"; done
# Per-iface guarantees: a netns move re-creates the iface's IPv6 config from
# the target ns defaults; pin accept_dad=0 on every lab iface explicitly so
# no address is ever tentative when setup returns.
while read -r ns ifn; do
  ip netns exec "$ns" sysctl -qw "net.ipv6.conf.${ifn}.accept_dad=0" 2>/dev/null || true
  ip netns exec "$ns" sysctl -qw "net.ipv4.conf.${ifn}.accept_source_route=1" 2>/dev/null || true
  ip netns exec "$ns" sysctl -qw "net.ipv6.conf.${ifn}.router_solicitations=0" 2>/dev/null || true
done <<'IFACES'
spi-client c-eth
spi-fw fw-c
spi-fw fw-s
spi-fw fw-a
spi-server s-eth
spi-attacker a-eth
IFACES

echo "== IPv4 addressing =="
ip -n "$NS_CLIENT"  addr add 192.0.2.10/24 dev c-eth
ip -n "$NS_FW"     addr add 192.0.2.1/24  dev fw-c
ip -n "$NS_FW"     addr add 203.0.113.1/24 dev fw-s
ip -n "$NS_FW"     addr add 198.51.100.1/24 dev fw-a
ip -n "$NS_SERVER" addr add 203.0.113.10/24 dev s-eth
ip -n "$NS_ATTACKER" addr add 198.51.100.10/24 dev a-eth

echo "== IPv6 addressing (2001:db8::/32 only) =="
ip -n "$NS_CLIENT"  addr add 2001:db8:1::10/64 dev c-eth
ip -n "$NS_FW"     addr add 2001:db8:1::1/64   dev fw-c
ip -n "$NS_FW"     addr add 2001:db8:2::1/64   dev fw-s
ip -n "$NS_FW"     addr add 2001:db8:3::1/64   dev fw-a
ip -n "$NS_SERVER" addr add 2001:db8:2::10/64 dev s-eth
ip -n "$NS_ATTACKER" addr add 2001:db8:3::10/64 dev a-eth

echo "== bring up + forwarding =="
for ns in "${NS_ALL[@]}"; do
  ip -n "$ns" link set lo up
done
ip -n "$NS_CLIENT"  link set c-eth up
ip -n "$NS_SERVER"  link set s-eth up
ip -n "$NS_ATTACKER" link set a-eth up
for ifn in fw-c fw-s fw-a; do ip -n "$NS_FW" link set "$ifn" up; done

# TX-checksum offload: veth leaves CHECKSUM_PARTIAL bytes on the wire, which
# the RECEIVER completes but a middlebox reading raw payload sees as invalid
# (proved: lab/results/b1_offload_probe_local.txt -- 14435/14435 UDP invalid
# at fw-c before this block). SEC-1 correctly drops those, so every lab veth
# gets software checksums here. Without ethtool the step prints a NOTE and the
# queue-bound venue (CI live-lab, which installs ethtool) remains authoritative.
echo "== disable TX checksum offload on lab veths =="
if command -v ethtool >/dev/null; then
  while read -r ns ifn; do
    ip netns exec "$ns" ethtool -K "$ifn" tx off >/dev/null 2>&1 \
      || ip netns exec "$ns" ethtool -K "$ifn" tx-checksum-ip-generic off >/dev/null 2>&1 || true
    ip netns exec "$ns" ethtool -K "$ifn" tx-checksum-segmentation off >/dev/null 2>&1 || true
    state="$(ip netns exec "$ns" ethtool -k "$ifn" 2>/dev/null | grep -E 'tx-checksum-ip-generic|tx-checksum-segmentation' | tr '\n' ' ')"
    echo "$ns/$ifn: $state"
  done <<'VETHS'
spi-client c-eth
spi-fw fw-c
spi-fw fw-s
spi-fw fw-a
spi-server s-eth
spi-attacker a-eth
VETHS
else
  echo "NOTE: ethtool missing -> offloads NOT changed here (see lab/README venue table)"
fi

# Default routes via the firewall fabric (all three segments hang off fw).
ip -n "$NS_CLIENT"  route add default via 192.0.2.1
ip -n "$NS_SERVER"  route add default via 203.0.113.1
ip -n "$NS_ATTACKER" route add default via 198.51.100.1
# IPv6 defaults (2001:db8::/32 only), DAD disabled below so they are usable
# immediately after setup returns.
ip -n "$NS_CLIENT"  -6 route add default via 2001:db8:1::1
ip -n "$NS_SERVER"  -6 route add default via 2001:db8:2::1
ip -n "$NS_ATTACKER" -6 route add default via 2001:db8:3::1

# Forwarding already enabled above (fw ns); nothing else to tune here.

echo "== topology =="
cat <<'TOPO'

  spi-client                          spi-server
  c-eth                               s-eth
  192.0.2.10/24                       203.0.113.10/24
  2001:db8:1::10/64                   2001:db8:2::10/64
      |                                   |
      | veth                              | veth
      |                                   |
  fw-c |                             | fw-s
      +-------- [ spi-fw ] ----------+
               192.0.2.1/24 (fw-c)   203.0.113.1/24 (fw-s)
               198.51.100.1/24 (fw-a)
               2001:db8:1::1  2001:db8:2::1  2001:db8:3::1
               ipv4.forward=1  ipv6.forward=1
                     |
  fw-a |            |
      +--- [ spi-attacker ]
          a-eth 198.51.100.10/24
                 2001:db8:3::10/64

TOPO

echo "== namespaces =="
ip netns list | sort
echo "setup.sh: OK"
