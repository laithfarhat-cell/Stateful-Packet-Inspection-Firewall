# Phase-B lab (network namespaces)

Adversarial + performance work runs **only** inside disposable network
namespaces on this repository's test hosts — never on a host's main network
stack. The same topology is used by the CI `live-lab` job and by a local
Ubuntu/Debian root shell.

## Safety rules (non-negotiable)

1. All live/attack traffic only inside `spi-*` namespaces (or the isolated
   CI runner VM). Never on the host's main stack.
2. Spoofed source addresses only from `192.0.2.0/24`, `198.51.100.0/24`,
   `203.0.113.0/24`, `2001:db8::/32` (the lab fabric itself uses exactly
   these documentation ranges).
3. Floods are rate-capped (`hping3 -i u1000` or slower, scapy equivalent
   ≥1 ms inter-packet gap) **and** time-limited (`timeout 60` or an
   equivalent built-in deadline).
4. Every firewall-rule change goes through the safety wrapper
   `scripts/setup_iptables.sh` with its auto-rollback timer
   (`--apply`, then `--confirm` only after the test proved what it needs;
   `teardown` always cancels pending rollbacks).

## Topology

```
 spi-client                          spi-server
 c-eth                               s-eth
 192.0.2.10/24                       203.0.113.10/24
 2001:db8:1::10/64                   2001:db8:2::10/64
     |                                   |
     | veth                              | veth
 fw-c |                             | fw-s
     +-------- [ spi-fw ] ----------+
              192.0.2.1/24 (fw-c)
              203.0.113.1/24 (fw-s)
              198.51.100.1/24 (fw-a)
              2001:db8:1::1 / 2001:db8:2::1 / 2001:db8:3::1
              ipv4.forward=1  ipv6.forward=1
                    |
 fw-a |            |
     +--- [ spi-attacker ]
         a-eth 198.51.100.10/24
                2001:db8:3::10/64
```

The `spi-fw` namespace is the only forwarder; the SPI firewall process
binds the NFQUEUE that `scripts/setup_iptables.sh` installs on its
`INPUT`/`FORWARD` paths.

## Clean host setup (Ubuntu 24.04, exactly what CI runs)

```bash
sudo apt-get update
sudo apt-get install -y git python3 python3-venv python3-pip \
  iproute2 nftables iptables ethtool hping3 tcpdump \
  build-essential pkg-config libnetfilter-queue-dev
git clone https://github.com/laithfarhat-cell/Stateful-Packet-Inspection-Firewall.git
cd Stateful-Packet-Inspection-Firewall
python3 -m venv .venv
.venv/bin/pip install -e ".[test,dev]"
.venv/bin/pip install "NetfilterQueue>=1.1"   # live NFQUEUE mode
```

Measured package versions for every run are in the `env_report.sh` output
(`lab/results/` committed copies; CI uploads the raw reports as artifacts):

| host            | iproute2   | iptables  | nftables            | python3  |
|-----------------|------------|-----------|---------------------|----------|
| local sandbox (Debian bookworm) | 6.1.0-3 | 1.8.9-2 | 1.0.6-2+deb12u2 | 3.11.2 |
| CI ubuntu-latest (24.04) | see `lab/results/` after first `live-lab` run | | | |

## Execution venues (why work is split)

| item | venue | reason |
|------|-------|--------|
| setup / teardown / env_report / topology proof | local sandbox **and** CI | works anywhere with root + iproute2 |
| B5 baseline + mirror legs (no NFQUEUE) | local sandbox **and** CI | no kernel queue needed |
| anything binding NFQUEUE (B1/B2/B3/B5-inline/B5-connmark/B6/B7) | CI `live-lab` runner | local sandbox kernel has no `xt_NFQUEUE`/`nfnetlink_queue` module and no `/lib/modules` + `modprobe` to load one (evidence: `lab/results/b_lab_env_report_local.txt`, iptables probe `Extension NFQUEUE revision 0 not supported, missing kernel module?`) |
| real-NIC offload abuse (B4) | `lab/vm_offload_test.sh` on an isolated host-only VM | needs a physical NIC + ethtool; sandbox has neither |

## Substitutions on hosts missing packages (recorded in every result)

* `hping3` missing → scapy raw sockets with ≥1 ms inter-packet gap and a
  hard 60 s deadline (same cap as `hping3 -i u1000` + `timeout 60`).
* `tcpdump` missing → scapy `sniff()` (same interface, same capture).
* `ethtool` missing → offload state `NOT VERIFIED` on that host; CI installs
  ethtool, the VM script drives a full test.

## Scripts

| script | purpose |
|--------|---------|
| `setup.sh` | idempotent topology build (`set -euo pipefail`, prints topology) |
| `teardown.sh` | removes everything; proves zero leftovers (`ip netns list`, `nft list ruleset`) |
| `env_report.sh` | environment fingerprint embedded at the top of every B result |
| `b1_throughput.py` | short throughput baseline (3 min in CI) |
| `b2_observability.py` | event-log + metrics + sink reachability under lab traffic |
| `b3_attacks.py` | SEC-1…SEC-5 adversarial suite from `spi-attacker` (PASS/FAIL per attack) |
| `b4_offload_inspect.sh` | ethtool -i/-k capture for offload analysis |
| `vm_offload_test.sh` | full B4 offload test for a real-NIC VM (human-run; sandbox CANNOT) |
| `b5_deploy_bench.py` | inline NFQUEUE vs nftables-mirror+SIEM vs connmark benchmark |
| `b6_soak.sh` | 30-minute mixed-traffic soak |
| `b7_recovery.sh` | kill / reload / restart recovery checks |
| `connmark_proto.py` | minimal connmark offload prototype (C uses measured numbers) |
| `results/` | committed run outputs (local + downloaded CI artifacts) |
