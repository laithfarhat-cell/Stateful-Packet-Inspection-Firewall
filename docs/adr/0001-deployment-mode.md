# ADR 0001: Deployment mode for the SPI firewall (inline NFQUEUE vs nftables-mirror vs connmark offload)

- Status: Accepted
- Date: 2026-12-23
- Evidence: CI runs [51085500265](https://github.com/laithfarhat-cell/Stateful-Packet-Inspection-Firewall/actions/runs/51085500265) (12/12 green), [51078166474](https://github.com/laithfarhat-cell/Stateful-Packet-Inspection-Firewall/actions/runs/51078166474), [51283662298](https://github.com/laithfarhat-cell/Stateful-Packet-Inspection-Firewall/actions/runs/51283662298); artifacts `lab/results/ci-51085500265-09-b5-deployment.txt`, `lab/results/ci-51085500265-10-b6-soak.txt`, `lab/results/ci-51283671353-11-b7-failmode.txt`; prototype `lab/b5_connmark_fw.py` + `scripts/setup_iptables.sh --connmark`.

## Context

The product's default live mode queues every forwarded packet to userspace
(`iptables -j NFQUEUE` -> `core/interceptor.inspect()`), which gives full
per-packet stateful inspection (SEC-1 checksum, SEC-2 TCP window/RST,
SEC-5 extension-header policy) but caps throughput at the queue round-trip.
All numbers below were measured on the CI `live-lab` venue (Ubuntu VM,
virtual veth fabric, checksum offloads disabled per B4), offered load
10,000 pps x 8 s per leg (B5), delivered = receiver-side packet count.

## Options

### Option 1 — inline NFQUEUE (current default)

Every packet takes the NFQUEUE detour into the Python inspector.

- Measured delivered rate: **4,108 / 5,187 / 7,333 pps** on runs
  51078166474 / 51085500265 / 51283662298 (26.7-58.9 % loss at the
  10,000 pps offered load); B1 saturation legs agree (~4.1-7.2 kpps
  sustained).
- Full SEC-1..SEC-5 semantics on **every packet** (B3: 40/40 live
  adversarial cases; B2 observability on each drop).

### Option 2 — nftables mirror + out-of-band SIEM

A netdev-family nft rule `dup`s traffic to a passive observer; the
forwarding path stays in-kernel.

- Measured delivered rate: **10,000 pps, 0 % loss** (mirror leg, runs
  51085500265 / 51283662298); nft counter matched every packet
  (79,996-79,999) and the AF_PACKET observer saw exactly 2x (duplicates).
- The firewall does **not** drop anything: inspection is observational
  only — SEC-1/SEC-2/SEC-5 verdicts cannot be enforced on this path.

### Option 3 — connmark offload (first-packet validation + ct-mark bypass)

`scripts/setup_iptables.sh --connmark` installs a chain rule
`-m connmark --mark 0x53500001 -j ACCEPT` **before** `-j NFQUEUE`. The
mini-firewall (`lab/b5_connmark_fw.py`, real `core.interceptor`) receives
only the first packet of each flow; on ACCEPT it sets the packet mark
(`nfq_set_verdict2`), an nftables post-forward hook copies
`meta mark` -> `ct mark`, and every subsequent packet of that conntrack
flow is ACCEPTed in-kernel without queueing.

- Measured delivered rate: **9,912-10,000 pps, 0-0.9 % loss** (runs
  51078166474 / 51085500265 / 51283662298); mini-fw queued only the
  warm-up flow plus the first packets of the bench flow (506 of 79,999 =
  0.6 %), i.e. the bypass works.
- **Speedup over inline: 2.40x / 1.93x / 1.36x** on the three runs
  (inline capacity varies with runner CPU; the achievable ratio is
  bounded below ~1.14x because NFQUEUE itself costs ~12 % — SEC-1
  benchmark, docs/BASELINE.md).
- 30-minute soak through the inline product (B6, run 51283662298):
  3,599,999 packets, 0 `INTERNAL_ERROR`, RSS flat at 97 MB — stability
  evidence for both the inspector and the marking path.
- Fail-mode matrix (B7, run 51283671353): fw death without bypass =
  delivery 0 (fail-closed), restart = recovery, wrapper auto-rollback =
  recovery, `--queue-bypass` = documented fail-open — all PASS.

## Decision

1. **Keep inline NFQUEUE as the default deployment mode** — it is the
   only mode that enforces SEC-1..SEC-5 per packet, and its measured
   capacity (4.1-7.3 kpps on the lab venue) is documented in the README.
2. **Offer connmark offload (`--connmark`) for high-rate deployments**
   where per-flow inspection suffices: measured **1.36-2.40x** the inline
   rate and line-rate delivery at the 10 kpps offered load.
3. **Use nftables mirroring only for passive observation/SIEM feeds**;
   it never replaces enforcement.

## Consequences

- **SEC-1 (bad-checksum) and SEC-2 (TCP window / RST / out-of-state
  handling) become per-FLOW, not per-packet, in connmark mode**: the
  verdict that opens the bypass is the first packet of each conntrack
  flow; packets 2..N of a flow are accepted in-kernel by the ct-mark
  rule and are *not* re-inspected by `core/interceptor`. Corrupt
  checksums or forged segments injected mid-flow are therefore not
  dropped by the Python inspector on that flow. SEC-3 (metrics auth),
  SEC-4 (sink TLS) and the control plane are unaffected (they never
  traverse the queue).
- To keep conntrack itself strict in this mode the deployment **requires**
  `sysctl net.netfilter.nf_conntrack_tcp_be_liberal=0` (kernel rejects
  out-of-window TCP segments at conntrack level) and
  `sysctl net.netfilter.nf_conntrack_checksum=1` (kernel validates
  checksums for tracked packets). Both are deployment prerequisites
  stated here; they are NOT defaults on every distro.
- Mirror mode enforces nothing (Option 2) and must not be advertised as
  a security boundary.
- Throughput claims stay venue-bound: all numbers are from the CI
  virtual-device venue with B4 offload assertions; `lab/vm_offload_test.sh`
  is the script for real-NIC measurement (NOT VERIFIED on real hardware).

## Future phases (not implemented)

- Periodic re-inspection of established flows (re-queue a sampled
  packet per flow every N seconds) to shrink the per-flow exposure window.
- eBPF/XDP pre-filter for the first packet (see docs/EBPF-XDP.md).
- Hardware offload / multi-queue scaling beyond the single `--queue 0`
  used in the lab.
