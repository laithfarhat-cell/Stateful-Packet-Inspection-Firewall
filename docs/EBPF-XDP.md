# Design note: eBPF/XDP offload path

Stretch goal — where an eBPF/XDP implementation could take over, and what must
stay in user space.

## Why

The benchmark (README) shows the Python hot path is bound by scapy dissection
(~7k packets/s). Line-rate 10 GbE needs ~14.8 Mpps minimum; even a single core
of kernel eBPF handles an order of magnitude more.

## Split of responsibilities

```
XDP (driver ring)                 tc/eBPF (optional)              user space (this project)
─────────────────────────         ─────────────────────           ─────────────────────────
parse eth/ip/tcp/udp (direct      conntrack state machine         control plane: rules.yaml,
  packet access, no skb copy)       in BPF_MAP_TYPE_LRU_HASH)       hot reload, metrics,
LPM trie: internal_networks         keys: 5-tuple + direction       Prometheus, event log,
per-CPU token buckets (rate)        verdicts: PASS/DROP/QUEUE       scan detection, audit mode
fast verdict PASS/DROP              SYN cookies / half-open caps     NFQUEUE fallback path
QUEUE → only when state or
  policy needs Python
```

- **Maps**: `internal_nets` (LPM trie), `conntrack` (LRU hash of 5-tuple →
  state/seq/window, mirroring `core/tcp_fsm.py`), `rate_buckets` (per-CPU
  hash), `policy` (prio-ordered array of compiled rules — same strict schema
  compiled at load/reload time).
- **QUEUE decision** is rare: fragments, ICMP errors quoting flows, unknown
  protocols, packets whose state entry is missing but `tcp_loose` would adopt
  them, and anything the rule compiler could not express. Everything else is
  decided in the kernel; Python only *programs* the maps.
- **Reload**: the same `RuleWatcher` validation pipeline compiles YAML → flat
  map values and swaps a `BPF_MAP_TYPE_ARRAY` "generation" pointer; flows
  (ESTABLISHED entries) survive because the conntrack map is untouched.

## What cannot move to XDP

- TCP option parsing beyond wscale/mss (XDP sees only what it parses itself).
- `RELATED` ICMP error matching against quoted inner headers: doable but
  expensive in BPF (bounded inner parse); candidates for the QUEUE path.
- ECS event logging, audit mode, Prometheus histograms: stay in user space.

## Migration stages

1. **Today**: pure Python + NFQUEUE (correctness reference; differential test
   against conntrack is the contract).
2. **XDP pass/drop only**: LPM + rate limits + conntrack in maps; NFQUEUE for
   everything stateful Python already owns. Differential harness extended to
   compare XDP verdicts vs stage 1 on the same PCAPs.
3. **Full state machine in BPF**: Python becomes the control plane and the
   slow-path queue consumer.

Risks: verifier complexity for the FSM, map memory caps at high flow counts
(LRU eviction must match `max_flows` semantics), and keeping the strict
rule-schema validation as the single source of truth for both compilers.
