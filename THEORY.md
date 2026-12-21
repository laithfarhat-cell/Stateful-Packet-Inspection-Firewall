# SPI model and protocol notes

## Connection identity

A transport flow is identified by `(protocol, endpoint_a, endpoint_b)`, where an endpoint is `(IP address, port)` and the two endpoints are sorted lexicographically. Thus the canonical key for `A:a -> B:b` is identical to that for `B:b -> A:a`. The original initiator and responder are retained in each entry to recover direction. ICMP uses zero ports and stores echo identifier/sequence in the session. This key is not cryptographic; packet authenticity is supplied by network-layer controls, not conntrack.

## TCP state machine

The engine follows the connection lifecycle from RFC 9293 (which supersedes RFC 793). Each endpoint half of the connection carries its own RFC state machine (`flow.directions[*].state`), the way Linux nf_conntrack tracks each side: sending a FIN moves that half to `FIN_WAIT_1` (or `LAST_ACK` from `CLOSE_WAIT`), receiving a FIN moves the peer half to `CLOSE_WAIT`/`CLOSING`/`TIME_WAIT`, and an ACK of a sent FIN advances `FIN_WAIT_1 -> FIN_WAIT_2`, `CLOSING -> TIME_WAIT`, `LAST_ACK -> CLOSED`. The session summary state shown to the user follows the initiator's endpoint, becomes `CLOSED` only when both halves are closed, and prefers `TIME_WAIT` so the flow lingers after the peer has closed. The diagram shows the supported common transitions; retransmissions and simultaneous close are accepted only in the states explicitly handled by the implementation.

```
                         SYN                         SYN+ACK
   CLOSED -- outbound SYN --> SYN_SENT -- reverse SYN+ACK --> SYN_RECEIVED
                                                      |
                                                final ACK
                                                      v
                                                 ESTABLISHED
                                              /               \
                                local FIN /                   \ peer FIN
                                         v                     v
                                    FIN_WAIT_1              CLOSE_WAIT
                                       |  \                    | local FIN
                        ACK of FIN    |   \ peer FIN           v
                                       v    v                 LAST_ACK
                                  FIN_WAIT_2 CLOSING             |
                                       |       | ACK              | final ACK
                                  peer FIN     +-------> TIME_WAIT+--> CLOSED
                                       v
                                   TIME_WAIT
```

Illegal NULL, XMAS, SYN+FIN, and SYN+RST combinations are rejected before state processing. An unknown TCP tuple can be created only by an initial SYN without ACK/RST; this prevents ACK scans and midstream injection from manufacturing established state. A tracked packet receives the established fast path only after state and sequence validation. A validated RST closes and removes the entry. Idle expiration is state-specific; the implementation uses 30 s for handshake states, 3600 s for established, 60 s for closing states, 60 s for UDP and 15 s for ICMP echo pairs.

## Serial sequence arithmetic

TCP sequence numbers live in the ring `Z/(2^32)`. For a packet sequence `s`, expected value `e`, and receive window `w`, acceptance uses

```
((s - e) mod 2^32) <= w
```

with `0 <= w < 2^31`. The half-space restriction is essential: serial ordering is ambiguous for differences of at least `2^31`. Python integers do not overflow, so sequence additions are explicitly masked with `0xffffffff`. Window scaling is negotiated from the SYN/SYN-ACK `wscale` option (RFC 7323) and stored per direction; window bounds use the *receiver's* window shifted by its scale factor. Acceptance uses a symmetric `+/-window` test so retransmissions, capture reordering and delayed cumulative ACKs (which lag the tracked peer sequence) are accepted while both directions remain bounded by the advertised window. ACKs are checked against the opposite direction's tracked receive range. SYN and FIN each consume one sequence number; payload consumes its byte length. The implementation intentionally does not model SACK blocks, TCP timestamps, urgent-pointer semantics, IP fragment reassembly (non-first fragments are dropped explicitly as `FRAGMENT_UNSUPPORTED`), or every simultaneous-open corner case. With `tcp_loose` enabled, in-flight segments carrying ACK are adopted as `ESTABLISHED` without a handshake (`nf_conntrack_tcp_loose` semantics, off by default). ICMP errors quoting a tracked flow are accepted as `RELATED`, preserving path-MTU discovery. Consequently this is a transparent teaching/test engine and a foundation for hardening—not a substitute for kernel conntrack or a certified production firewall.

## Why state helps

A stateless ACL sees a packet header in isolation and may permit an ACK-looking probe or accept an unrelated reverse-direction packet under a broad port rule. SPI associates packets with a bidirectional tuple, permits only valid handshake progression, and tests sequence/ACK space before applying the established fast path. New flows still pass through ordered default-deny policy. This blocks common scan and midstream evasion patterns while correlating UDP replies and ICMP echo replies. It does not authenticate peers, inspect application payloads, or prevent spoofing where the network permits source-address forgery.

## Enforcement boundary

Offline replay and synthetic tests are deterministic and do not require privileges. Linux live mode requires root/CAP_NET_ADMIN, the `NFQUEUE` kernel feature, the Python NetfilterQueue binding, and explicit iptables rules. Once the queue is bound and the iptables rules are in place, the packet path only needs the already-open queue fd, so the process drops to an unprivileged account (`--drop-privileges`, default `nobody`) for the rest of its life — rule reloads, event logging, and metrics continue as that user (the events directory must be writable if rotation is enabled). SIGTERM/SIGINT are converted into a normal `SystemExit(0)` so cleanup runs — event log flushed, queue unbound, conntrack reaper stopped — instead of the default hard kill that would skip it. The queue callback blocks while parsing and inspecting; production deployments should size queues, define an explicit queue-bypass policy, monitor drops/latency, test IPv4 and IPv6 routes, and install fail-safe rules appropriate to the host. `scripts/setup_iptables.sh` creates a dedicated chain and has a matching teardown command; it is for disposable test hosts.

## Wire-structure checks

Before any state is read or written, each packet's byte-level structure is
validated on the raw bytes: IP header and transport checksums (with the
correct pseudo-header, including the source-routing final-destination
rule), the IPv6 extension-header chain (max 8 headers, Hop-by-Hop first,
RH0/Nimrod always denied, routing types 2/3/4 only via
`ipv6_routing_header.allow_types`), and IPv4 LSRR/SSRR/RR options
(`ipv4_source_route`, default drop). These checks are pure functions of
the packet, so a violation drops with a specific reason
(`BAD_CHECKSUM`, `IPV6_RH0`, `IPV6_ROUTING_HEADER`,
`IPV6_EXT_CHAIN_TOO_LONG`, `IPV6_EXT_ORDER`, `IPV4_SOURCE_ROUTE`) and
leaves conntrack, FSM, window, scan-detection, and rate-limit state
untouched. The firewall does not emulate routing-header processing: a
permitted RH packet is matched against rules using the destination
address in the IPv6 header, never a rewritten next-segment address.

## Admission control (limits)

Per-packet admission happens *before* policy evaluation and only for NEW flows:
per-source half-open cap → global half-open cap → per-source token bucket for
NEW → hard table cap. The table cap enforces `max_flows` by evicting the oldest
half-open flow first (SYN-flood victims are cheaper to re-establish than
established sessions); when nothing evictable exists the packet is dropped
`TABLE_FULL`. Half-open counters are maintained symmetrically across
create/mark_established/remove/reap so they are a function of table state, not
of event history — a property the hypothesis tests re-derive from scratch.

## Port-scan detection

Distinct destination ports per source are counted in a sliding time window
(deque of timestamps + per-port occurrence counts, so both insert and prune are
amortized O(1)). Crossing the threshold emits one `PORT_SCAN_SUSPECTED` per
window and — when `block_seconds > 0` — installs a *time-bounded* source block.
The block gates only NEW-connection attempts; established flows are exempt by
construction (the block check runs only on the flow-miss path), which keeps a
false positive from cutting live sessions.

## Crash policy vs process death

Two independent fail-open/fail-closed axes:

1. **In-process**: an unexpected exception during processing is converted to an
   `INTERNAL_ERROR` event and the verdict follows `--fail-open/--fail-closed`
   (default closed). Undecodable input is *not* a crash: it is always dropped
   `MALFORMED_PACKET`, because passing bytes the parser rejected would turn a
   malformed-packet attack into a bypass.
2. **Process death**: decided by the kernel — NFQUEUE without `--queue-bypass`
   drops while no listener exists; with bypass the kernel accepts. The
   `--apply --rollback-after` timer additionally restores iptables, so a dead
   firewall cannot leave the host permanently blackholed.

## Hot reload atomicity

Reloads validate the whole file (rules + `limits` + `scan_detection` +
networks) *before* touching state; any `RuleValidationError` aborts with the old
engine still installed. The swap itself happens under the table transaction
lock, so no packet observes a half-applied configuration; the conntrack table
is deliberately not rebuilt, which is why ESTABLISHED flows survive. Derived
state that is cheap to reconstruct (direction cache, scan detector, limits) is
re-derived; state that represents observed traffic (flows, counters) is not.
Sink configuration (`sinks.http`) is deliberately *not* part of the hot-swap:
the URL and worker thread are fixed at startup, so changing them requires a
restart (only the local file, rules, and limits reload live).

## HTTP event fan-out (at-most-once)

The HTTP sink trades delivery guarantees for availability: the packet path
performs one non-blocking `put_nowait` into a bounded queue and never waits on
a collector. If the queue is full the *oldest* queued event is dropped (memory
stays bounded, the freshest drops are kept, and the loss is counted). Batches
retry with capped exponential backoff and jitter, then give up and count the
loss — so a dead collector costs counters, not latency. Delivery is therefore
**at-most-once**: the rotated local JSONL, written by the same `EventLog`
before any network I/O, remains the system of record; the sink is an
observability convenience, not an audit trail. A permanent 4xx (except 429)
disables the sink until restart rather than retrying forever, which keeps a
misconfigured credential from generating unbounded error traffic.
