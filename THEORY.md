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

Offline replay and synthetic tests are deterministic and do not require privileges. Linux live mode requires root/CAP_NET_ADMIN, the `NFQUEUE` kernel feature, the Python NetfilterQueue binding, and explicit iptables rules. The queue callback blocks while parsing and inspecting; production deployments should size queues, define an explicit queue-bypass policy, monitor drops/latency, test IPv4 and IPv6 routes, and install fail-safe rules appropriate to the host. `scripts/setup_iptables.sh` creates a dedicated chain and has a matching teardown command; it is for disposable test hosts.
