# Security

## Threat model and trust boundaries

**Protected assets.** (1) Packet-path correctness — no packet is allowed that
the policy denies, and no malformed/hostile packet crashes or stalls the
firewall; (2) availability of the host's connectivity (the queue-bypass and
fail-open/fail-closed choices decide what happens when the process dies);
(3) integrity and confidentiality of the event log (the audit trail of what
was dropped); (4) the credentials used to ship events to a collector.

**Trusted computing base.** The operator and the host kernel (NFQUEUE,
iptables), `rules.yaml` and its directory (operator-controlled; validated
strictly at load and on every hot reload), environment variables of the
service account, local disk, and Python dependencies installed from pinned
metadata (audited by CI `pip-audit`).

**Untrusted inputs.** Every packet on the wire: source addresses are
spoofable where the network permits, TCP/UDP/ICMP headers are attacker-
controlled, and floods are expected. All parsing is defensive: malformed
packets become `MALFORMED_PACKET` drops, non-first fragments are explicitly
dropped (`FRAGMENT_UNSUPPORTED`), and limits (`max_flows`, half-open caps,
rate buckets, scan detector) bound resource exhaustion.

*Insertion and desynchronization attacks (SEC-1/SEC-2, Ptacek & Newsham
1998).* An attacker who can observe or guess a flow's 5-tuple and sequence
numbers can inject forged segments. Two classes matter: (a) a forged segment
with a deliberately bad checksum that the real host discards but a naive
firewall accepts -- letting the firewall's state advance (or tear down) while
the endpoints never see the packet, desynchronizing the two; (b) an in-window
RST/SYN whose sequence is close to, but not exactly, the expected one.
Mitigations, in order on the packet path: wire checksums (IPv4 header, TCP,
UDP, ICMP/ICMPv6 with pseudo-headers) are validated on the raw bytes before
*any* side effect -- conntrack lookup/create/delete, FSM transition, window
update, scan-detection recording, or rate-limit token consumption -- and
failures drop with `BAD_CHECKSUM` (config `checksum_validation`, default
`strict`); non-exact in-window RSTs and SYNs never mutate state under the
default `rst_policy: rfc5961` (RFC 5961 §3.2/§4 -- pass through for the
host's challenge-ACK, or drop with `RST_NOT_EXACT` under `strict`).
`checksum_validation: off` and `rst_policy: permissive` remove these
protections and must be treated as debug-only.

The HTTP collector is
*untrusted for delivery guarantees*: it is reached over TLS with a bearer
token (`SPI_SPECTRA_TOKEN`, env only), but delivery is at-most-once and the
local JSONL file remains the system of record.

**Privilege boundary.** Live mode needs root (or `CAP_NET_ADMIN`) only to
bind the NFQUEUE and install iptables rules. Immediately after `queue.bind`
the process drops to `--drop-privileges USER` (default `nobody`); the packet
path then runs unprivileged with only the already-open queue fd. Containers
run with `cap_drop: ALL` + `NET_ADMIN`/`NET_RAW`, `no-new-privileges`, a
read-only rootfs, and tmpfs `/tmp`.

**Observability exposure (SEC-3).** `/metrics` used to bind `0.0.0.0` with
no authentication, letting anyone who could reach the port read firewall
telemetry (topology, drop reasons, rule hit counts). It now binds
`127.0.0.1` by default; a non-loopback bind refuses to start unless
`SPI_METRICS_TOKEN` is set (bearer auth via `hmac.compare_digest`, empty
`401`s) or the operator explicitly passes `--insecure-metrics` (prominent
startup + hourly warning). Optional TLS >= 1.2 (`--metrics-tls-cert/key`),
GET-only handling, a 5 s socket timeout, capped headers, no `Server`
version disclosure, and label hygiene (no raw IPs/ports in any metric
label) bound the blast radius. `/healthz` remains unauthenticated but
returns only the exact body `ok`.

**Credential transport (SEC-4).** The HTTP event sink used to send the
`SPI_SPECTRA_TOKEN` bearer token to whatever URL was configured, including
cleartext `http://`, and urllib silently followed 3xx redirects — both
expose the token to anyone on path (or to an attacker-controlled redirect
target). Now: with a token set, only `https://` (or a *resolved* loopback
address) is accepted unless `--sink-allow-insecure-http` is passed (logged
warning); userinfo URLs are rejected; TLS verification is always on with
the default context (minimum TLS 1.2, optional `sinks.http.ca_file` for
private CAs) and cannot be disabled; redirects are never followed (3xx =
permanent error); and the token is absent from logs, exceptions,
`repr()`/`str()` of sink/config, metrics, and ECS events (redacting dict +
dedicated `__repr__`).

**Source routing and IPv6 extension headers (SEC-5).** Source-routed and
extension-header packets are a classic way to steer processing around a
naive inspector. The firewall now walks the IPv6 extension-header chain on
raw bytes before any state change: chains longer than 8 headers (or 512
bytes of extensions) drop `IPV6_EXT_CHAIN_TOO_LONG`, a Hop-by-Hop header
that is not first drops `IPV6_EXT_ORDER`, RH0 and Nimrod (type 1) always
drop (`IPV6_RH0`, `IPV6_ROUTING_HEADER` -- the schema refuses to allow
them), and types 2/3/4 are denied unless listed in
`ipv6_routing_header.allow_types` (default deny, RFC 5095 §4 posture).
IPv4 LSRR/SSRR/RR options drop `IPV4_SOURCE_ROUTE` unless
`ipv4_source_route: allow` is set. Permitted routing-header packets are
still checksum-validated (with the source-routing final-destination
pseudo-header) and classified by the **header** destination address --
routing-header processing itself is not emulated, so a host behind an
allowed RH cannot be impersonated through segment rewriting.

**Out of scope.** Application-layer (L7) inspection, peer authentication,
anti-spoofing beyond directional policy, exactly-once telemetry, clustered
HA, and OS/kernel-level attacks by a co-tenant with root.

## Hardening checklist

- [ ] Rehearse with `--audit` (dry-run) before enforcing; replay a real
      capture through `--pcap` first.
- [ ] Review `rules.yaml`: default-deny, explicit inbound allows, correct
      `internal_networks` (RFC1918 **and** ULA `fc00::/7` for dual-stack).
- [ ] Keep the guardrails: files >5 MB or >1000 rules are refused at load —
      do not weaken them.
- [ ] Run under `--drop-privileges` (default on): verify euid ≠ 0 after
      startup; make the events directory writable by that user if rotation
      is enabled (files are created mode 0600).
- [ ] Choose the crash policy deliberately: `--fail-closed` (default) drops
      on internal errors; `--fail-open` plus `--queue-bypass` favors
      availability over enforcement — document the choice.
- [ ] Use `scripts/setup_iptables.sh` with its auto-rollback window; confirm
      recovery access before the window closes.
- [ ] Container: keep `security_opt: [no-new-privileges]`, `cap_drop: ALL`
      with only `NET_ADMIN`/`NET_RAW`, `read_only: true` + tmpfs `/tmp`, and
      the healthcheck; do not run with `--privileged`.
- [ ] Put the token only in `SPI_SPECTRA_TOKEN` (the schema rejects a
      `token` key in `rules.yaml`); restrict who can read the service
      environment; rotate it like any credential.
- [ ] Bind/harden the metrics port (`--metrics-port`): it has no
      authentication — firewall it or keep it on a management interface.
- [ ] Keep dependencies current: CI fails on known-vulnerable installs
      (`pip-audit`) and publishes a CycloneDX SBOM artifact; apply updates
      through the same PR/CI path.
- [ ] Confirm clean shutdown: SIGTERM/SIGINT flush the event log, unbind the
      queue, and exit 0 — never `kill -9` in normal operation.

## Monitoring and alerting

Scrape `GET /metrics` (Prometheus text format) and alert on at least:

| Signal | Suggested alert |
|--------|-----------------|
| `spi_packets_total{verdict="DROP"}` rate | sudden step change → policy drift or scan/flood |
| `spi_eventlog_events{stream="http_dropped"}` | `> 0` for 5 min → collector down or sink backpressure |
| `spi_eventlog_events{stream="http_disabled"}` | `>= 1` → sink credential/URL broken (page immediately) |
| `spi_conntrack_early_drops` | `> 0` → table pressure: raise `max_flows` or investigate flood |
| `spi_conntrack_flows` vs `limits.max_flows` | `> 80%` of cap → capacity warning |
| `spi_rule_hits_total{rule="N"}` | unexpected hits → policy drift; missing hits → dead rule |
| `spi_inspect_duration_seconds` p99 | `> 1 ms` (reference bench p99 ≈ 245 µs) → CPU starvation, packets may queue |
| container healthcheck / process exit | firewall down → traffic depends on the queue-bypass choice |
| event-log size / rotation failures | disk filling, or events dir not writable by the dropped user |

Keep the event log (JSONL, 0600) on monitored disk; it is the system of
record when the HTTP sink is enabled.

## Known limitations

- No L7/payload inspection, no peer authentication; source addresses can be
  spoofed wherever the network allows it.
- HTTP sink delivery is **at-most-once**: batches drop after 3 backed-off
  attempts or a permanent 4xx (except 429, which is retried); the local
  file, not the collector, is authoritative.
- Non-first IPv6/IPv4 fragments are dropped (`FRAGMENT_UNSUPPORTED`), not
  reassembled; mid-stream TCP adoption requires `--tcp-loose` (default:
  drop).
- `limits` provide half-open caps, flow caps, and basic rate buckets — no
  SYN proxy, no distributed-flood coordination.
- Metrics endpoints are unauthenticated; single-process only (no HA pair).
- `pip-audit` covers Python dependencies only — OS packages and the kernel
  are outside its reach; the differential test vs Linux conntrack documents
  intentional behavioural differences.
- Replay and live modes share the inspection core, but link-layer decoding
  differences (SLL/SLL2, cooked captures) are only exercised where capture
  files exist.

## Vulnerability reporting

Report suspected vulnerabilities **privately** via GitHub Security Advisories
on this repository (Security tab → *Report a vulnerability*) — do not open a
public issue or pull request for an unpatched flaw. Include reproduction
steps, affected version/commit, and impact. Expect an acknowledgement within
a few days and a coordinated fix before public disclosure. There is no bug
bounty program; valid reports are credited in the fix release notes.
