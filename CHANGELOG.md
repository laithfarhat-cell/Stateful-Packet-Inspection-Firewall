# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security

- **SEC-1 / SEC-2 — checksum validation and RFC 5961 RST policy.**
  Wire checksums (IPv4 header, TCP, UDP, ICMP, ICMPv6 incl. pseudo-headers)
  are now validated on raw bytes *before* any conntrack, FSM, window,
  scan-detection, or rate-limit side effect. Failures drop with the new
  reason `BAD_CHECKSUM`, leave all flow state untouched, increment
  `spi_checksum_failures_total{protocol}`, and go through the rate-limited
  event log. New config: `checksum_validation: strict | skip_local | off`
  (default `strict`; `skip_local` skips the OUTPUT queue where NIC
  `CHECKSUM_PARTIAL` offload applies; `off` re-opens the insertion attack —
  debug only). In-window-but-non-exact RSTs/SYNs no longer mutate state
  (RFC 5961 §3.2/§4): default `rst_policy: rfc5961` passes them through for
  the host's challenge-ACK, `strict` drops RSTs with `RST_NOT_EXACT`, and
  `permissive` keeps the legacy in-window teardown. Bad-checksum packets are
  not counted by port-scan detection, SYN-flood limits, or rate-limit token
  buckets. See README "Checksum validation and RST policy" and SECURITY.md
  for the threat model and migration notes.
