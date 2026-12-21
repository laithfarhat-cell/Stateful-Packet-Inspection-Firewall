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
- **SEC-4 — bearer token transport.** With `SPI_SPECTRA_TOKEN` set, the
  HTTP sink now requires `https://` (only a *resolved* loopback address —
  `127.0.0.0/8`, `::1`, `localhost` — may stay `http://`); the explicit
  opt-out `--sink-allow-insecure-http` permits remote cleartext and logs a
  warning. Userinfo URLs (`user:pass@host`) are rejected. TLS verification
  is always on (default context, minimum TLS 1.2, optional
  `sinks.http.ca_file` for private CAs) and can never be disabled. Redirects
  are never followed — a 3xx is a permanent sink error so the Authorization
  header cannot leak to a `Location` target. The token never appears in
  logs, exceptions, `repr()`/`str()` of the sink or resolved config
  (redacting dict), metrics, or ECS events; `Content-Type: application/json`
  and the request timeout are asserted by tests.
- **SEC-3 — `/metrics` exposure.** The Prometheus endpoint now binds
  `127.0.0.1` by default (`--metrics-host`, rules.yaml `metrics.host/port`;
  the schema rejects `metrics.token`). A non-loopback bind without a bearer
  token (`SPI_METRICS_TOKEN`, env only) refuses to start unless
  `--insecure-metrics` is given, which logs a prominent warning at startup
  and hourly. When a token is set, `/metrics` requires
  `Authorization: Bearer ...` (`hmac.compare_digest`, empty `401` body);
  `/healthz` stays open with the exact body `ok`. Optional TLS >= 1.2 via
  `--metrics-tls-cert`/`--metrics-tls-key` (Prometheus `authorization` +
  `tls_config` scrape example in the README). Handler hardening: GET only
  (`405`), 5 s socket timeout, header-size cap (`431`), bodies ignored, no
  `Server` version header. No metric label contains raw IPs or ports.
