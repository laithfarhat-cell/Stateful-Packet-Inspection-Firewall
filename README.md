# Stateful Packet Inspection Firewall

[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-pytest-green.svg)](tests/test_spi_firewall.py)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A Python user-space SPI firewall prototype with bidirectional five-tuple conntrack, a TCP connection FSM, modular sequence-window checks, ordered YAML policy, offline PCAP/synthetic replay, and optional Linux NFQUEUE integration. Read [THEORY.md](THEORY.md) for the model and implementation limits.

> **Operational note:** this code is an educational/reference implementation, not a certified firewall. The TCP model deliberately omits advanced options and fragment reassembly; use kernel conntrack or a mature firewall for production enforcement until independently reviewed and hardened.

## Install

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[test,dev]"
```

That single command installs the project plus everything the test suite and
linters need (pytest, hypothesis, ruff, mypy) -- it is exactly what CI runs, so
a fresh clone that can run `pytest -q` can also reproduce CI. Use
`pip install -e ".[test]"` for the test dependencies only, or
`pip install -r requirements.txt` for a plain runtime install (both also carry
`hypothesis`).

Live Linux mode additionally needs libnetfilter_queue development headers and Python build tools, then `pip install 'NetfilterQueue>=1.1'`. Offline replay runs on supported operating systems without root. Installing the project exposes the `spi-firewall` command.

## CLI

```text
python main.py [--mode replay|live|dashboard] [--pcap FILE]
               [--rules rules.yaml] [--queue N] [--events FILE]
               [--internal-net CIDR ...] [--queue-direction N=DIRECTION ...]
               [--dashboard] [--once]
```

* `--mode replay` with no PCAP executes a built-in TCP handshake/data/FIN, three half-open SYN samples, and anomaly showcase. The SYN burst illustrates conntrack allocation; this reference implementation does not claim SYN-flood rate limiting or SYN-proxy protection. `--pcap capture.pcap` replays packets in capture order and prints one verdict per packet. Ethernet, Linux SLL/SLL2 and raw-IPv4/IPv6 captures are decoded; non-IP packets (ARP etc.) are printed as `SKIP NON_IP` and counted in `replay_stats`, never as `MALFORMED_PACKET`.
* `--mode live` binds the configured NFQUEUE queue number and sends NFQUEUE accept/drop verdicts. Add host firewall rules only after reviewing the script and testing recovery access.
* `--drop-privileges [USER]` (live mode, default `nobody`): once the NFQUEUE is bound — the only step that needs root besides installing iptables rules — the process drops to USER for the rest of its run (`--drop-privileges ''` keeps root). SIGTERM/SIGINT shut down cleanly: the event log is flushed, the queue is unbound, and the process exits 0. The events directory must be writable by USER if event-log rotation is enabled.
* `--internal-net CIDR` (repeatable) overrides the `internal_networks` list from `rules.yaml`.
* `--tcp-loose` enables mid-stream pickup of in-flight TCP flows (see Policy below).
* `--queue-direction N=DIRECTION` (repeatable) pins the direction of packets arriving on live-mode queue `N`, e.g. `--queue-direction 0=INPUT --queue-direction 2=FORWARD` to match the chains used by `scripts/setup_iptables.sh`.
* `--mode dashboard` prints an updating Rich conntrack view; `--once` renders a snapshot. `--dashboard` can show a snapshot after replay.
* Dropped packets are appended as one JSON object per line to `firewall_events.json` (or `--events`). Reasons include `INVALID_FLAGS`, `OUT_OF_STATE`, `SEQ_OUT_OF_WINDOW`, `RST_NOT_EXACT`, `BAD_CHECKSUM`, `IPV6_RH0`, `IPV6_ROUTING_HEADER`, `IPV6_EXT_CHAIN_TOO_LONG`, `IPV6_EXT_ORDER`, `IPV4_SOURCE_ROUTE`, `POLICY_DEFAULT_DENY`, `FRAGMENT_UNSUPPORTED`, `MALFORMED_PACKET`, `HALF_OPEN_LIMIT`, `TABLE_FULL`, `RATE_LIMITED`, `SOURCE_BLOCKED`, `INTERNAL_ERROR`, and `LOG_RATE_LIMITED` (event-log summaries). ICMP drop events log `icmp_type`, `icmp_code` and `icmp_id` instead of null ports.

## Policy

Rules are evaluated in ascending numeric `priority`; the first complete match wins. Supported keys are `protocol`, `src`/`dst` CIDRs, `src_port`/`dst_port`, `state`, `direction`, and `interface`. `state` is `NEW`, `ESTABLISHED`, `INVALID` (or `RELATED`); actions are `ACCEPT` and `DROP`. A validated established session is fast-pathed, while new sessions require an explicit matching ACCEPT. The supplied sample policy permits inbound new TCP to SSH/HTTP(S) and outbound new traffic; change it to match your environment.

### Port matching (breaking change)

* A YAML **list is a SET of ports**: `dst_port: [80, 443]` matches only ports 80 and 443.
* Ranges must be written explicitly: `dst_port: "8000-8100"` or `dst_port: {from: 8000, to: 8100}`.
* Lists may mix all three forms: `dst_port: [22, "8000-8100", {from: 9000, to: 9100}]`.
* An integer matches exactly; `any` (or omitting the key) matches everything.

> **Migration note:** in releases before this change a two-element list was silently
> interpreted as an inclusive range, so `dst_port: [80, 443]` opened *every* port from
> 80 to 443. If you relied on that behaviour, rewrite the rule with an explicit range
> (`"80-443"`). Two-element lists where both values were meant as a set (e.g.
> `[22, 22]`) keep working unchanged.

### Direction and `internal_networks`

Packet direction is derived from the top-level `internal_networks` CIDR list:

| source → destination | direction |
|---|---|
| internal → external | `OUTBOUND` |
| external → internal | `INBOUND` |
| internal → internal | `INTERNAL` |
| external → external | `EXTERNAL` |

`--internal-net CIDR` (repeatable) overrides the list from `rules.yaml`. IPv6 works identically: CIDRs may be v4 or v6 (both can be listed, e.g. RFC1918 plus ULA `fc00::/7`, which the shipped `rules.yaml` includes), and every direction in the table above is derived the same way for v6 and mixed-family pairs. In live mode, `--queue-direction N=DIRECTION` pins the direction per NFQUEUE (e.g. `0=INPUT`, `1=OUTPUT`, `2=FORWARD`), which takes precedence over CIDR derivation. Synthetic dict packets may still set `direction` explicitly; when omitted it is derived the same way. With no networks configured the legacy `INBOUND` default applies.

### Mid-stream pickup (`tcp_loose`)

By default a flow that started before the firewall is rejected as `OUT_OF_STATE`.
Set `tcp_loose: true` in `rules.yaml` (or pass `--tcp-loose`) to adopt in-flight TCP
segments that carry the ACK flag as `ESTABLISHED`, like Linux
`nf_conntrack_tcp_loose=1`. This is convenient when starting the firewall on a busy
host, but it means an ACK probe can create state -- keep it off unless you need it.
Illegal flag combinations (NULL/XMAS), bare SYNs and RSTs are still rejected, and new
SYNs still go through normal policy.

### RELATED: ICMP errors

ICMP destination-unreachable / time-exceeded / parameter-problem messages (and
ICMPv6 equivalents including packet-too-big) whose quoted inner 5-tuple matches an
existing flow are accepted with `connection_state: RELATED` -- this is what keeps
path-MTU discovery working. ICMP errors that do not quote a tracked flow are
evaluated against policy as `NEW` and are usually denied by the default policy.
Rules may use `state: RELATED`.

### Fragments

Non-first IP fragments (no transport header) are dropped with the explicit reason
`FRAGMENT_UNSUPPORTED`, never silently as `MALFORMED_PACKET`. First fragments are
processed normally; this implementation does not reassemble, so fragmented flows are
partially tracked -- see "Known limitations".

### IPv6 extension headers and IPv4 source routing (`ipv6_routing_header`, `ipv4_source_route`)

Every packet's IPv6 extension-header chain (and IPv4 record/strict/loose
source-route options) is inspected on raw wire bytes **before** the
checksum gate and before any state change. Both checks are side-effect-free
static policy, so they run first on the packet path and yield their own
drop reasons instead of `BAD_CHECKSUM` when a packet violates both.

```yaml
ipv6_routing_header:
  allow_types: [2,3,4]    # default [] -- every routing header denied
ipv4_source_route: drop   # drop (default) | allow
```

* **Chain limits.** More than 8 extension headers, or more than 512 bytes
  of extension headers, drops with `IPV6_EXT_CHAIN_TOO_LONG`. A
  Hop-by-Hop header anywhere but first drops with `IPV6_EXT_ORDER`
  (RFC 8200 §3).
* **Routing headers.** Type 0 (RH0, RFC 5095) and type 1 (Nimrod) always
  drop with `IPV6_RH0` / `IPV6_ROUTING_HEADER` -- the schema refuses an
  `allow_types` entry for them. Types 2, 3, and 4 are denied by default
  (`IPV6_ROUTING_HEADER`) and only pass when listed in
  `ipv6_routing_header.allow_types` (any other type is refused at load).
  A permitted routing-header packet continues through the normal
  checksum gate and rule evaluation.
* **IPv4 source routing.** LSRR (131), SSRR (137), and RR (7) options
  drop with `IPV4_SOURCE_ROUTE` by default; `ipv4_source_route: allow`
  disables that drop (the checksum gate still validates them).
* **Address choice after a permitted routing header.** The firewall does
  **not** emulate routing-header processing: it never rewrites the
  destination to the next segment. Classification and matching always
  use the destination address carried in the IPv6 header.

**Migration note (SEC-5):** previously these packets were evaluated as if
no routing header or source-route option existed. The new defaults deny
them (`IPV6_RH0`, `IPV6_ROUTING_HEADER`, `IPV4_SOURCE_ROUTE`); set
`ipv6_routing_header.allow_types` / `ipv4_source_route: allow` explicitly
to keep old captures flowing.

### Checksum validation (`checksum_validation`) and RST policy (`rst_policy`)

Every packet's wire checksums (IPv4 header, TCP, UDP, ICMP/ICMPv6 with the
correct pseudo-header) are verified **before** any conntrack lookup, FSM
transition, window update, scan-detection counting, or rate-limit token is
touched. A failure drops the packet with reason `BAD_CHECKSUM`, changes no
state, increments `spi_checksum_failures_total{protocol=...}`, and is written
to the rate-limited event log (a checksum flood cannot fill the disk).

```yaml
checksum_validation: strict   # strict (default) | skip_local | off
rst_policy: rfc5961           # rfc5961 (default) | permissive | strict
```

* `strict` validates every packet. IPv4 UDP checksum `0` means "not computed"
  and is accepted (RFC 768); IPv6 UDP checksum `0` is invalid (RFC 8200 §8.1)
  and dropped.
* `skip_local` skips validation only for packets pinned to the **OUTPUT**
  queue (`--queue-direction N=OUTPUT`, matching the output-chain queue of
  `scripts/setup_iptables.sh`), because locally generated packets may carry
  the kernel's `CHECKSUM_PARTIAL` offload marker instead of a final checksum.
  All other hooks keep validating. (Offload behavior on a real NIC is
  NOT verified in this repository's sandbox -- see docs/BASELINE.md.)
* `off` disables the gate entirely and **re-opens the SEC-1 insertion
  attack** (a forged RST with a bad checksum tears down a real connection).
  Only for debugging.

`rst_policy` governs in-window-but-not-exact TCP segments (RFC 5961):

* `rfc5961` (default): an RST whose `seq` is inside the window but is not
  exactly the next expected sequence is passed through with **no state
  change** -- the receiving host challenge-ACKs it (§3.2), so a forged RST
  cannot desynchronize the firewall (reason `RST_NOT_EXACT` when dropped
  instead). An in-window non-exact SYN on an established flow likewise never
  re-baselines firewall state (§4).
* `permissive`: legacy behavior (pre-SEC-1) -- any in-window RST tears the
  flow down. Use only when replaying old captures that depend on it.
* `strict`: drop in-window non-exact RSTs with reason `RST_NOT_EXACT`.

**Migration note (SEC-1/SEC-2):** the defaults changed from "accept anything"
to `checksum_validation: strict` + `rst_policy: rfc5961`. Valid checksums and
exact-sequence RSTs behave exactly as before. If a legacy capture relies on
loose RST teardown, set `rst_policy: permissive`; if locally generated
traffic on your OUTPUT queue fails validation because of NIC checksum
offload, set `checksum_validation: skip_local` (or fix the offload
pass-through in `scripts/setup_iptables.sh`) rather than `off`.

### Port-scan detection (`scan_detection`)

New-connection attempts (TCP SYNs and UDP) are counted per source by distinct
destination ports inside a sliding window. When the threshold is crossed the
firewall emits a `PORT_SCAN_SUSPECTED` event (ECS `event.kind: alert`) and, if
`block_seconds` is set, blocks that source's *new* connections for the configured
duration with drop reason `SOURCE_BLOCKED` -- the block expires automatically and
never affects the source's established flows. `scan_detection: false` disables the
feature; defaults are a 10 s window, 20 distinct ports, alert-only (`block_seconds: 0`).

### SYN-flood protection (`limits`)

The top-level `limits` section controls admission of NEW connections:

* `max_flows` -- hard conntrack table size. When full, the oldest half-open
  (unfinished handshake) flow is evicted to admit the new SYN; if no half-open flow
  exists the packet is dropped with `TABLE_FULL`.
* `max_half_open_per_source` / `max_half_open_global` -- cap unfinished handshakes;
  excess SYNs are dropped with `HALF_OPEN_LIMIT`. Completing a handshake frees its slot.
* `limits.rate_limit.rate`/`burst` -- optional per-source token bucket for NEW
  connections (TCP SYNs, UDP/ICMP flows); excess is dropped with `RATE_LIMITED`.
  A value of `0` disables a limit; the shipped defaults are table size 65536,
  128 half-open per source, 4096 half-open globally, rate limiting off.

### Strict validation

The rules file is validated at load time. Unknown keys (top level or per rule), invalid
CIDRs, ports outside 0–65535, reversed ranges, bad `action`/`protocol`/`state`/
`direction` values and malformed YAML all abort startup with a `RuleValidationError`
that names the rule index (e.g. `rules[2].dst_port: invalid port 70000`). Invalid rules
are never silently ignored.

Resource guardrails apply before evaluation: a rules file larger than **5 MB**
or a policy with more than **1000 rules** is rejected with a `RuleValidationError`
that names the limit — the size check runs before the file is even read, so a
hostile oversized file costs one `stat()`. Event-log files are created with mode
**0600** on POSIX (existing files keep their permissions), so drop records are
readable only by the owner.

```yaml
default_policy: DROP
internal_networks:
  - 10.0.0.0/8
  - 192.168.0.0/16
rules:
  - priority: 10
    direction: INBOUND
    protocol: TCP
    dst: 192.0.2.0/24
    dst_port: [443, 443]
    state: NEW
    action: ACCEPT
```

### Audit mode (`--audit`)

Dry-run: every packet is evaluated and every would-drop is logged exactly as in
enforcement mode (flagged with `audit: true`), but the firewall always ACCEPTs —
including malformed packets (their would-reason is `MALFORMED_PACKET`). Would-dropped
flows are not installed. Useful to rehearse a policy against production traffic.

### Metrics (`--metrics-port`)

`--metrics-port 9090` serves Prometheus text format at `GET /metrics` (and
`GET /healthz`). **SEC-3 hardening:**

* **Default bind is `127.0.0.1`.** Override with `--metrics-host` or
  rules.yaml `metrics: {host: ..., port: ...}` (the schema rejects a
  `metrics.token` key -- secrets belong in the environment only).
* **A non-loopback bind requires a bearer token** from the
  `SPI_METRICS_TOKEN` environment variable; otherwise the server *refuses to
  start*. The explicit opt-out `--insecure-metrics` starts it anyway and
  logs a prominent warning at startup and hourly (do not use it on a
  reachable network). Whenever a token is configured it is required for
  `/metrics` (`Authorization: Bearer ...`, compared with
  `hmac.compare_digest`; failures get an empty `401`).
* `/healthz` stays unauthenticated with the exact body `ok` -- no metrics,
  versions, or configuration.
* Optional TLS: `--metrics-tls-cert` + `--metrics-tls-key` (PEM pair,
  minimum TLS 1.2).
* Handler hardening: GET only (other methods `405`), 5 s socket timeout,
  capped header sizes (`431`), request bodies ignored, no `Server` version
  header, quiet logging.
* No metric label contains raw IPs or ports (labels are verdict, reason,
  rule index, state, stream, protocol, and histogram buckets only).

Prometheus scrape example with bearer auth and TLS:

```yaml
scrape_configs:
  - job_name: spi-firewall
    scheme: https
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/spi_metrics_token
    tls_config:
      ca_file: /etc/prometheus/spi_metrics_ca.pem   # or the server cert
      server_name: firewall.example
    static_configs:
      - targets: ["firewall.example:9090"]
```

For the default loopback HTTP bind use `targets: ["127.0.0.1:9090"]` with no
`authorization`/`scheme` blocks.

**Migration note (SEC-3):** the default bind changed from `0.0.0.0` (open,
unauthenticated) to `127.0.0.1`. Local scrapers are unaffected. Remote
scraping now needs `SPI_METRICS_TOKEN` in the service environment plus an
explicit `--metrics-host` (or rules.yaml `metrics.host`) -- or the
discouraged `--insecure-metrics`. The container healthcheck keeps working
because it probes `127.0.0.1` from inside the container.

Families:

| Metric | Type | Labels |
|--------|------|--------|
| `spi_packets_total` | counter | `verdict`, `reason` |
| `spi_rule_hits_total` | counter | `rule` (rule index) |
| `spi_conntrack_flows` | gauge | `state` |
| `spi_conntrack_early_drops` | gauge | — |
| `spi_eventlog_events` | counter | `stream` (written/suppressed/http_sent/http_dropped/http_disabled) |
| `spi_checksum_failures_total` | counter | `protocol` (IPV4_HEADER/TCP/UDP/ICMP/ICMPV6) |
| `spi_inspect_duration_seconds` | histogram | buckets 0.1 ms … 1 s |

### HTTP event sink (`sinks.http`)

Events can additionally be shipped to an HTTP collector (see
`docs/HTTP-INGEST.md` for the design) while the local JSONL file stays the
system of record — the sink is a non-blocking fan-out behind `EventLog`:

```yaml
sinks:
  http:
    url: https://spectra.example/api/v1/ingest   # http(s) only
    batch_events: 500        # flush on size ...
    batch_seconds: 1         # ... or age
    queue_size: 4096         # bounded; full queue drops the oldest event
    timeout_seconds: 2
```

* **Off by default** — without `sinks.http.url`, `--sink-http URL`, or the
  `SPI_SPECTRA_URL` environment variable, behaviour is identical to a build
  without the sink.
* **Token from env only**: `SPI_SPECTRA_TOKEN` is sent as a bearer token and
  is never logged; the schema **rejects** a `token` key in `rules.yaml`.
* **SEC-4 — no cleartext credentials**: when a token is configured the sink
  URL must be `https://`. The only exception is **loopback**
  (`127.0.0.0/8`, `::1`, `localhost` — the host is *resolved* and checked,
  not string-matched). The explicit opt-out `--sink-allow-insecure-http`
  permits a remote `http://` collector and logs a warning; without a token,
  plain `http://` stays allowed. URLs containing userinfo
  (`https://user:pass@host`) are rejected outright.
* **TLS verification is always on** (Python's default context, minimum
  TLS 1.2) and can never be disabled; for a private-CA collector set
  `sinks.http.ca_file` to the CA bundle.
* **No redirect following**: a 3xx response is a permanent error
  (sink disabled, `stream="http_disabled"`) — following it would resend the
  Authorization header to wherever `Location` points.
* The token never appears in logs, exception messages, `repr()`/`str()` of
  the sink or the resolved config, metrics, or ECS events.
* **CLI**: `--sink-http URL` overrides `sinks.http.url` (tuning keys from
  `rules.yaml` are kept). URL precedence: CLI > `rules.yaml` > `SPI_SPECTRA_URL`.
* **Delivery** is at-most-once: batches (gzip JSON array of the existing ECS
  documents) retry with exponential backoff (100 ms → 5 s, jitter, 3 attempts)
  then drop + `spi_eventlog_events{stream="http_dropped"}`; HTTP 4xx except
  429 disables the sink until restart (`stream="http_disabled"`, one log line);
  429/5xx are retried. The packet path never blocks on the sink.

**Migration note (SEC-4):** a remote `http://` sink *with* a token now
refuses to start with a clear error. Either move the collector to
`https://`, or (lab/testing only) pass `--sink-allow-insecure-http`. Loopback
http sinks and token-less remote http sinks are unchanged.
* `EventLog.close()` flushes the local file first, then best-effort flushes
  the sink queue on shutdown.

### Hot reload

The rules file is watched by content hash (mtime granularity is not reliable) and
reloaded automatically on change; `kill -HUP <pid>` forces a reload immediately
(where SIGHUP exists, i.e. not on Windows). Validation happens **before** the swap:
an invalid file logs a `rules_reload_failed` event with the `RULES_INVALID` reason
and the old rules stay in force. Existing flows — including ESTABLISHED sessions —
survive a reload; CLI overrides (`--internal-net`, `--tcp-loose`) keep priority over
the new file. `--no-watch-rules` disables the background watcher (SIGHUP still works).

## Live NFQUEUE test (Linux only)

In a disposable VM/container with the required kernel support:

```bash
# Apply with a 120 s auto-rollback: iptables is restored automatically unless
# you confirm within the window — so a crashed/abandoned session cannot leave
# the host blackholed:
sudo QUEUE=0 scripts/setup_iptables.sh --apply --rollback-after 120
sudo python main.py --mode live --queue 0
# Within the window, once you are happy with the setup:
sudo scripts/setup_iptables.sh --confirm
# Or tear everything down (also cancels a pending rollback):
sudo scripts/setup_iptables.sh teardown
```

**Crash policy.** `--fail-closed` (default) drops a packet when processing
unexpectedly fails and logs an `INTERNAL_ERROR` event; `--fail-open` passes it
through instead (still logged). *Process death* is handled at the kernel level:
without `--queue-bypass` the NFQUEUE target drops packets while no process is
listening (fail-closed); with `QUEUE_BYPASS=1` for the script (or the
`--queue-bypass` CLI hint) the kernel ACCEPTs them instead (fail-open). The
auto-rollback timer then restores iptables after `--rollback-after` seconds
regardless.

The helper queues INPUT and FORWARD traffic through its dedicated chain. `DRYRUN=1`
makes the script print its iptables commands instead of executing them (the test
suite uses this, so no root is needed). A live firewall is only useful when the host's routing and rule placement are understood. Ensure console/SSH recovery before experimenting. Docker Compose requests `NET_ADMIN` and host networking; review the rules and run only in a controlled environment:

```bash
docker compose up --build
```

## Production deployment

Before enforcing on a real host, read **[SECURITY.md](SECURITY.md)**: threat
model and trust boundaries, the hardening checklist (privilege drop, crash
policy, compose capability limits, token handling), monitoring and alerting
thresholds for the metrics above, known limitations, and how to report
vulnerabilities privately.

## Tests

```bash
python -m pytest -q        # 123 tests, no kernel privileges needed
ruff check . && mypy core main.py
```

The suite covers: PCAP replay (clean subprocess for bug 1.1), direction
classification against the shipped `rules.yaml`, strict rule-schema validation,
TCP window scaling, per-direction FSM, `tcp_loose`, RELATED ICMP errors,
fragments, SYN-flood limits, event logging/rotation/rate limiting, port-scan
detection, audit mode, metrics, hot reload, crash policy, the iptables safety
wrapper (DRYRUN), plus **hypothesis property tests** (seq wraparound,
`canonical_key` symmetry, port-set matching, conntrack counter invariants) and
**fuzz tests** (`normalize()`/`inspect()` never raise; malformed input is a
logged DROP).

### Benchmark

```bash
python scripts/benchmark.py --packets 100000 --profile
```

Reference result (this container, CPython 3.11 + scapy 2.8): **7,297 packets/s**,
inspect latency mean 136 µs, p50 127 µs, p95 194 µs, **p99 245 µs**. The profile
shows the remaining hot path is scapy `haslayer`/`__getitem__` dissection.

### Differential vs Linux conntrack

```bash
scripts/differential_test.sh   # requires docker; exit 77 = skipped
```

Runs the same crafted scenarios against an iptables-conntrack baseline chain and
our NFQUEUE engine inside a privileged container. Intentional, documented
differences: midstream TCP adoption (conntrack accepts, we drop without
`tcp_loose`) and non-first fragments (conntrack reassembly wait vs our explicit
`FRAGMENT_UNSUPPORTED` drop). **Not verified on this development host (no
docker).**

### CI

`.github/workflows/ci.yml` runs pytest on Ubuntu/Windows/macOS, ruff + mypy on
Linux, and a container job that builds the image, runs the suite and a replay
inside it, then attempts an NFQUEUE live smoke under **dropped capabilities**
(`--cap-drop ALL` + `NET_ADMIN`/`NET_RAW`, `no-new-privileges` — no
`--privileged`): the kernel autoloads the NFQUEUE modules when the iptables
rule is inserted, and the smoke also asserts the G1 privilege drop and clean
SIGTERM shutdown. Two supply-chain jobs
round it out: `dependency-audit` runs `pip-audit` over the metadata-installed
environment and fails on known-vulnerable packages, and `sbom` generates a
CycloneDX SBOM (scapy/PyYAML/rich/hypothesis/pytest verified present) uploaded
as the `sbom-cyclonedx` artifact.

## Project map

* `core/conntrack.py` — synchronized bidirectional table and TTL reaper
* `core/tcp_fsm.py` — TCP transitions, flag checks, serial sequence arithmetic, datagram correlation
* `core/rule_engine.py` — ordered YAML policy evaluation
* `core/interceptor.py` — normalized packet engine, PCAP replay, optional NFQUEUE callback
* `cli/dashboard.py`, `main.py` — Rich view and CLI
* `rules.yaml`, `tests/`, `scripts/` — sample policy, tests, and controlled NFQUEUE helper
