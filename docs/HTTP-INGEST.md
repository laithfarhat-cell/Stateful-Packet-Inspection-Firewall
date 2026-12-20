# Design note: HTTP ingest of events to Spectra

**Status: implemented** (G6) — `core/sink.py` + `sinks.http` schema + `--sink-http`;
covered by `tests/test_http_sink.py`. Deviations from the sketch below: the
token is rejected in `rules.yaml` (env `SPI_SPECTRA_TOKEN` only), and a
disabled sink also counts its refused batch as `http_dropped`.

Stretch goal — ship firewall events to an external observability store
("Spectra") over HTTP instead of (or in addition to) the local rotated JSONL.

## Goals

- No change to the hot path: `EventLog.write()` stays a buffered, rate-limited
  in-memory append; a background worker drains it.
- At-most-once delivery with bounded memory; the firewall must never block or
  crash because an analytics backend is down.
- Keep the local file as the system of record when `event_path` is set; the
  HTTP sink is a *fan-out*, not a replacement.

## Shape

```
EventLog buffer ──drain──> queue.Queue(maxsize=4096)
                              │
                              ▼
                     batching worker (500 events or 1 s)
                              │  POST /v1/ingest  (gzip, JSON array)
                              ▼
                     Spectra HTTP endpoint (bearer token from env)
```

- **Batching**: flush on size (500) or age (1 s); each batch is one JSON array
  of the existing ECS documents from `ecs_event()` — no new schema.
- **Backpressure**: on queue full, drop the *oldest* batch and increment
  `spi_eventlog_events{stream="http_dropped"}`; never block `write()`.
- **Retries**: exponential backoff (100 ms → 5 s, jitter), 3 attempts, then
  drop + counter. 4xx (except 429) is treated as permanent: log once, disable
  the sink until restart.
- **Auth**: `SPI_SPECTRA_URL` / `SPI_SPECTRA_TOKEN` env vars; token never
  written to events or logs.
- **TLS**: standard `urllib`/`http.client` with the system CA bundle; no
  custom crypto.

## Config sketch (rules.yaml or CLI)

```yaml
sinks:
  http:
    url: https://spectra.example/api/v1/ingest
    batch_events: 500
    batch_seconds: 1
    queue_size: 4096
    timeout_seconds: 2
```

CLI: `--sink-http URL` (env token). Absent → behavior identical to today.

## Failure semantics

| Condition | Behavior |
|-----------|----------|
| DNS/TCP failure | retry with backoff, then drop batch + counter |
| 429 / 503 | backoff, keep batch (bounded by queue) |
| 401/403/404 | disable sink, single `rules_reload_failed`-style event |
| queue full | drop oldest batch, count it |
| process exit | `EventLog.close()` flushes the local file; HTTP queue is best-effort |

## Non-goals

Exactly-once delivery, per-event HTTP requests, blocking the packet path.
