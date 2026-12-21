# Metrics

The web server serves Prometheus metrics about searches, queues and workers at `/metrics`. This page lists every metric and who can read it.

## Endpoint

`GET /metrics` on the web server returns the Prometheus text format. The values come from the database and are computed at most once every 5 seconds, whoever asks. The web server listens on port 5000; with `compose.yaml` it is published on `MQUERY_BIND:MQUERY_PORT` (see [Compose](compose.md)).

Access depends on two settings:

| `auth_enabled` (Config page) | `mquery.metrics_public` | Who can read `/metrics` |
| --- | --- | --- |
| off | any | Anyone who can reach the web server. |
| on | `false` | Requests with a bearer token of an admin. |
| on | `true` | Anyone who can reach the web server. |

A Prometheus server usually can't get a login token, so with authentication on set `MQUERY_METRICS_PUBLIC=true` on the `web` service and block `/metrics` at the reverse proxy for everyone else. See [Monitor](../guides/monitor.md#metrics).

```yaml
scrape_configs:
  - job_name: mquery
    static_configs:
      - targets: ["127.0.0.1:80"]  # MQUERY_BIND:MQUERY_PORT
```

## Metric list

All metrics are gauges. "Retained" means searches still stored in the database: deleting old searches lowers these values, so they can go down.

| Name | Labels | Meaning |
| --- | --- | --- |
| `mquery_retained_candidates` | `group` | Candidate files of the retained search attempts. |
| `mquery_retained_files_scanned` | `group` | Files scanned with YARA-X for the retained attempts. |
| `mquery_retained_bytes_scanned` | `group` | Bytes scanned for the retained attempts. |
| `mquery_retained_scan_cpu_seconds` | `group` | Scan CPU time of the retained attempts, in seconds. |
| `mquery_live_workers` | `group` | Worker processes of the daemons that are running now. |
| `mquery_retained_hunts_within_seconds` | `phase`, `le` | Retained searches that ended done, whose time is at most `le` seconds. `phase="total"` is the time from submission to finish, `phase="lookup"` the time spent in the index lookup. `le` is one of `0.1`, `1`, `5`, `30`, `60`, `300`, `1800`, `3600`, `21600` and `+Inf`. |
| `mquery_queue_depth` | `lane` | Queued and waiting steps of running searches, per lane: `interactive`, `batch` or `sweep`. |
| `mquery_webhook_posts` | `state` | Webhook POSTs in the outbox: `sent`, `pending` or `failed`. |

The `group` label is the agent group name. A shared sweep scans a file once for all its searches, and that file counts once. `mquery_retained_hunts_within_seconds` leaves out shared sweeps and livehunt jobs.

Example query, the share of searches finished within 30 seconds:

```text
mquery_retained_hunts_within_seconds{phase="total",le="30"}
  / ignoring(le) mquery_retained_hunts_within_seconds{phase="total",le="+Inf"}
```

## Related

- [Monitor](../guides/monitor.md)
- [Web, UI, and HTTP API](../internals/web-and-api.md)
- [Configuration](configuration.md)
