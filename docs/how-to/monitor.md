# Monitor

mquery exposes a health check, Prometheus metrics and container logs.

## Health

`GET /api/health` answers `200 ok` when the web service can reach
Postgres and every current index segment passed its last scrub. It needs
no login. It answers `503` when Postgres is unreachable or when a segment
failed its scrub, and adds a warning line when segments are overdue for a
scrub by more than twice `scrub_days`. Compose uses it as
the web service's health check, so `docker compose ps` shows the state:

```sh
curl -fsS http://127.0.0.1/api/health
docker compose ps
```

The daemon and indexer have no HTTP port. If a worker process dies, the
daemon exits and Docker restarts it. To see how often that happened:

```sh
docker inspect -f '{{.RestartCount}}' $(docker compose ps -q daemon)
```

The Status page (`/status`, for admins) shows the version, each worker group and the
current index generation with its file count:

![The Status page: mquery version, index backend, worker groups and the current index generation with 601 files](../img/status-page.png)

## Index scrubs

The indexer verifies every segment in full once every `scrub_days` (30 by
default), one segment at a time, in the background. A segment that fails
makes searches of its group fail and the health check answer `503`. To see
which segment failed and why:

```sh
docker compose exec indexer mquery-s2-indexer scrub --status
```

Then [roll the index back](add-samples.md#roll-back-the-index) to a
generation without that segment.

## Metrics

`GET /metrics` serves Prometheus metrics: candidate and scanned files and
bytes, scan CPU time, live workers per group, search latency buckets and
queue depth per lane. With authentication on, `/metrics` needs an admin
token, which Prometheus does not have. Make it public in a
`compose.override.yaml` next to `compose.yaml`:

```yaml
services:
  web:
    environment:
      MQUERY_METRICS_PUBLIC: "true"
```

`/metrics` is served on the same port as the UI, so block it at the
reverse proxy for everyone but Prometheus, for example with Caddy:

```text
mquery.example.org {
    @metrics {
        path /metrics
        not remote_ip 10.0.0.0/8
    }
    respond @metrics 403
    reverse_proxy 127.0.0.1:80
}
```

The [metrics reference](../reference/metrics.md) lists every series and a
scrape config.

Useful alerts:

| Alert when | Query |
|---|---|
| No workers | `sum(mquery_live_workers) == 0` |
| Searches pile up | `sum(mquery_queue_depth) > 100` |
| Slow searches | share of `mquery_retained_hunts_within_seconds{phase="total",le="30"}` below what you expect |

## Logs

```sh
docker compose logs -f web daemon indexer
```

Logs use Docker's `local` driver, which keeps five compressed 20 MB files
per container, so they never fill the disk.
