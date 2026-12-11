# Operate a deployment

This page collects the tasks for running mquery in production: deployment choices, authentication, monitoring, backups, upgrades, a fast disk for the index and a local benchmark. Each section covers one task and can be read on its own.

## Deploy

The [install](../getting-started/install.md) steps already give a safe setup. The web, daemon and indexer containers run as a non-root user with a read-only filesystem and no Linux capabilities, the database password is a file secret, and logs rotate. Only the one-shot `volume-init` container runs as root, to hand the index and library directories to that user.

![One machine: web, daemon, indexer and Postgres containers; the index and Postgres on a fast disk, the samples on large disks](../img/one-box.svg)

The arrows show the heavy traffic. The web service also reads the index and the samples, for planning and downloads, and the indexer reads each new sample once.

| Data | Variable | Disk | Size |
| --- | --- | --- | --- |
| Index | `URSADB_DIR` | Fastest you have (NVMe) | A fraction of the sample size, plus room to build the next segment |
| Postgres | `POSTGRES_DIR` | Fast (SSD) | Small; grows with the number of files and matches |
| Samples | `SAMPLES_DIR` | Large, slow disks are fine | Your collection |

Searches read the index at random and the samples once per candidate file, so the index and Postgres gain most from a fast disk. Keep `URSADB_DIR` on a local filesystem: the indexer locks it with `flock`, which NFS does not keep reliably. See [Performance](../concepts/performance.md).

`.env` sets a memory ceiling per container. They are limits, not reservations. These defaults fit a 16 GB machine:

| Variable | 16 GB machine | 64 GB machine |
| --- | --- | --- |
| `WEB_MEMORY` | `3g` | `3g` |
| `DAEMON_MEMORY` | `6g` | `12g` |
| `INDEXER_MEMORY` | `4g` | `4g` |
| `POSTGRES_MEMORY` | `3g` | `6g` |
| `PG_SHARED_BUFFERS` | `1GB` | `4GB` |

Set `MQUERY_WORKERS` to about one per core left after Postgres and the web server. Each worker holds one sample in memory at a time, so very large samples need a larger `DAEMON_MEMORY`.

The web service listens on `127.0.0.1:80` by default. To serve it to others, put a reverse proxy with TLS in front of it on the same machine and point it at that address, for example with Caddy:

```text
mquery.example.org {
    reverse_proxy 127.0.0.1:80
}
```

Turn on [authentication](#authentication) before anyone else can reach it. Without it every visitor is an admin who can change settings. Only set `MQUERY_BIND=0.0.0.0` if the port is not reachable from untrusted networks.

Compose builds the image as `mquery:local`. To keep several versions side by side, build and run with a tag:

```sh
MQUERY_TAG=2026-12-08 docker compose build
MQUERY_TAG=2026-12-08 docker compose up -d --wait
```

Set `MQUERY_TAG` in `.env` so every later command uses the same one. Going back to an older tag is how you roll back; see [Upgrade and rollback](#upgrade-and-rollback).

Checklist:

- [ ] `URSADB_DIR` and `POSTGRES_DIR` on fast local disks.
- [ ] Memory ceilings and `MQUERY_WORKERS` sized for the machine.
- [ ] Authentication on, `auth_default_roles` set (see [Authentication](#authentication)).
- [ ] TLS reverse proxy in front, `MQUERY_BIND` left at `127.0.0.1`.
- [ ] Prometheus scraping `/metrics` (see [Monitor](#monitor)).
- [ ] A scheduled [backup](#backup-and-restore), tested by restoring it once.

## Authentication

With authentication off, which is the default, every visitor has full admin rights. mquery does not manage users itself: it trusts signed tokens from an OpenID Connect server such as Keycloak, and reads the user's roles from them.

| Role | Can |
| --- | --- |
| `admin` | Everything, including the Config page and managing other users' searches. |
| `user` | Start searches, view and cancel them, download matched files. |
| `nobody` | Nothing. |

Roles come from the token's `resource_access.<client id>.roles` claim. mquery checks the token's RS256 signature, expiry and that its audience is `account`, which Keycloak sets by default. `auth_default_roles` adds roles to every signed-in user on top of those. If `auth_default_roles` is not set, signed-in users get only the roles in their token, and a user with none gets `403`. Versions before December 2026 gave every signed-in user `admin` in that case; if you relied on that, give your admins the `admin` client role in Keycloak before you upgrade.

```mermaid
sequenceDiagram
    actor U as Browser
    participant M as mquery
    participant K as Keycloak
    U->>M: open mquery
    M-->>U: redirect to openid_url
    U->>K: log in
    K-->>U: back to /auth with a code
    U->>K: exchange the code for a token
    K-->>U: signed token with the user's roles
    U->>M: API calls with "Authorization: Bearer token"
    M->>M: check signature, expiry, audience, roles
```

The browser talks to Keycloak directly, so users must be able to reach `openid_url`. mquery only checks the token's signature with the public key you give it; it never calls Keycloak itself.

These steps assume mquery at `http://localhost` and Keycloak at `http://localhost:8080`. For a quick test, the development override starts one:

```sh
docker compose -f compose.yaml -f compose.dev.yaml --profile auth up -d keycloak
```

The admin login is `admin` / `admin`.

1. In the Keycloak admin console, create a realm, for example `myrealm`.
2. Create a client `mquery` (OpenID Connect, public client). Set **Valid redirect URIs** to `http://localhost/*` and **Web origins** to `http://localhost`.
3. In the client, add the roles `admin` and `user`.
4. Create a user, set a password, and give them the `admin` role of the `mquery` client.
5. Copy the realm's RS256 public key from **Realm settings > Keys**.

On the Config page (`/config`), set these keys, in this order:

![The Config page, with the authentication keys and an edit button for each](../img/config-page.png)

| Key | Value |
| --- | --- |
| `openid_url` | `http://localhost:8080/realms/myrealm/protocol/openid-connect` |
| `openid_client_id` | `mquery` |
| `openid_secret` | The RS256 public key from step 5 (base64, without the PEM header). |
| `auth_default_roles` | `user` to let every signed-in user search, or leave it unset |
| `auth_enabled` | `true` (last, so you don't lock yourself out half way) |

Reload the page. You are sent to the Keycloak login, and come back signed in. If you lock yourself out, turn authentication off directly in the database:

```sh
docker compose exec postgres psql -U postgres -d mquery \
  -c "DELETE FROM configentry WHERE key = 'auth_enabled'"
```

## Monitor

mquery exposes a health check, Prometheus metrics and container logs.

### Health

`GET /api/health` answers `200 ok` when the web service can reach Postgres and every current index segment passed its last scrub. It needs no login. It answers `503` when Postgres is unreachable or when a segment failed its scrub, and adds a warning line when segments are overdue for a scrub by more than twice `scrub_days`. Compose uses it as the web service's health check, so `docker compose ps` shows the state:

```sh
curl -fsS http://127.0.0.1/api/health
docker compose ps
```

The daemon and indexer have no HTTP port. If a worker process dies, the daemon exits and Docker restarts it. To see how often that happened:

```sh
docker inspect -f '{{.RestartCount}}' $(docker compose ps -q daemon)
```

The Status page (`/status`, for admins) shows the version, each worker group and the current index generation with its file count:

![The Status page with the mquery version, index backend, worker groups and the current index generation](../img/status-workers.png)

### Corpus page

The Corpus page (`/corpus`, for admins) reads the same report as `GET /api/corpus`. For each group it shows its index generations, their health and size, the unindexed tail, retired files and the files added in the last 24 hours with a per-hour rate. The table at the bottom gives the bytes used by the index, fast copies, the sample store and Postgres, and the number of segments overdue for a scrub.

![The Corpus page with generations, health, ingest rates and disk use by group](../img/corpus-page.png)

The report is cached for 30 seconds. **Not indexed** counts the files the indexer left out of a generation when it built it: files it could not read, and files already retired. Searches scan the readable ones directly, without the index. **Unindexed tail** counts the files added since the current generation; searches also read them directly until the next generation includes them.

### Index scrubs

The indexer verifies every segment in full once every `scrub_days` (30 by default), one segment at a time, in the background. A segment that fails makes searches of its group fail and the health check answer `503`. To see which segment failed and why:

```sh
docker compose exec indexer mquery-indexer scrub --status
```

Then [roll the index back](add-samples.md#roll-back-the-index) to a generation without that segment.

### Metrics

`GET /metrics` serves Prometheus metrics: candidate and scanned files and bytes, scan CPU time, live workers per group, search latency, queue depth per lane and webhook POSTs in the outbox by state. All of them are gauges. `mquery_retained_hunts_within_seconds` is a gauge with `le` labels, not a histogram; each label gives the count of retained searches that finished within that many seconds. The [metrics reference](../reference/metrics.md) lists every series and a scrape config.

With authentication on, `/metrics` needs an admin token, which Prometheus does not have. Make it public in a `compose.override.yaml` next to `compose.yaml`:

```yaml
services:
  web:
    environment:
      MQUERY_METRICS_PUBLIC: "true"
```

`/metrics` is served on the same port as the UI, so block it at the reverse proxy for everyone but Prometheus, for example with Caddy:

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

Useful alerts:

| Alert when | Query |
| --- | --- |
| No workers | `sum(mquery_live_workers) == 0` |
| Searches pile up | `sum(mquery_queue_depth) > 100` |
| Slow searches | share of `mquery_retained_hunts_within_seconds{phase="total",le="30"}` below what you expect |
| Webhook POSTs piling up | `sum by (state) (mquery_webhook_posts)` with `state="pending"` growing |

### Logs

```sh
docker compose logs -f web daemon indexer
```

Logs use Docker's `local` driver, which keeps five compressed 20 MB files per container, so they never fill the disk.

## Backup and restore

`deploy/backup.sh` copies the two things mquery cannot recreate on its own: the Postgres database (searches, matches, settings, the catalog of indexed files) and the index. It does not copy the samples; back those up your own way. If you keep them in a sample store, back up the store together with the database: the catalog names each sample's place in its pack, and `migrate-store` and `compact-store` move samples, so run those between backups, not during one.

Run the backup from the repository root, where `compose.yaml` is:

```sh
deploy/backup.sh backup /mnt/backups/mquery-$(date +%F)
```

The script stops the indexer for the duration, so no generation is published or deleted while it copies. Searches keep running. It writes `mquery.dump` (a `pg_dump` custom-format archive) and an `s2/` copy of the index into a `.partial` folder and renames it only at the end, so a folder without `.partial` is always a complete backup. It refuses to write into a folder that already exists.

To run it every night, add a cron entry for the user that runs Docker:

```text
30 2 * * * cd /opt/mquery && deploy/backup.sh backup /mnt/backups/mquery-$(date +\%F)
```

Old backups are not deleted for you. Each one holds a full copy of the index, so remove old ones on a schedule too.

Restore only goes into a fresh install: a database that has never been started and an empty index directory. That way it can never overwrite a live system by mistake.

```sh
docker compose down
mv postgres postgres.old
mv s2 s2.old
deploy/backup.sh restore /mnt/backups/mquery-2026-12-08
```

Use the `POSTGRES_DIR` and `URSADB_DIR` paths from your `.env` in place of `postgres` and `s2`. The script starts Postgres, checks that the database and index are empty, restores both and starts every service. The backup does not include your settings: keep `.env`, `secrets/` and any `compose.override.yaml` with it, or in version control. Restore into the same mquery version the backup came from, then [upgrade](#upgrade-and-rollback) if needed.

## Upgrade and rollback

An upgrade is a new image plus database migrations. The web service runs the migrations when it starts, before it serves anything, and the daemon and indexer wait until it is healthy. If a migration fails, the web service logs the error and keeps restarting, `docker compose up --wait` fails, and the daemon and indexer do not start.

1. [Back up](#backup-and-restore). Migrations change the database, and the backup is how you go back.
2. Get the new code and build it under a new tag:

    ```sh
    git pull
    MQUERY_TAG=2026-12-08 docker compose build
    ```

3. Set `MQUERY_TAG=2026-12-08` in `.env` and restart:

    ```sh
    docker compose up -d --wait
    ```

4. Check that the services are healthy (`docker compose ps`) and run a search.

Some migrations rebuild an index on a large table, and writes to that table wait while it runs, so the web service takes longer to come up. The cost estimates added in December 2026 rebuild an index on the file catalog: about 1 second per 18 million catalog rows. Running searches are not lost: their steps are leased from Postgres, and a step whose worker stopped is picked up again by the new workers.

```mermaid
flowchart TD
    A[Upgrade went wrong] --> B{Did the new version<br/>add a migration?}
    B -->|no| C[Set MQUERY_TAG back<br/>docker compose up -d --wait]
    B -->|yes| D[Restore the pre-upgrade backup<br/>into a fresh install with the old tag]
```

If the new version has not run any migration (check the release notes), set `MQUERY_TAG` back to the old tag and run `docker compose up -d --wait`.

If it has, the old version may not understand the new database. Restore the backup taken before the upgrade into a fresh install with the old tag (see [Restore](#backup-and-restore)). Searches run after the upgrade are lost. A damaged index alone does not need a rollback of the whole install; see [Roll back the index](add-samples.md#roll-back-the-index).

## Fast disk

A large index is cheapest on hard disks, but a search on a cold cache spends most of its time waiting for the disk to seek. Most of those seeks land in the small parts of each segment (headers, gram tables, file list), not in the posting lists that hold the bulk of the data. mquery can keep a copy of those small parts on a fast disk (an NVMe) and read only the posting lists from the hard disk.

The copy takes about 0.15 GB per GB of indexed files, so a 1 TB NVMe covers an index of several TB of samples. On a simulated hard disk, 73 to 79% of a cold lookup's disk requests moved to the copy and cold lookups got 2.6 to 3.6 times faster. Those are estimates from a model, not numbers from real hardware. See the [ursadb performance page](https://r0ny123.github.io/ursadb/concepts/performance/).

```mermaid
flowchart TB
    search[Search] --> fast[("Fast copy on NVMe<br>headers, gram tables, file list")]
    search --> hdd[("Segment on hard disk<br>posting lists")]
```

Set `ursadb_fast_dir` (`MQUERY_URSADB_FAST_DIR`) to a directory on the fast disk, for the indexer, the workers and the web service. With Docker Compose, make the directory owned by the container user:

```sh
sudo install -d -o 10001 -g 0 /mnt/nvme/mquery-fast
```

Then mount it in all three services with a `compose.override.yaml` next to `compose.yaml`, which `docker compose` reads on its own:

```yaml
services:
  web:
    environment:
      MQUERY_URSADB_FAST_DIR: /var/lib/mquery/fast
    volumes:
      - /mnt/nvme/mquery-fast:/var/lib/mquery/fast:ro
  daemon:
    environment:
      MQUERY_URSADB_FAST_DIR: /var/lib/mquery/fast
    volumes:
      - /mnt/nvme/mquery-fast:/var/lib/mquery/fast:ro
  indexer:
    environment:
      MQUERY_URSADB_FAST_DIR: /var/lib/mquery/fast
    volumes:
      - /mnt/nvme/mquery-fast:/var/lib/mquery/fast
```

Use the same path inside every container. Only the indexer writes there. Apply it with `docker compose up -d`. The [Compose reference](../reference/compose.md) lists the mounts that come from `compose.yaml`.

From then on the indexer writes a fast copy of each segment it builds or compacts, under `<fast dir>/<group>/`, before it publishes the segment. Garbage collection deletes the copies of segments it removes. The copy is only ever an extra. A copy that fails to write is logged and the segment is read from the hard disk as before. A copy that is missing, out of date or unreadable is ignored. A scrub that finds a bad copy deletes it and leaves the segment healthy.

Segments built before you set the directory get no copy until they are compacted. To make copies now, run `ursadb fast-copy` on each one:

```sh
docker compose exec indexer sh -c '
  for s in /var/lib/mquery/s2/default/segments/*.s2seg; do
    ursadb fast-copy "$s" /var/lib/mquery/fast/default
  done'
```

Replace `default` with the group name if you use more than one group. A copy of a segment that is no longer live is removed by the next garbage collection. The fast copy holds nothing that is not in the segments, so it does not need a backup. After a restore, copy the segments again as above.

## Benchmark

Run one command to measure mquery on a public corpus slice and rule set. Every number it prints is from the machine it ran on and says nothing about another.

```sh
tools/bench/run.sh
```

Run it from the repository root, on Linux, with Docker, `git`, `openssl` and Python 3. It downloads 1,000 disarmed SOREL-20M samples and checks each against a sha256 list, fetches [signator-rules](https://github.com/malpedia/signator-rules) at a pinned commit, starts its own compose stack and indexes the samples, then runs the hunts and writes the results to `bench-results/<time>/`. The samples are never run and no key is needed. The stack uses `bench.env` from the results folder, not your `.env`, and stops when the run ends. The data stays in that folder: about 1.7 GB of samples and 3 GB of index and database for the default slice. Delete it when you are done.

`--count N` takes the first N of the 2,000 listed samples and `--out DIR` sets the results folder. Expect about 9 minutes for the default 1,000-sample slice on a 4-core cloud machine (8 min 39 s measured, after the corpus download and image build); the rule check (1,687 sequential compiles) is most of it.

It measures candidates per rule from the server's exact count, hunt time for 1, 30 and as many rules as fit in the 1 MiB the server accepts over five interleaved rounds, a rerun that shows files scanned and wall time with and without result reuse, and the canary audits run during those hunts. `canary_misses` counts audits that found a match the index had left out and must be 0. `canary_bound_max` reflects the draw size, not a measured rate.

`summary.md` has the machine, the inputs and the headline table, `summary.json` has the same numbers with per-round data and every audit, and `candidates_cdf.svg` and `hunt_latency.svg` are the charts. To check that two runs of the same inputs agree:

```sh
python3 tools/bench/bench.py compare run-a/summary.json run-b/summary.json
```

A headline agrees when the two values are within 10% or their ranges overlap; runs with different counts, rule sets, rounds or seeds are refused.

`--no-docker` skips the compose stack. Give the URL of the web service, the folder the samples are downloaded to, a sample store folder the daemon can read, the samples path as the indexer sees it and a command that runs `mquery-indexer`:

```sh
tools/bench/run.sh --no-docker --url http://127.0.0.1:5000 \
  --samples /srv/bench/samples --sample-prefix /srv/bench/samples \
  --store /srv/bench/store --indexer mquery-indexer
```

Start the daemon with `CANARY_ENABLED=true`, leave `lanes.enabled` off (the run stops if a rule is priced for the sweep lane), keep the `default` group free of other samples, and run nothing else on the machine while it measures.

## Related

- [Performance](../concepts/performance.md)
- [Compose files](../reference/compose.md)
- [Metrics](../reference/metrics.md)
- [Index client](../internals/index-client.md)
