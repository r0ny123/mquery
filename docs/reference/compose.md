# Compose files

mquery ships a Docker Compose setup for one machine: `compose.yaml` for running it, `compose.dev.yaml` as an override for development, and `.env.example` with the variables you can set. This page describes what each file defines.

## Services

All mquery services run the same image, `mquery:${MQUERY_TAG:-local}`, built from `deploy/docker/Dockerfile`. Compose picks the command.

| Service | Command | Published port | Memory limit | Depends on |
| --- | --- | --- | --- | --- |
| `web` | `uvicorn mquery.app:app --host 0.0.0.0 --port 5000 --proxy-headers` (image default) | `${MQUERY_BIND:-127.0.0.1}:${MQUERY_PORT:-80}` to 5000 | `${WEB_MEMORY:-3g}` | `postgres` healthy, `volume-init` finished |
| `daemon` | `mquery-daemon --scale ${MQUERY_WORKERS:-4}` | none | `${DAEMON_MEMORY:-6g}` | as `web`, plus `web` healthy |
| `indexer` | `mquery-indexer run` | none | `${INDEXER_MEMORY:-4g}` | as `web`, plus `web` healthy |
| `postgres` | `postgres -c shared_buffers=${PG_SHARED_BUFFERS:-1GB}` | none | `${POSTGRES_MEMORY:-3g}` | nothing |
| `volume-init` | `chown -R 10001:0 /var/lib/mquery/s2 /var/lib/mquery/library`, then exits | none | none | nothing |

The web server applies database migrations when it starts, which is why `daemon` and `indexer` wait for it to be healthy.

`postgres` uses the `postgres:17-trixie` image, pinned by digest, with database `mquery` and a 1 GB `/dev/shm` (`shm_size`), since the Docker default of 64 MB breaks parallel queries. `volume-init` runs as root with no network and hands the index and library directories to the user the services run as (uid 10001).

### Settings shared by web, daemon and indexer

| Setting | Value |
| --- | --- |
| `read_only` | `true`, with a tmpfs on `/tmp` |
| `cap_drop` | `ALL` |
| `security_opt` | `no-new-privileges:true` |
| `init` | `true` |
| `restart` | `unless-stopped` (also on `postgres`) |
| `logging` | the `local` driver, which rotates logs (also on `postgres` and `volume-init`) |
| `secrets` | `postgres_password` |
| `DATABASE_URL` | `postgresql://postgres@postgres:5432/mquery` |
| `DATABASE_PASSWORD_FILE` | `/run/secrets/postgres_password` |
| `MQUERY_PLUGINS` | `${MQUERY_PLUGINS:-}` |
| `CANARY_ENABLED` | `${CANARY_ENABLED:-false}` |
| `LIBRARY_CACHE_DIR` | `/var/lib/mquery/library` |

To set other mquery settings, add their environment variables (see [Configuration](configuration.md)) to these services, for example in a `compose.override.yaml`.

`daemon` has a `stop_grace_period` of 30 seconds, so workers can hand back the step they hold on `SIGTERM`.

## Volumes

All storage is bind mounts of host directories.

| Host directory | Container path | web | daemon | indexer | postgres | volume-init |
| --- | --- | --- | --- | --- | --- | --- |
| `${SAMPLES_DIR:-./samples}` | `/mnt/samples` | read-only | read-only | read-only | | |
| `${URSADB_DIR:-${S2_DIR:-./s2}}` | `/var/lib/mquery/s2` | read-only | read-only | read-write | | read-write |
| `${LIBRARY_DIR:-./library}` | `/var/lib/mquery/library` | | read-write | | | read-write |
| `${POSTGRES_DIR:-./postgres}` | `/var/lib/postgresql/data` | | | | read-write | |

Since the samples are mounted read-only, `mquery-indexer add --store` and `mquery-indexer place` need a separate writable mount. See [Add and index samples](../guides/add-samples.md#keep-samples-compressed).

## Secrets

| Secret | Source | Used by |
| --- | --- | --- |
| `postgres_password` | `${POSTGRES_PASSWORD_FILE:-./secrets/postgres_password}` | `postgres` (`POSTGRES_PASSWORD_FILE`), and the mquery services through `database.password_file` |

The services read the file as uid 10001, so it must be readable by that user (see [Install](../get-started/install.md)).

## Health checks

| Service | Check | Interval | Timeout | Start period | Retries |
| --- | --- | --- | --- | --- | --- |
| `web` | HTTP GET `http://127.0.0.1:5000/api/health`, which answers 200 while the database answers and no index segment failed its scrub, and 503 otherwise | 10s | 5s | 60s | 3 |
| `postgres` | `pg_isready -h 127.0.0.1 -U postgres -d mquery` | 5s | 5s | none | 10 |

## Variables

Copy `.env.example` to `.env` and edit it. Every variable has a default in `compose.yaml`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `POSTGRES_PASSWORD_FILE` | `./secrets/postgres_password` | File with the Postgres password. Postgres only reads it when its data directory is first created; for an existing database, put the current password in the file. |
| `SAMPLES_DIR` | `./samples` | Host directory with the samples. |
| `URSADB_DIR` | `./s2` | Host directory for the index. Put it on your fastest disk. The old name `S2_DIR` is read when `URSADB_DIR` is not set. The default stays `./s2`, so an existing index keeps its place. |
| `POSTGRES_DIR` | `./postgres` | Host directory for the Postgres data. Put it on your fastest disk. |
| `LIBRARY_DIR` | `./library` | Host directory the rule library fetches git sources into. |
| `MQUERY_BIND` | `127.0.0.1` | Address the web UI is published on. Keep `127.0.0.1` until authentication is on. |
| `MQUERY_PORT` | `80` | Port the web UI is published on. |
| `MQUERY_WORKERS` | `4` | `--scale` of the daemon: scan processes. About one per core left after Postgres and the web server. |
| `MQUERY_PLUGINS` | empty | Plugins, comma-separated `module:Class` (see `mquery.plugins` in [Configuration](configuration.md)). |
| `WEB_MEMORY` | `3g` | Memory limit of `web`. |
| `DAEMON_MEMORY` | `6g` | Memory limit of `daemon`. |
| `INDEXER_MEMORY` | `4g` | Memory limit of `indexer`. |
| `POSTGRES_MEMORY` | `3g` | Memory limit of `postgres`. |
| `PG_SHARED_BUFFERS` | `1GB` | Postgres `shared_buffers`. |
| `MQUERY_TAG` | `local` | Tag of the `mquery` image. Not in `.env.example`. |

The memory limits are ceilings, not reservations. The defaults suit a 16 GB machine. On 64 GB, roughly double `DAEMON_MEMORY` and `POSTGRES_MEMORY` and set `PG_SHARED_BUFFERS=4GB`.

## Development override

`compose.dev.yaml` runs the services from the source tree, with reloading:

```sh
docker compose -f compose.yaml -f compose.dev.yaml up --build --watch
```

The UI with hot reload is on `http://localhost:3000` and the API on `http://localhost:5000`.

| Service | Change |
| --- | --- |
| `web`, `daemon`, `indexer` | Image `mquery:dev`, built from the `deps` stage. Run as root, not read-only, with default capabilities. The repository is mounted at `/usr/src/app` and installed into the image's virtualenv when the container starts. |
| `web` | `uvicorn mquery.app:app --host 0.0.0.0 --port 5000 --reload --reload-dir src`, published only on `127.0.0.1:5000`. |
| `daemon` | `mquery-daemon --scale 2`. Restarts when files under `./src` change, except `mqueryfront/`, `tests/` and `e2etests/`. |
| `indexer` | `mquery-indexer run`. |
| `volume-init` | Image `mquery:dev`. |
| `frontend` | New. The React dev server from the `frontend` stage, on `127.0.0.1:3000`, with `./src/mqueryfront/src` mounted and `API_URL=http://web:5000/`. |
| `keycloak` | New, only with `--profile auth`. Keycloak `26.8.2` in `start-dev` mode on `127.0.0.1:8080`, admin user `admin`, password `admin`. |

To start Keycloak too:

```sh
docker compose -f compose.yaml -f compose.dev.yaml --profile auth up --build --watch
```

Backups: see [Back up and restore](../guides/backup-and-restore.md).

## Related

- [Deploy for production](../guides/deploy.md)
- [Configuration](configuration.md)
- [Back up and restore](../guides/backup-and-restore.md)
