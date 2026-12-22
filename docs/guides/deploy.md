# Deploy for production

This page covers the choices for a production machine: disks, memory, a TLS proxy and image tags. The [install](../get-started/install.md) steps already give a safe setup. The web, daemon and indexer containers run as a non-root user with a read-only filesystem and no Linux capabilities, the database password is a file secret, and logs rotate. Only the one-shot `volume-init` container runs as root, to hand the index and library directories to that user.

![One machine: web, daemon, indexer and Postgres containers; the index and Postgres on a fast disk, the samples on large disks](../img/one-box.svg)

The arrows show the heavy traffic. The web service also reads the index and the samples, for planning and downloads, and the indexer reads each new sample once.

## Disks

| Data | Variable | Disk | Size |
| --- | --- | --- | --- |
| Index | `URSADB_DIR` | Fastest you have (NVMe) | A fraction of the sample size, plus room to build the next segment |
| Postgres | `POSTGRES_DIR` | Fast (SSD) | Small; grows with the number of files and matches |
| Samples | `SAMPLES_DIR` | Large, slow disks are fine | Your collection |

Searches read the index at random and the samples once per candidate file, so the index and Postgres gain most from a fast disk. Keep `URSADB_DIR` on a local filesystem: the indexer locks it with `flock`, which NFS does not keep reliably. See [Performance](../concepts/performance.md).

## Memory and cores

`.env` sets a memory ceiling per container. They are limits, not reservations. These defaults fit a 16 GB machine:

| Variable | 16 GB machine | 64 GB machine |
| --- | --- | --- |
| `WEB_MEMORY` | `3g` | `3g` |
| `DAEMON_MEMORY` | `6g` | `12g` |
| `INDEXER_MEMORY` | `4g` | `4g` |
| `POSTGRES_MEMORY` | `3g` | `6g` |
| `PG_SHARED_BUFFERS` | `1GB` | `4GB` |

Set `MQUERY_WORKERS` to about one per core left after Postgres and the web server. Each worker holds one sample in memory at a time, so very large samples need a larger `DAEMON_MEMORY`.

## Network and TLS

The web service listens on `127.0.0.1:80` by default. To serve it to others, put a reverse proxy with TLS in front of it on the same machine and point it at that address, for example with Caddy:

```text
mquery.example.org {
    reverse_proxy 127.0.0.1:80
}
```

[Turn on authentication](enable-auth.md) before anyone else can reach it. Without it every visitor is an admin who can change settings. Only set `MQUERY_BIND=0.0.0.0` if the port is not reachable from untrusted networks.

## Image versions

Compose builds the image as `mquery:local`. To keep several versions side by side, build and run with a tag:

```sh
MQUERY_TAG=2026-12-08 docker compose build
MQUERY_TAG=2026-12-08 docker compose up -d --wait
```

Set `MQUERY_TAG` in `.env` so every later command uses the same one. Going back to an older tag is how you roll back; see [Upgrade and roll back](upgrade.md).

## Checklist

1. `URSADB_DIR` and `POSTGRES_DIR` on fast local disks.
2. Memory ceilings and `MQUERY_WORKERS` sized for the machine.
3. Authentication on, `auth_default_roles` set (see [Turn on authentication](enable-auth.md)).
4. TLS reverse proxy in front, `MQUERY_BIND` left at `127.0.0.1`.
5. Prometheus scraping `/metrics` (see [Monitor](monitor.md)).
6. A scheduled [backup](backup-and-restore.md), tested by restoring it once.

## Related

- [Turn on authentication](enable-auth.md)
- [Compose files](../reference/compose.md)
- [Architecture](../concepts/architecture.md)
- [Scan workers](../internals/scan-workers.md)
