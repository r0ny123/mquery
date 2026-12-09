# mquery

mquery runs YARA rules over a large collection of files, such as a malware
repository, and lists the files that match. It keeps an n-gram index of the
collection, so a search only reads and scans the files that could match,
not every file.

![Writing a YARA rule in the mquery web UI, running it, and browsing the matches and recent jobs](img/interface.gif)

![mquery components: web UI and API, daemon workers, indexer, Postgres, the ursadb index and the sample storage](img/architecture.svg)

You write a rule in the web UI, or send it to the HTTP API (interactive
API docs are served at `/docs`). mquery compiles it
with [YARA-X](https://virustotal.github.io/yara-x/), turns its strings into
an index query, asks the index for candidate files, and scans only those
with YARA-X. Matches show up as they are found.

It is built to run well on one ordinary machine: a few cores, 16 to 64 GB
of memory, the index on an SSD and the samples on large disks.

## Quickstart

```sh
git clone https://github.com/r0ny123/mquery.git && cd mquery
install -d -m 700 secrets
openssl rand -hex 24 > secrets/postgres_password && chmod 644 secrets/postgres_password
cp .env.example .env            # set SAMPLES_DIR to your files
docker compose up -d --wait
docker compose exec indexer sh -c \
  'find /mnt/samples -type f -exec mquery-indexer add default {} +'
```

Then open <http://localhost>. [Install](getting-started/install.md) explains
each step.

## Where to go next

- [Install](getting-started/install.md) mquery with Docker Compose.
- [Index your files](getting-started/install.md#index-your-files) and run a first search.
- [Deploy for production](how-to/deploy.md): disks, memory, TLS and authentication.
- [Architecture](explanation/architecture.md): what each part does and how a search runs.

mquery is a fork of [CERT-Polska/mquery](https://github.com/CERT-Polska/mquery).
Its index, `ursadb`, lives in [r0ny123/ursadb](https://github.com/r0ny123/ursadb).
