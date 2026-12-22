# mquery

mquery runs YARA rules over a large collection of files, such as a malware
repository, and lists the files that match. It keeps an n-gram index of the
collection, so a search only reads and scans the files that could match,
not every file.

![mquery components: web UI and API, daemon workers, indexer, Postgres, the ursadb index and the sample storage](img/architecture.svg)

You write a rule in the web UI, or send it to the HTTP API (interactive
API docs are served at `/docs`). mquery compiles it with
[YARA-X](https://virustotal.github.io/yara-x/), turns its strings into an
index query, asks the index for candidate files, and scans only those with
YARA-X. Matches show up as they are found. One ordinary machine is enough:
a few cores, 16 to 64 GB of memory, the index on an SSD and the samples on
large disks.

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

Then open <http://localhost>. [Install](get-started/install.md)
explains each step.

<a id="where-to-go-next"></a>

## Where next

| If you want to... | Start here |
| --- | --- |
| Search a collection | [Run your first search](get-started/first-search.md), then [Search with rules](guides/search.md) and [Read results](guides/read-results.md) |
| Keep rules running as files arrive | [Live hunts](guides/livehunt.md) and [keep-live](internals/livehunt.md) |
| Add or maintain files | [Add samples](guides/add-samples.md) and [Operate a deployment](guides/operate.md) |
| Understand the design | [Architecture](concepts/architecture.md), [How a search runs](concepts/how-a-search-runs.md) and [What changed](concepts/what-changed.md) |
| Check the numbers | [Performance](concepts/performance.md) and the [glossary](concepts/glossary.md) |
| Work on mquery | [Develop](contributing/develop.md) and [Write docs](contributing/writing-docs.md) |
| Look up a key or endpoint | [Configuration](reference/configuration.md), [CLI](reference/cli.md), [API](reference/api.md) and [Metrics](reference/metrics.md) |

mquery is a fork of [CERT-Polska/mquery](https://github.com/CERT-Polska/mquery).
Its index, `ursadb`, lives in [r0ny123/ursadb](https://github.com/r0ny123/ursadb).

## Related

- [Architecture](concepts/architecture.md)
- [Install](get-started/install.md)
- [What changed](concepts/what-changed.md)
