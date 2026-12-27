# mquery

mquery runs YARA rules over a large file collection, such as a malware
repository, and lists the files that match. An n-gram index narrows each
search down to the files that could match, and [YARA-X](https://virustotal.github.io/yara-x/)
scans only those. The result is the same as scanning every file.

![Writing a YARA rule in the mquery web UI, running it, and browsing the matches and recent jobs](docs/img/interface.gif)

![mquery components: web UI and API, daemon workers, indexer, Postgres, the ursadb index and the samples](docs/img/architecture.svg)

It is built to run on one ordinary machine: a few cores, 16 to 64 GB of
memory, the index on an SSD and the samples on large disks.

## Quickstart

You need Docker with the Compose plugin.

```sh
git clone https://github.com/r0ny123/mquery.git && cd mquery
install -d -m 700 secrets
openssl rand -hex 24 > secrets/postgres_password && chmod 644 secrets/postgres_password
cp .env.example .env            # set SAMPLES_DIR to your files
docker compose up -d --wait     # the first build takes a while
docker compose exec indexer mquery-indexer add default /mnt/samples
```

Open <http://localhost>, paste a rule and search. The UI listens on
`127.0.0.1` only until you [turn on authentication](docs/guides/enable-auth.md).

## Documentation

- [Install](docs/get-started/install.md)
- [Add and index samples](docs/guides/add-samples.md)
- [Operate the service](docs/guides/operate.md): deployment, backup, upgrade, monitoring and fast disks
- [Configuration](docs/reference/configuration.md), [compose](docs/reference/compose.md), [command line](docs/reference/cli.md), [metrics](docs/reference/metrics.md)
- [Architecture](docs/concepts/architecture.md)
- [Develop](docs/contributing/develop.md)

## Background

This is a fork of [CERT-Polska/mquery](https://github.com/CERT-Polska/mquery).
It replaces libyara with YARA-X and the original UrsaDB daemon with `ursadb`, a
new index from [r0ny123/ursadb](https://github.com/r0ny123/ursadb), and
uses Postgres as its only service besides mquery itself. An UrsaDB 1.x
index cannot be reused: register and index the samples again.
[Test 2.0 beside an older mquery](docs/guides/move-from-1x.md) shows how to do
that without touching a running 1.x. See
[RELEASES.md](RELEASES.md) for older history.

Licensed under the [GNU AGPL v3](LICENSE).
