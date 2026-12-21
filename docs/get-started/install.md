# Install

This page sets up mquery on one machine with Docker Compose. You need
Docker Engine with the Compose plugin and about 10 GB of
free disk for the build.

## Get the code and set a database password

```sh
git clone https://github.com/r0ny123/mquery.git
cd mquery
install -d -m 700 secrets
openssl rand -hex 24 > secrets/postgres_password
chmod 644 secrets/postgres_password
cp .env.example .env
```

The password file must be readable by the container user (uid 10001),
which is why it is `644` inside a `700` directory.

## Point it at your files

Edit `.env`. The settings you most likely want to change:

| Variable | Default | Set it to |
|---|---|---|
| `SAMPLES_DIR` | `./samples` | The folder with the files you want to search. |
| `URSADB_DIR` | `./s2` | Where the index goes. Use your fastest disk. |
| `POSTGRES_DIR` | `./postgres` | Where the database goes. Also a fast disk. |
| `MQUERY_PORT` | `80` | The port the web UI listens on. |
| `MQUERY_WORKERS` | `4` | Scan processes. About one per spare core. |

The containers run as uid 10001 and read the samples read-only. Make sure
that user can read them, for example with `chmod -R a+rX /path/to/samples`.

Every variable is listed in the [compose reference](../reference/compose.md).

## Start it

```sh
docker compose up -d --wait
```

The first run builds the image, which takes a while (it compiles YARA-X and
the index tool). When the command returns, every service is healthy and the
web UI is at <http://localhost> (or the port you set).

The UI listens on `127.0.0.1` only. Keep it that way until you have turned
on [authentication](../guides/enable-auth.md): without it, everyone who can
reach the port is an admin.

## Index your files

Register the files with the indexer. It picks them up within seconds and
indexes them in the background:

```sh
docker compose exec indexer sh -c \
  'find /mnt/samples -type f -exec mquery-indexer add default {} +'
```

`/mnt/samples` is where `SAMPLES_DIR` is mounted inside the containers. The
log line `Published default generation 1` means the first batch is
searchable:

```sh
docker compose logs -f indexer
```

## Search

Open the web UI, paste a YARA rule and start the search. For example, this
rule finds UPX-packed Windows executables:

```yara
rule upx_packed {
  strings:
    $a = "UPX0"
    $b = "UPX1"
  condition:
    uint16(0) == 0x5A4D and $a and $b
}
```

![A YARA rule in the editor beside the matches of a finished hunt](../img/search-rule-results.png)

The [tutorial](first-search.md) walks through the first search in detail.

Every search is listed under **Recent jobs**:

![Recent jobs with rule names, authors, progress, match counts and durations](../img/recent-jobs.png)

A search that ends as **done** found exactly what scanning every file with
YARA-X would find. One that ends as **incomplete** could not scan some
files (a timeout, a read error): its matches are real, but there may be
more. [Architecture](../concepts/architecture.md) explains how a search
runs.

## Related

- [Run your first search](first-search.md)
- [Deploy for production](../guides/deploy.md)
- [Turn on authentication](../guides/enable-auth.md)
