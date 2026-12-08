# Add and index samples

Files become searchable in two steps: you register them in the catalog
with `mquery-s2-indexer add`, and the indexer service (`mquery-s2-indexer
run`) indexes everything new in the background. Commands on this page run
inside the `indexer` container; see the [CLI reference](../reference/cli.md)
for every flag.

```mermaid
flowchart TD
    F[files on disk] -->|mquery-s2-indexer add| C[(catalog in Postgres)]
    C -->|indexer run picks up new ids| B[build a segment]
    B --> P[publish generation N]
    P --> S[searchable]
    P -.->|4 or more small segments| M[merge into one]
    M -.-> P
```

## Register files where they are

```sh
docker compose exec indexer mquery-s2-indexer add default /mnt/samples/a.exe /mnt/samples/b.dll
```

`default` is the worker group. `add` takes files, not folders, so use
`find` for a whole tree:

```sh
docker compose exec indexer sh -c \
  'find /mnt/samples -type f -exec mquery-s2-indexer add default {} +'
```

Files are indexed in place. `add` skips a file it already registered if
its device, inode, size and times are unchanged, so running the same
`find` again only picks up new and changed files. `--force` registers
them all again. If you change a file without adding it again, searches
can miss the new content.

## Keep samples compressed

With `--store DIR`, `add` copies each file into a sample store as
`DIR/<sha256[:2]>/<sha256>-<tag>.zst`, compressed with zstd, and
registers the stored copy. Stored samples are written once and never
change, and adding the same file again does nothing.

The store must be writable by the indexer and mounted at the same path in
the `web`, `daemon` and `indexer` services, because the catalog records
the stored path. The default `compose.yaml` mounts only the read-only
samples folder, so add the store, and a folder for incoming files, in a
`compose.override.yaml`:

```yaml
x-store: &store
  volumes:
    - /srv/mquery-store:/mnt/store
services:
  web: *store
  daemon: *store
  indexer:
    volumes:
      - /srv/mquery-store:/mnt/store
      - /srv/incoming:/mnt/incoming:ro
```

Compose merges these mounts with the ones in `compose.yaml`. The store
folder must be writable by uid 10001. Then:

```sh
docker compose exec indexer sh -c \
  'mquery-s2-indexer add default --store /mnt/store /mnt/incoming/*.exe'
```

## Watch the indexer

```sh
docker compose logs -f indexer
```

The indexer builds a segment from each batch of new files (up to 10,000
files or 1024 MiB), merges small segments, and publishes each result as a
new index generation. `Published default generation N` means the files in
it are searchable. A running search keeps the generation it started with.

## Roll back the index

If a segment turns out to be damaged, make the previous generation current
again:

```sh
docker compose exec indexer mquery-s2-indexer rollback default
```

Use `--generation N` for an older one. The running indexer then indexes
the files added since that generation again and publishes a new
generation, so searches see every file again once it finishes. Old
generations are deleted automatically once they are not current, not
among the newest three (`--keep-generations`) and not used by a running
search.
