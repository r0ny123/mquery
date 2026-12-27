# Add and index samples

Files become searchable in two steps: you register them in the catalog with `mquery-indexer add`, and the indexer service (`mquery-indexer run`) indexes everything new in the background. Commands on this page run inside the `indexer` container; see the [CLI reference](../reference/cli.md) for every flag.

```mermaid
flowchart TB
    F[files on disk] -->|mquery-indexer add| C[(catalog in Postgres)]
    C -->|indexer run picks up new ids| B[build a segment]
    B --> P[publish generation N]
    P --> S[searchable]
    P -.->|32 of a size, or 4 when idle or small| M[merge into one]
    M -.-> P
```

*Notice that registering a file makes it searchable, scanned directly; publishing a generation that holds it lets the index narrow it.*

## Register files where they are

```sh
docker compose exec indexer mquery-indexer add default /mnt/samples/a.exe /mnt/samples/b.dll
```

`default` is the worker group. A folder stands for every file under it, at any depth. Symlinks in it are not followed:

```sh
docker compose exec indexer mquery-indexer add default /mnt/samples
```

Files are indexed in place. `add` skips a file it already registered if its device, inode, size and times are unchanged, so adding the same folder again only picks up new and changed files. `--force` registers them all again.

If you change a file in place, the running indexer notices on its own: it checks the stamps of up to 1000 registered files in each step, in a rolling pass, and indexes the changed ones again. Until the pass reaches a changed file, searches can miss its new content. Add it again to have it picked up at once.

A file that is not a readable regular file, or whose name holds a newline, carriage return, NUL or bytes that are not UTF-8, cannot be added. If you named it yourself, `add` prints the path and adds nothing. If it is in a folder, `add` adds the other files, prints the ones it left out and exits with status 1.

## Keep samples compressed

With `--store DIR`, `add` compresses each file with zstd and appends it to a pack file in `DIR` (`00000001.pack`, about 1 GiB each), and registers the stored copy. Samples go into the packs in the order they are added, which is the order searches read them in, so a search over a hard disk reads mostly in sequence. Stored samples are written once and never change, and adding the same file again does nothing.

The store must be writable by the indexer and mounted at the same path in the `web`, `daemon` and `indexer` services, because the catalog records the stored path. The default `compose.yaml` mounts only the read-only samples folder, so add the store, and a folder for incoming files, in a `compose.override.yaml`:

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

Compose merges these mounts with the ones in `compose.yaml`. The store folder must be writable by uid 10001. Then:

```sh
docker compose exec indexer sh -c \
  'mquery-indexer add default --store /mnt/store /mnt/incoming/*.exe'
```

Pack files are created with mode 0600, owned by uid 10001.

### Look after the store

- `migrate-store DIR` moves a store from an older mquery, which kept one `<sha256>-<tag>.zst` file per sample, into packs. If it is stopped, run it again and it carries on.
- `compact-store DIR` rewrites packs that hold mostly [retired](#remove-a-sample) samples, and deletes the old packs.
- `verify-store DIR` checks every packed sample against its name and the size the catalog has for it, and exits with status 1 on a failure.

`migrate-store` and `compact-store` wait for index builds in progress, so they need the indexer's data directory (`--data-dir`, by default the one `run` uses); with a wrong one they fail with `No index group`. They refuse to start while a search is running (livehunts can keep going), so stop the workers or let searches finish first. Run them between backups: they change the store layout that a [backup](backup-and-restore.md) expects.

```sh
docker compose exec indexer mquery-indexer verify-store /mnt/store
```

## Watch the indexer

```sh
docker compose logs -f indexer
```

The indexer builds a segment from each batch of new files (up to 100,000 files, and as many bytes as fit its memory, 1.5 GiB by default; see [`--batch-mib`](../reference/cli.md#run)), merges segments of a similar size 32 at a time (small ones 4 at a time), and publishes each result as a new index generation. Merges run at low priority, and files that arrive meanwhile are indexed without waiting for them. `Published default generation N` means the files in it are searchable. A running search keeps the generation it started with.

If the build cannot read a file, the indexer logs it, leaves it out of the segment and carries on with the rest of the batch. Such a file is still scanned on every search, so it cannot be missed, and if YARA-X cannot read it either, the search counts it as an errored file.

## Remove a sample

To stop searching a file, retire it by the path it was added under (or, for a stored sample, the path it was copied from):

```sh
docker compose exec indexer mquery-indexer retire /mnt/samples/a.exe
```

A retired file is no longer a candidate, swept or reused from an earlier search, in any group. Files that disappear from disk are never retired on their own: retire them by hand.

## Index chunks for closer matches

By default the index records which files hold each 4-byte gram. A chunked index also records which part of a file, a chunk of a few KiB, holds it, so a search can skip files whose grams are present but far apart. Both settings are off by default; turn on both:

- start the indexer with `--chunk-bytes 4096` (at least 1020), so that new segments are chunked, and
- set `translator_near = true` in the `yarax` section (or `YARAX_TRANSLATOR_NEAR=true`), so that searches ask for grams within 256 bytes of each other.

In our tests on held-out malware samples this cut the candidate bytes of the signator rules 4 to 5 times; other public rule sets gained 1.05 to 1.7 times (measured in a cloud container with an earlier index format, estimate; see [Performance](../concepts/performance.md#chunked-index); the index grows: 1.9 times on `/usr/bin` with the current format, see [ursadb Limits](https://r0ny123.github.io/ursadb/reference/limits/#costs-to-plan-for)). On a corpus of unpacked malware families it was about 2 times. It never dropped a file YARA-X matches. The indexer merges chunked segments with each other, like whole-file ones, as long as they were built with the same `--chunk-bytes`.

## Roll back the index

If a segment turns out to be damaged, make the previous generation current again:

```sh
docker compose exec indexer mquery-indexer rollback default
```

Use `--generation N` for an older one. The running indexer then indexes the files added since that generation again and publishes a new generation, so searches see every file again once it finishes. Old generations are deleted automatically once they are not current, not among the newest three (`--keep-generations`) and not used by a running search. While the index is healthy, the newest three also go a day after they are replaced, so roll back within a day of a change that turns out bad.

## Related

- [Sample store](../internals/sample-store.md)
- [Index client](../internals/index-client.md)
- [CLI reference](../reference/cli.md)
