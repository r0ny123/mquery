# Sample store

This page explains the optional sample store, where mquery keeps its own compressed copy of the files it searches. Files can also be indexed where they already are. Read it before you change `src/lib/samples.py` or `src/samplestore.py`.

!!! info "In short"
    - `mquery-indexer add --store DIR` appends each new file to a pack as one zstd level-3 frame with a checksum. A pack holds about 1 GiB.
    - Samples are appended in catalog id order, so a sweep or a sorted candidate list reads the disk in order.
    - `compact-store` rewrites packs that are at least 25% retired samples; `verify-store` checks every sample against its sha256.

## What it does and where it sits

The store is a directory of pack files. The indexer writes it; the daemon's workers and the sweep read from it. A stored sample's catalog path names its pack, offset and length, so the web service, daemon and indexer must all see the directory at the same path. How to add files is in [Add samples](../guides/add-samples.md).

## Before and now

![Two panels with the same layout. Before: the index returned file paths and a worker read the raw file wherever it lay. Now: the catalog holds the pack, offset and length of a sample, packs hold zstd frames in catalog id order, and the worker checks and decodes one frame](../img/sample-store-before-after.svg)

*Notice that the worker no longer depends on where a file lies: it reads a checked frame by offset.*

The old design had no store: mquery indexed and scanned files where they lay. An earlier version of the current design kept one `.zst` file per sample; such stores still read, and `migrate-store` moves them into packs.

| | Files where they are | Sample store |
| --- | --- | --- |
| Disk use | raw size | 33.5% smaller on Malpedia, 51.9% on SOREL |
| Extra scan CPU | none | 6.9 to 9.1% for decoding |
| Read order on disk | wherever the files lie | catalog id order |
| Integrity check | none | a checksum per frame, and `verify-store` |

Measured on 1,500 Malpedia and 1,000 SOREL files, with 0 differences in scan results between raw and stored samples; see [Performance](../concepts/performance.md#storage).

## How it works

1. `add --store` reads each source file, compresses it as one zstd level-3 frame with a checksum, and appends it to the current pack under a lock. A content the group already has stored under the same source is skipped.
2. Before each sample's frame the pack holds a zstd skippable frame with the sample's name: its sha256 and a tag made from the source path.
3. The catalog row records the path `<pack>/<offset>+<length>/<name>` and marks the file as stored. Whether a file is stored is decided by the row, never by its name, since a raw file can itself be a zstd archive.
4. A worker reads exactly that range and decodes it. YARA-X sees the decoded bytes, so `filesize` is the original size, and `ursadb build` indexes the decoded bytes too.
5. `retire` takes a sample out of every search. `compact-store` copies the live samples of packs that are at least 25% retired into new packs, updates the catalog rows and matches in the same commit, and then deletes the old packs.

```mermaid
flowchart LR
    A[add --store] --> P[(Pack, about 1 GiB)]
    A --> C[(Catalog row: pack, offset, length)]
    C --> W[Worker reads the range]
    P --> W
    W --> Y[YARA-X on the decoded bytes]
```

*Notice that the catalog row, not the pack, says where a sample is; that is why moving samples needs a quiet moment.*

## Why it is smaller and safer

Packs hold each sample as a zstd level 3 frame with a checksum, written in catalog id order. Compression saved 33.5% of disk on Malpedia and 51.9% on SOREL, for 6.9 to 9.1% more scan CPU to decode; stored and raw samples gave 0 differences in results. The frame checksum means a damaged sample is caught when it is read, and `verify-store` checks every one. See [Performance](../concepts/performance.md#storage).

## Configuration

The store directory is an argument of `add --store`, `migrate-store`, `compact-store` and `verify-store`, not a setting. `migrate-store` and `compact-store` also take `--data-dir`, the indexer's data directory, so they can wait for index builds in progress. See [Command line](../reference/cli.md).

## Design decisions and trade-offs

- **One frame per sample.** A scan decodes only the sample it needs, and a bad frame names one sample. One frame per pack would compress a little better and lose both.
- **Append-only packs.** Writes are sequential and reads in id order are sequential. Retired samples leave dead bytes until a compaction, and nothing is edited in place.
- **Moves need no searches running.** Moving a sample changes its catalog path, and a running search may still hold the old one. So `migrate-store` and `compact-store` refuse to start while a search runs, wait for index builds that read paths, and refuse a commit while a livehunt step holds a sample they move.

## Edge cases and failure modes

- A pack less than 25% retired is left alone, to avoid rewriting packs over and over.
- `verify-store` reports each sample that does not decode to the sha256 in its name or to its catalog size, each active sample whose pack is gone, and each pack no catalog row names. It exits with status 1 if it found any.
- `migrate-store` stopped part way carries on from its journal when run again.

## Related

- [Add samples](../guides/add-samples.md)
- [Scan workers](scan-workers.md)
- [Command line](../reference/cli.md)
- [Performance](../concepts/performance.md#storage)
