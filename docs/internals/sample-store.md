# Sample store

This page explains how mquery can keep a compressed copy of the files it
searches. The store is optional: files can also be indexed where they already
live. When it is used, samples sit in append-only packs that a scan reads in
catalog order.

> In short
> - `add --store` appends one checksummed zstd frame per sample to packs of about 1 GiB.
> - Packs are named in catalog-id order, so a search over a hard disk mostly reads in sequence.
> - Retire and compact reclaim space; both wait until no ordinary search is running.

## What it does and where it sits

A sample store is a directory of pack files owned by the indexer. The catalog
records the stored path, so the web service, workers and indexer must all mount
the same directory at the same path. In the
[architecture picture](../concepts/architecture.md) the store replaces the
read-only samples box as the source the workers read from. Postgres still holds
the catalog; the store holds only file bytes.

## Before and now

| Component | Before | Now |
| --- | --- | --- |
| File layout | One file per sample | Packs of about 1 GiB, named in catalog-id order |
| Compression | None in the product | One checksummed zstd level-3 frame per sample |
| Sample metadata | Path and size in a row | Skippable frame carrying name and source flag |
| Reclaiming space | Delete the file | Retire the catalog row, then compact or rewrite packs |
| Reads | Wherever the file lived | In catalog order inside a pack, with a fence during rewrites |

Legend: solid boxes are files the scan reads, hatched boxes are catalog rows,
and the dashed fence is the gate a rewrite waits on. The layout below is the
same on both sides: register, index, then scan.

| What changed | Why it matters | Evidence |
| --- | --- | --- |
| Packs instead of loose files | Sequential reads on a hard disk | Read path follows catalog-id order |
| Per-sample zstd frames | Less disk space, no decompression of other samples | 33.5% saved on Malpedia, 51.9% on SOREL |
| Checksummed frames | A corrupt sample is found by `verify-store` | Verification checks name and catalog size |
| Stringless records | Fewer bytes fetched from disk per scan | 59x fewer disk reads in the later cold-read benchmark |

## How it works

1. `mquery-indexer add GROUP --store DIR PATH...` compresses each new file and
   appends it to the current pack. A pack is closed at about 1 GiB and a new
   one starts.
2. Each sample is one zstd level-3 frame with a checksum. A skippable frame in
   front records the name it was added under and a source flag, so a stored
   copy can be told apart from a raw file.
3. The indexer records the stored path in the catalog and builds a segment from
   the new ids. Adding the same file again does nothing.
4. A worker leases a batch, looks up the stored path and reads the frame. It
   decompresses only that sample and scans the bytes with YARA-X.
5. `retire` excludes a sample in every group. `compact-store` rewrites packs
   whose dead bytes pass the threshold and deletes the old packs. `verify-store`
   checks every frame.

```mermaid
flowchart LR
    A[add --store] --> B[zstd frame plus skippable frame]
    B --> C[pack in catalog-id order]
    C --> D[catalog row with stored path]
    D --> E[index segment]
    E --> F[worker leases a batch]
    F --> G[read one frame and decode]
    G --> H[YARA-X verdict]
    I[retire] --> J{dead bytes over 25 percent?}
    J -->|yes| K[compact and fence rewrites]
    J -->|no| L[leave the pack]
```

## Why it is faster and safer

Compression is per sample, so decoding costs little compared with the scan and
a retired sample needs no work. Measured against the raw bytes, level-3 frames
with checksums saved 33.5% on Malpedia and 51.9% on SOREL, while decode used
8.0% and 6.7% of scan CPU. Method: pack size versus raw size and CPU profile of
the decode path; corpora: Malpedia and SOREL; box: the benchmark box with load
below 1.5. See [Performance](../concepts/performance.md).

A later change stored only what the scan needs, cutting bytes read from disk by
59x. That is the later measurement; an earlier harness showed 159x and should
not be used for disk reads. Method: cold-read benchmark counting bytes fetched
from disk; corpus: the same sample collection; box: the benchmark box. See
[Performance](../concepts/performance.md).

Safety comes from the checksum and the fence. `verify-store` exits with status
1 on the first frame that does not match its name and catalog size. A rewrite
waits for index builds in progress and refuses to start while an ordinary
search is running, so a pack cannot be replaced under a reader. Livehunts can
keep running.

## Configuration

| Setting | Default | When to change |
| --- | --- | --- |
| `SAMPLES_DIR` | none | Point processes at the directory holding raw samples when not using the store. |
| `mquery.scrub_days` | `30` | Days between full verifications of each index segment; lower it if segments live on unreliable disks. |
| `--data-dir` on `migrate-store` and `compact-store` | `/var/lib/mquery/s2` | Set it to the indexer's data directory so rewrites can wait for builds. |

The store directory itself is a command argument, not a setting, and must be
mounted at the same path in every service. The keys and flags are listed in
[Configuration](../reference/configuration.md) and
[Command line](../reference/cli.md).

## Design decisions and trade-offs

Appending packs avoids rewriting the whole store for each new sample and gives
sequential reads on spinning disks. The price is that retired samples leave
dead bytes until a compact, and that a pack cannot be edited in place.

Per-sample frames cost a little more space than one frame for a whole pack, but
they let a scan decode only the files it needs and let verification name the
bad sample. We chose that over a single large frame.

Skippable frames carry the source name so a moved pack still knows where each
sample came from. That is metadata the catalog also has, duplicated on disk on
purpose, so verification can work without a database round trip.

## Edge cases and failure modes

- A pack over the 25% dead-byte threshold is rewritten by `compact-store`.
  Below it, the wasted space is left alone to avoid constant rewrites.
- A full disk makes `add --store` fail before any of the call is registered.
  Free space and run the same command again.
- A corrupt or truncated frame fails `verify-store` with status 1 and names
  the sample. The catalog row stays; index again from the source file.
- A search that starts during a rewrite is refused by the fence rather than
  reading a pack mid-replacement. Livehunts are the exception.
- `migrate-store` stopped part way carries on from where it left off when run
  again.

## Related

- [Sample handling guide](../guides/add-samples.md)
- [Performance](../concepts/performance.md)
- [Command line](../reference/cli.md)
- [Configuration](../reference/configuration.md)
