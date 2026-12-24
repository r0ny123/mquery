# Index client

This page explains how mquery uses ursadb. Searches call ursadb in-process through its Python binding; the indexer runs the `ursadb` command for builds, merges and fast copies. Read it before you change `src/lib/indexbackend.py` or `src/indexer.py`.

!!! info "In short"
    - A search pins one index generation, a list of immutable segments, and asks them for candidate ids inside its own process.
    - Any ursadb error, missed deadline or segment that fails its checks fails the step. A search never continues on a partial answer.
    - Files added after the generation was built are not in it yet; the search scans them directly.

## What it does and where it sits

The index is a set of segment files. The indexer is the only writer. The web service prices hunts with it and the daemon's select steps read candidates from it. ursadb itself is documented in [its own docs](https://r0ny123.github.io/ursadb/).

![Two panels with the same layout. Before: a worker sent a query over a ZMQ socket to the ursadb daemon, which selected into an iterator on the server that the worker popped 50 at a time. Now: the worker calls the ursadb library through its Python binding, which reads the pinned segments and returns the candidate ids in one packed buffer that the worker splits into chunks of 100,000](../img/index-client-before-after.svg)

*Notice that the socket, the daemon and the server-side iterator are gone; the worker reads the segments itself.*

## Before and now

| | Before | Now |
| --- | --- | --- |
| Search call | ZMQ to the C++ ursadb daemon, `select into` an iterator, then `pop` | `select_ids` and `select_count` in-process, GIL released |
| Writes | `index` and `compact` commands to the same daemon | the indexer runs `ursadb build`, `compact` and `fast-copy` |
| What a search sees | whatever the daemon held at the time | the segments of the generation it pinned |
| A missing index file | the daemon would not start, so every search stopped | the steps that need it fail; other groups keep working |

## How it works

1. When a hunt starts, it pins each group's current generation and its watermark, the last catalog id the generation covers.
2. The select step opens the pinned segments (with their [fast copies](../guides/fast-disk.md) when `mquery.ursadb_fast_dir` is set) and calls `select_ids` with the hunt's query and the time left before its deadline.
3. The ids come back in one packed buffer. The select step splits it into chunks of 100,000 ids and writes them as batches (see [Job pipeline and queue](job-pipeline-and-queue.md)).
4. Catalog files above the watermark are not in any segment yet. The select step adds them all as candidates, so new files are scanned in full.
5. Pricing for lanes uses `select_count` on the same segments within a 2-second limit (see [Admission and lanes](admission-and-lanes.md)).

A segment that a merge wrote is read through before it is published, since its inputs go. One built from files is published at once, and the idle scrub reads it through before it reads older ones again. Opening a segment takes a check of its digest against the generation's manifest, which reads the header and about one byte per MiB of index: the digest covers a checksum for every page, and ursadb checks a page the first time it reads it. So a restart never has to reread the index, and a damaged page is an error, not a missing match. The checksums catch accidents, not someone who rewrites a segment on purpose: only the indexer should be able to write to the data directory. A segment that failed its last scrub is refused.

## Why it is faster and safer

A search no longer goes through a socket to a shared daemon that copied its state per request and kept an iterator for it. The select step calls ursadb in its own process with the GIL released, and gets packed ids back: at 300,000 candidates that cut mquery's candidate rows from 105.49 MB to 30.33 MB, measured in a cloud container (estimate); see [ursadb Performance](https://r0ny123.github.io/ursadb/concepts/performance/#python-binding). In a whole hunt the index lookup is now about 1 to 5% of the time a user waits; the queue and polling took 51% and admission 27% in the same runs (see [ursadb Performance](https://r0ny123.github.io/ursadb/concepts/performance/#warm-queries)). Pinning a generation makes a search safer too: it reads one fixed set of checked segments, and a missing segment fails only the steps that need it.

## Configuration

| Setting | Default | Meaning |
| --- | --- | --- |
| [`mquery.ursadb_fast_dir`](../reference/configuration.md) | empty | Directory on a fast disk for the segments' fast copies. Set it on the indexer, the daemon and the web service. |
| [`--ursadb-bin`](../reference/cli.md) | unset | Path of the `ursadb` program for `mquery-indexer`. Otherwise `MQUERY_URSADB_BIN`, then `ursadb` on `PATH`. |

## Design decisions and trade-offs

- **In-process reads.** No daemon to run, no socket per query and no iterators left behind on a server when a worker dies. The cost is that the binding ties search to one ursadb build, installed with mquery.
- **A command for writes.** Builds and merges are separate processes that can be killed and restarted, and the indexer logs their output. The cost is a process start per step, which is small next to a build.
- **Fail, do not guess.** A step that cannot trust its answer fails and is retried. Returning fewer candidates than the index promises could hide a match.

## Edge cases and failure modes

- `ursadb` not found: the indexer logs `Cannot find ursadb; pass --ursadb-bin` and retries, doubling its wait up to 300 seconds.
- A fast copy that is missing or older than its segment is ignored by ursadb, which reads the segment instead.
- A segment changed, missing or failing its checksum: the step fails with an error naming the segment. `/api/health` reports segments that failed their scrub.
- A query that runs past the step's deadline fails the step, which is retried like any other failure.

## Related

- [Add samples](../guides/add-samples.md)
- [Operate: fast disk](../guides/fast-disk.md)
- [Job pipeline and queue](job-pipeline-and-queue.md)
- [Command line](../reference/cli.md)
