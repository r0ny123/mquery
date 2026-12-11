# Index client

This page explains how mquery talks to ursadb. The web service and the scan
workers search through an in-process Python binding, while the indexer drives
builds, merges and fast copies through the ursadb command line program. Both
paths replaced a C++ daemon reached over ZMQ.

> In short
> - Searches call the Python binding, which releases the GIL and returns ids in chunks of 100,000.
> - The indexer shells out to `ursadb` for build, compact and fast-copy, found by flag, then variable, then PATH.
> - Any error or deadline widens the query to a full scan, so the index can never hide a match.

## What it does and where it sits

The index is a set of immutable segment files holding the n-grams of every
catalog file. The web service and the workers ask it which files could match a
rule, and the indexer writes new segments. The client library is the small
layer between those processes and the segments. In the
[architecture picture](../concepts/architecture.md) it sits inside the web,
daemon and indexer boxes, with the ursadb index as the data they all read.
The indexer is the only writer.

## Before and now

![The old C++ daemon over ZMQ with select-into-iterator and pop, beside the new in-process binding and the ursadb CLI](../img/index-client-before-after.svg)

Notice that the two read paths no longer share a socket. Searches stay inside
the calling process; only the indexer starts a program.

| Component | Before | Now |
| --- | --- | --- |
| Search call | C++ daemon, ZMQ socket, select into an iterator and pop | In-process `select_ids` and `select_count`, GIL released |
| Result shape | Iterator the client had to drain and free | Ids in chunks of 100,000, freed with the request |
| Index writes | Calls over the same daemon | `ursadb` CLI: build, compact, fast-copy |
| Client lifetime | Iterators leaked when a client died | No remote iterator state to leak |
| Fast disk | No copy | `MQUERY_URSADB_FAST_DIR` holds a copy without posting lists |

| What changed | Why it matters | Evidence |
| --- | --- | --- |
| Binding instead of ZMQ | No socket hop or iterator to manage per query | 10,000 iterator round trips: ping 26.1 ms, pop 69 ms before, 0.23 and 0.53 ms now |
| Ids instead of ORM rows | Less memory while a hunt collects candidates | 300,000 candidate rows: 105.49 MB before, 30.33 MB now |
| CLI for the indexer | Builds are restartable commands with no daemon to babysit | Every indexer step is safe to kill and restart |
| Fast-dir copy | Most index pages come from NVMe, not the hard disk | Copy verified against its segment before use |

## How it works

1. A rule is translated into an index query and the hunt pins the current
   index generation, a list of segments.
2. The worker calls `select_count` on the pinned segments to price the hunt
   when lanes are on, then `select_ids` to collect candidates.
3. The binding releases the GIL for the call and yields ids in chunks of
   100,000, so other threads keep running and memory stays bounded.
4. Each candidate id is turned into a batch and leased as a scan step.
5. The indexer, on its own schedule, calls `ursadb` to build new segments,
   compact old ones and make a fast copy of each segment.

```mermaid
flowchart LR
    A[Translated query] --> B[Python binding]
    B --> C[select_count]
    C --> D[select_ids in chunks of 100000]
    D --> E{Error or deadline?}
    E -->|no| F[Candidate ids]
    E -->|yes| G[Full scan]
    F --> H[Pinned segments]
    G --> H
    I[Indexer] --> J[ursadb CLI]
    J --> K[build or compact]
    J --> L[fast-copy to fast dir]
```

## Why it is faster and safer

The old path crossed a process boundary for every select and handed back an
iterator the caller had to drain. In a microbenchmark of 10,000 iterator round
trips against one local segment, gated to a quiet box with load below 1.5, a
ping took 26.1 ms and a pop 69 ms. The in-process binding took 0.23 ms and
0.53 ms for the same calls. Method: timed select and pop calls; corpus: one
local index segment; box: quiet. See
[Performance](../concepts/performance.md).

Carrying whole candidate rows through the old client also cost memory. Holding
300,000 rows took 105.49 MB before and 30.33 MB with the id-only binding,
measured in a cloud container (estimate). Method: peak resident memory while
materialising a candidate set; corpus: one query returning 300,000 candidates;
box: cloud container. See [Performance](../concepts/performance.md).

Soundness comes from the fallback, not from the speed. A segment carries an
identity made from its path and the generation that lists it. A hunt uses only
the segments of the generation it pinned, and a fast copy is used only when it
matches the identity and checksum of its segment. If a select fails, a segment
is missing, a copy does not match or the deadline passes, the query widens to a
full scan. A partial answer is never treated as the whole answer.

## Configuration

| Setting | Default | When to change |
| --- | --- | --- |
| `--ursadb-bin` | not set | Pass an exact path when several builds of `ursadb` are installed. |
| `MQUERY_URSADB_BIN` | empty | Set the path for the indexer when a flag is awkward, for example in Compose. |
| `ursadb` on `PATH` | fallback | Leave both unset for the normal single build case. |
| `MQUERY_URSADB_FAST_DIR` | empty | Point at a directory on NVMe so searches read most index pages from fast disk. |

The old variable name still works with a warning. Set the fast dir on the
indexer, the workers and the web service; a copy made by one is used by the
others only when identity and checksum agree. The full key list is in
[Configuration](../reference/configuration.md) and the flags in
[Command line](../reference/cli.md).

## Design decisions and trade-offs

An in-process binding is faster but ties the search path to one language and
one build of the index engine. A replacement engine would need a new binding.
Keeping the indexer on the CLI is a deliberate trade: commands are easy to
restart, log and script, at the cost of a process launch per build step.

The full-scan fallback may do much more work on a bad segment, but it keeps the
guarantee that YARA-X sees every file a rule could match. We chose that over
returning a cheap answer that might be wrong.

## Edge cases and failure modes

- A missing `ursadb` program makes the indexer fail the step and retry with a
  doubling wait, up to 300 seconds. The log names the resolved path.
- A changed or missing fast copy is ignored. The search reads the original
  segment and continues, with no error shown to the user.
- A query that overruns its deadline widens to a full scan. On the hunt page
  the plan shows that no index narrowing was used.
- A build that cannot read a file leaves it out of the segment. Such a file is
  still scanned as a full scan candidate, so it cannot be missed.

## Related

- [Architecture](../concepts/architecture.md)
- [Performance](../concepts/performance.md)
- [Command line](../reference/cli.md)
- [Configuration](../reference/configuration.md)
