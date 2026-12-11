# Architecture

This page explains what each part of mquery does and how a search moves
through them.

![mquery components and data flow](../img/architecture.svg)

## Parts

| Part | Runs as | What it does |
|---|---|---|
| Web | `uvicorn mquery.app:app` (the `web` service) | Serves the React UI and the HTTP API. Checks each submitted rule and puts the search in the queue. Runs database migrations at start. |
| Daemon | `mquery-daemon --scale N` (the `daemon` service) | Starts N worker processes. Each one leases a step of a search from the queue, runs it and reports the result. The parent process hands the steps of dead workers back to the queue. |
| Indexer | `mquery-indexer run` (the `indexer` service) | Indexes newly added files into ursadb segments, merges small segments, and publishes each new state of the index as a generation. |
| Postgres | `postgres:17` | Holds everything that is not file content: searches, matches, the work queue, the catalog of indexed files, index generations, settings. |
| ursadb index | files under `URSADB_DIR` | Immutable segment files with the n-grams of every indexed file. Written only by the indexer, read by the workers and by the web service. |
| Samples | files under `SAMPLES_DIR` | The files being searched, read only. Kept where they are, or copied into a zstd-compressed sample store. |

There is no message broker. Postgres is the queue: a worker takes a step
with a lease and keeps it alive with a heartbeat. If the worker dies, the
lease runs out and another worker picks the step up again.

## How a search runs

```mermaid
sequenceDiagram
    actor You
    participant Web
    participant PG as Postgres
    participant W as Worker
    participant IDX as ursadb index
    participant FS as Samples

    You->>Web: submit a YARA rule
    Web->>Web: compile with YARA-X, translate to an index query
    Web->>PG: store the search, pin the current index generation
    W->>PG: lease the select step
    W->>IDX: run the index query
    IDX-->>W: candidate files
    W->>PG: queue candidates in batches
    loop each batch
        W->>PG: lease a batch
        W->>FS: read each candidate once
        W->>W: scan with YARA-X
        W->>PG: store matches and counters
    end
    You->>Web: read results
    Web->>PG: matches so far
```

1. **Admission.** The web service compiles the rule with YARA-X in a
   separate process. A rule that does not compile is refused. The same
   process turns the rule into an index query with the `yx2ursa`
   translator, which uses YARA-X's own parser.
2. **Planning.** The search is pinned to the current index generation, so
   a running search never sees the index change under it. With
   `lanes.enabled` (off by default), mquery also measures how many bytes
   the candidates add up to and puts the search in a lane: interactive
   (small, answered first), batch, or sweep (broad). Without lanes every
   search is in the batch lane, first come first served.
3. **Select.** A worker runs the index query on the pinned segments and
   queues the candidate files in batches.
4. **Scan.** Workers lease batches, read each candidate file once and scan
   it with YARA-X. Matches and counters go to Postgres as each batch ends.
5. **Finish.** When every candidate has an outcome the search is done. If
   some files could not be scanned (a timeout, a read error), the search
   ends as incomplete instead, so a missing result is never shown as "no
   match".

With lanes on, broad rules wait in the sweep lane. A sweep scans the
collection once for all the waiting rules together, instead of once per
rule. It reads a file only if at least one rule's index query selects it,
so several selective rules cost little more than one. A rule with no index
plan makes the sweep read every file. Each search still counts its own
candidates and the files its index query left out.

Each search page shows its plan under **How this search runs**: the lane,
and the index query each rule was turned into.

![A finished hunt with the rule, its progress, the collapsed How this search runs section and the matches](../img/search-rule-results.png)

## Why the index never hides a match

The index only decides which files to skip. A file is skipped only when it
lacks an n-gram that every possible match of the rule must contain. YARA-X
always makes the final decision on the file bytes, so the result is the
same as scanning everything, only faster.

Some rules give the index nothing to work with: no strings, strings
shorter than three bytes, or a condition the translator cannot express
safely. Such a rule would have to scan every file, so mquery refuses it
by default. An admin can allow it by setting `query_allow_slow` to `true`
on the Config page; the user then has to confirm the search.

## Index generations

The indexer never changes a segment in place. Each build or merge writes
new segment files and then publishes a new generation, a list of segments,
in one Postgres transaction. Searches pin the generation that was current
when they started. A generation is deleted only when it is not current,
not among the newest `--keep-generations`, and not pinned by an unfinished
search. A bad generation
can be undone with `mquery-indexer rollback`.

## Worker groups

The daemon and the indexer take a group name, `default` unless set. A group is one
catalog of files with one index. Several groups let one mquery instance
search collections that live on different disks or machines; workers only
take steps of their own group.
