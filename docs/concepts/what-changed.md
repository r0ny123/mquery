# What changed

This page compares mquery with the design it grew out of, [CERT-Polska/mquery](https://github.com/CERT-Polska/mquery) with ursadb 1.x, part by part: what each part did before, what it does now, why the new way is faster or safer, and the number that shows it. "Before" always means that old design.

!!! info "In short"
    - Four parts were replaced: the queue (Redis and rq became a Postgres table), the scan engine (libyara became YARA-X), the rule parser (yaramod became the YARA-X parser) and the index (a C++ daemon over ZMQ became a Rust library over immutable segments).
    - Most of the speed came from removing fixed costs per batch and per call, not from a faster inner loop.
    - Lanes, livehunt, certificates, the sample store and the rule library are new. They have no "before".

![Two panels with the same layout. Before: yaramod parse, a Redis and rq FIFO list, rq workers forked per batch, libyara compiled per batch, a ZMQ client talking to a C++ ursadb daemon with iterators over db.ursa datasets. Now: YARA-X parse, a Postgres queue with leases and lanes, long-lived workers, YARA-X compiled once, an in-process ursadb binding reading pinned immutable segments, and the ursadb CLI used only by the indexer.](../img/before-after-system.svg)

*Notice that every box keeps its place: each step still exists, but the broker and the index server are gone, and the worker now holds the scan engine and the index reader itself.*

## One hunt, before and now

Before, the web service parsed the rule with yaramod and queued a task in Redis. That task queued one select task per index dataset. Each select asked the ursadb daemon over ZMQ to `select ... into iterator`, then queued one rq task per 50 candidates. rq forked a new process for every one of those tasks. The forked process opened a new database connection, compiled the rule with libyara, popped 50 file names from the daemon's iterator, scanned them, and wrote each match in a transaction of its own.

Now the web service compiles the rule with YARA-X in a bounded child process, and the translator builds the index query with the same YARA-X parser. It writes the job and its steps to Postgres. Long-lived workers lease steps from that table, query the index inside their own process through the ursadb Python binding, keep compiled rules cached, and acknowledge a whole batch, with its matches and counters, in one transaction. [How a search runs](how-a-search-runs.md) follows this path step by step.

## Part by part

| Part | Before | Now | Why it matters | Evidence |
| --- | --- | --- | --- | --- |
| Queue | Redis list; rq forks a process per 50-file batch | Rows in a Postgres table, leased with `FOR UPDATE SKIP LOCKED` by long-lived workers | No fork, connection or compile per batch; a dead worker's step goes back to the queue | Same hunt, host and index: 20.81 s before, 4.21 s now |
| Scan engine | libyara; rules compiled for every batch; GIL held | YARA-X; ruleset compiled once and cached; GIL released; one read per file | Much less CPU per file, and threads scan in parallel | Same rule, about 56,000 benign files, different hosts: 1,190 us of CPU per file before, 55 us now (estimate) |
| Rule parser | yaramod builds the index query; libyara parses the rule again to scan | The scan and the translator both use the YARA-X parser | The index query reads the rule as the engine does | 0 false negatives in 43,766 true rule and file pairs |
| Index | C++ daemon over ZMQ; four gram types per dataset, each with a 128 MiB table; iterators held on the server | Rust library called in the worker; immutable segments with one index of every four neighbouring bytes | No state copied per command, no iterator to leak | Same 2,000 malware files, 50 rules: 339 candidates to scan before, 76 now. The index is a quarter smaller there and two thirds smaller on 40,000 small files ([ursadb Performance](https://r0ny123.github.io/ursadb/concepts/performance/)) |
| Index writes | `index` commands sent to the daemon, which merged datasets in place | `mquery-indexer` runs `ursadb build` and `compact`, then publishes a generation in one transaction | A hunt pins a generation, so the index cannot change under it, and a bad one can be rolled back | Design change |

All numbers but the index size are explained on [Performance](performance.md); the index size per byte of samples is on [ursadb Performance](https://r0ny123.github.io/ursadb/concepts/performance/). The queue's hunt times come from the same host, with libyara and the old index in both runs, so they isolate the queue and worker change. The CPU per file compares the libyara rq agent with the YARA-X worker on about 56,000 benign files and the same rule, on two different hosts; the YARA-X figure leaves out the one commit per 50-file batch.

## Why it is faster

The old pipeline spent more time around the scan than in it. On a quiet box, a broad 1-rule hunt over 56,355 files spent about 59% of the agent's CPU outside libyara. That was about 0.7 ms per file of fixed cost, against about 0.5 ms per file of scanning: a fork, a new database engine and connection, five SQL round trips, a compile and an iterator pop, for every 50 files.

Each replacement removes one of those fixed costs:

- A long-lived worker has no fork and keeps its database connection.
- A cached ruleset is compiled once per worker, not once per batch.
- A leased step carries its own file names, so there is no iterator to pop and no lock to retry.
- One acknowledgement per batch replaces one transaction per match.
- The index runs in the worker's process. A query is a function call that reads mapped segment pages, not a round trip to a server that copies its state on every command.

The queue also stopped being a bottleneck. In a dispatch benchmark with four workers and no scanning, rq handed out 24 batches a second; the Postgres table handed out 448 with every commit synchronous.

## What is new

These parts have no counterpart in the old design. Each has its own page.

- [Admission and lanes](../internals/admission-and-lanes.md): rules are compiled in a bounded child, priced against the index and routed to an interactive, batch or shared sweep lane.
- [Livehunt](../internals/livehunt.md): standing rule sets that scan new files as they are indexed, and hunts kept live across index generations.
- [Certificates and canaries](../internals/certificates-and-canaries.md): a record of what a hunt covered, and a sampled audit of the files the index left out.
- [Sample store](../internals/sample-store.md): optional zstd packs instead of one file per sample.
- [Rule library and quality](../internals/rule-library-and-quality.md), [webhooks and exports](../internals/webhooks-and-exports.md), and the owner-scoped results described in [auth and roles](../internals/auth-and-roles.md).

## Related

- [Architecture](architecture.md)
- [Performance](performance.md)
- [How a search runs](how-a-search-runs.md)
- [ursadb: what changed](https://r0ny123.github.io/ursadb/concepts/what-changed/)
