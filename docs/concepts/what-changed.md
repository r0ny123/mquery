# What changed

This page compares the old design with the one mquery runs today. It names the parts that moved and points to the measurements behind each change.

![Side-by-side system diagrams. Before: a Redis and rq queue, a C++ ursadb daemon reached over ZMQ, libyara and yaramod. Now: a Postgres leased queue, a Rust ursadb CLI and library with segments, YARA-X and a translator that reads the YARA-X parser tree.](../img/before-after-system.svg)

*Notice that the boxes sit in the same positions in both pictures. Submission, queueing, scanning and indexing are still there; what changed is what sits inside them.*

Before, jobs went through Redis and rq, scanning used libyara, rules were parsed by yaramod, and the index was a C++ daemon reached over ZMQ. Now jobs sit in a leased Postgres queue, the index is a Rust CLI and library writing immutable segments, YARA-X does the matching, and the translator reads the YARA-X parser tree.

## What changed, and what the numbers say

| What changed | Why it matters | Evidence |
|---|---|---|
| Queue: from Redis and rq to Postgres leases | A small job no longer sits behind a large one, and a worker crash does not drop work. | Before 20.81 s, now 4.21 s (4.9x) for one end-to-end hunt over 20,000 files on a later bench host, measured in a cloud container (estimate). On a different host, 20,000 files with 207 matches at four workers took 12.49 s median before and 1.98 s now. Method: end-to-end hunt wall time. [Performance](performance.md#hunt-and-queue-time). |
| Dispatch: from a broker to a leased table | The queue can hand out work faster than a worker can scan it, so dispatch stops being the limit. | Before 24 batches/s with Redis and rq, now 448 batches/s with synchronous commit and 2,249 with synchronous commit off. Method: dispatch harness with 50-file batches, four workers and load 1.4 to 25; rq was about 30x slower and capped a worker near 1,200 files/s before any scan. [Performance](performance.md#hunt-and-queue-time). |
| Scan engine: from libyara to YARA-X, with one compiled ruleset per worker | More bytes are scanned per CPU second, and a large rule pack costs much less to set up. | Before 0.6 GiB/cpu-s, now 2.6 GiB/cpu-s on a retrohunt-shaped scan over the signator pack of 1,687 rules, measured in a cloud container (estimate). Method: 500-file batches, CPU time; reusing one compiled ruleset reached 457 files/cpu-s against 113 for libyara and 59 for compile per batch. [Performance](performance.md#scan-speed). |
| Memory: from full path lists to streamed ranges | A broad queue no longer holds the whole file list in memory before the first batch starts. | Before 522.4 MB peak RSS, now 2.9 MB while streaming one million files into the queue, measured in a cloud container (estimate). Method: before sent full path lists into Postgres, after streams ranges; time to first batch fell from 12.971 s to 0.163 s. [Performance](performance.md#hunt-and-queue-time). |
| Cold lookup: from scattered reads to ordered reads on segments | The first query on a large segment reads far less data and answers sooner. | Before 33.8 ms p50 and 79.2 ms p95, now 14.4 ms p50 and 36.1 ms p95 on a cold 6.37 GB segment, measured in a cloud container (estimate). Method: cold page lookup after the read-order change; bytes read per rule fell from 25.4 MiB to 1.36 MiB. [Performance](performance.md#index-lookup). |

## Where the changes live

- Queue and leases: [Job pipeline and queue](../internals/job-pipeline-and-queue.md).
- Rule parsing and index query: [Rule translator](../internals/rule-translator.md).
- Matching engine: [Scan workers](../internals/scan-workers.md).
- Segments and generations: [Index](../internals/index.md) and [Index client](../internals/index-client.md).

## Related

- [Architecture](architecture.md)
- [Performance](performance.md)
- [How a search runs](how-a-search-runs.md)
- [Glossary](glossary.md)
