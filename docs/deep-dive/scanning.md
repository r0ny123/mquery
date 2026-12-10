# Scan workers

A scan worker turns leased file paths into verdicts. This page describes
the lease, the child process that runs YARA-X, and what a verdict promises.

```mermaid
sequenceDiagram
    participant DB as Postgres queue
    participant Worker as Scan worker
    participant Child as YARA-X child
    participant Journal as Result journal

    Worker->>DB: claim the first step of a lane
    DB-->>Worker: batch of up to 50 file ids and a lease
    Worker->>Child: publish file path, stage and deadline in a slot
    Child->>Child: fetch, read, scan
    Child->>Journal: write one verdict line per file
    Worker->>DB: acknowledge outcomes, bytes and CPU time
    Note over Worker,DB: Over budget? Move the hunt down a lane
```

## Leasing

Workers claim steps ordered by lane and queue position. A step carries a
deadline and a heartbeat; a worker that dies loses it after `queue.lease`
seconds, 30 by default, and another worker takes it. A batch holds at most
50 files. `queue.job_timeout` bounds one step to 300 seconds. The worker
renews the deadline while a large batch is still making progress.

## The scan child

Each worker keeps one spawned process loaded with the ruleset. A shared
memory slot tells it which file to scan, which stage it is in and when the
deadline is. A journal publishes one line per finished file, so the parent
can read outcomes while the child is still working.

The child reads the file bytes, never executes them. `yarax.scan_timeout`
(60 seconds) bounds one file inside the engine, and `yarax.hard_timeout`
(180 seconds) bounds the whole fetch, read and scan. The daemon refuses to
start unless the hard timeout is larger. A watchdog kills an overrun,
keeps the verdicts already written and marks the file in flight as a
timeout or error, never as `no_match`. A process that panics or hits a
memory limit is recycled.

The per-pattern match cap is the file size plus two, one match per start
offset. If `yarax.match_cap_limit` is set below that, the file cannot be
certified and ends as `incomplete`. A clean full scan is the only way to
get `no_match`.

## Accounting and lanes

Every acknowledged batch records outcome counts, bytes scanned and bytes
read from disk. A stored sample counts its decompressed size as scanned
and its compressed size as read. A file answered from a metadata record
needs no read at all. When a hunt has scanned more bytes than its lane's
budget, it moves down a lane.

A shared sweep scans once for all its members. It holds one engine with a
namespace per rule set and sends up to 64 local file paths per request.
A file the shared scan gives no verdict for is scanned again for each
member alone. A member whose own scan times out on three files leaves the
sweep and ends `incomplete`. Splitting matches back by namespace keeps each
member's results separate.

Two changes were measured separately. Sending file paths to the sweep in
batches brought its throughput to about 0.968 times an in-process scan on
6.13 GB of data, up from 0.73 times (measured in a cloud container,
estimate). A change to the worker's read path cut its own CPU per file from
67.7 to 55.2 microseconds and its system calls per file from 16 to 7.5;
scan throughput stayed at about 1.27 GiB per CPU second (measured in a
cloud container, estimate).
