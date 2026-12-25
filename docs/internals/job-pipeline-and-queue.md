# Job pipeline and queue

This page explains how a submitted hunt becomes steps in Postgres and how workers take them. Read it before you change `src/db.py` or the daemon's main loop.

!!! info "In short"
    - The `jobdelivery` table holds one row per step: a select step per dataset, then scan batches of at most 100 files, or more small ones in a long scan.
    - A worker leases a row with `SELECT ... FOR UPDATE SKIP LOCKED` and renews the lease while it works. The daemon puts a step whose lease ran out back in the queue.
    - At most 128 batches of a dataset are queued at a time, so a later hunt gets workers before an earlier, bigger one has drained.
    - A select with fewer batches than its group has live workers is cut into up to one batch per worker, so a small hunt uses all of them.

## What it does and where it sits

The queue sits between the web service and the daemons, and Postgres is the only thing they share. The web service writes a job and one select step per dataset. A daemon worker leases a step, runs it and records the result in the same table. Steps are taken by lane first (`interactive`, then `batch`, then `sweep`; see [Admission and lanes](admission-and-lanes.md)) and then in queue order.

![Two panels with the same layout. Before: the web service pushed jobs into Redis lists and rq agents popped them. Now: the web service writes jobdelivery rows in Postgres and daemon workers lease them](../img/queue-before-after.svg)

*Notice that the broker box is gone: the same Postgres that holds results also hands out work.*

## Before and now

| | Before | Now |
| --- | --- | --- |
| Work handed out by | Redis lists and rq | rows leased from the `jobdelivery` table |
| A worker that dies | its batch is lost | its lease runs out and the step is queued again |
| A full sweep | every path inserted into Postgres at once | files read from the catalog up to 128 batches at a time |
| 20,000-file hunt | 20.81 s | 4.21 s, measured in a cloud container (estimate) |

The numbers are in [Performance](../concepts/performance.md#hunt-and-queue).

## How it works

1. The web service admits the rule (see [Admission and lanes](admission-and-lanes.md)) and inserts the job with one queued select step per dataset.
2. A worker takes the first eligible row with one statement that picks it and locks it, skipping rows other workers have locked. Two workers that ask at once get different rows.
3. A select step reads the candidate ids from the index and writes them as batch rows in state `staged`. When it has read them all, the first 128 batches become `queued` and the rest `waiting`. As batches finish, waiting ones are queued, 128 at a time.
4. A scan step leases one batch and runs it through the worker's scan process (see [Scan workers](scan-workers.md)). The worker renews the lease while it makes progress and records outcomes, bytes and CPU time when the batch ends.
5. A full sweep has no candidate list: its batches are read from the catalog in id order as earlier ones finish, so no list of every file is built.
6. When the last batch is recorded, the job ends and its certificate is written (see [Certificates and canaries](certificates-and-canaries.md)).

```mermaid
stateDiagram-v2
    [*] --> staged: select writes batches
    staged --> queued: first 128
    staged --> waiting: the rest
    waiting --> queued: a batch finished
    queued --> claimed: worker leases
    claimed --> done
    claimed --> failed: attempt ends
    claimed --> queued: lease ran out
    queued --> cancelled: job cancelled
    claimed --> cancelled: job cancelled
```

*Notice that a lost lease sends the step back to `queued`, not to `failed`, until it has happened three times.*

A lease lasts `queue.lease` seconds without a heartbeat. A step must also finish within `queue.job_timeout` plus 60 seconds, whatever its heartbeat says. Every few seconds (at most 5, or a third of the lease) the daemon's main loop looks for leases that ran out. Such a step goes back to `queued`, and the old worker can no longer record it. A step that loses its worker three times ends the attempt and the hunt is marked incomplete. In a livehunt the files of that step get a `lease_lost` error instead.

Cancelling a job sets it and all its unfinished steps to `cancelled`. A worker that holds one of them can no longer record it.

Results are committed with synchronous commit on. Leases and heartbeats are committed with it off, so the frequent small writes do not wait for the disk; losing one in a crash only makes a lease run out sooner.

## Why it is faster

Before, every 50-file batch paid for a fork, a new database connection, five SQL round trips, a rule compile and a pop: about 0.7 ms per file against about 0.5 ms of scanning (quiet box). Now a long-lived worker takes a row with one statement and records the batch in one transaction, so that overhead is gone. A 20,000-file hunt on four workers took 20.81 s before and 4.21 s now, 4.9 times faster, on the same host and index. A harness that only hands out batches measured 24 batches/s for Redis and rq against 448 to 2,249 for the leased table. Leases also make the queue safer: a one-hour chaos run with 1,763 `kill -9` signals lost no batch and delivered none twice. Measured in a cloud container (estimate); see [Performance](../concepts/performance.md#hunt-and-queue).

## Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| [`queue.job_timeout`](../reference/configuration.md) | `300` | Seconds one select or scan step may run. |
| [`queue.wait`](../reference/configuration.md) | `86400` | Seconds a hunt may sit with no worker touching it before it ends incomplete; `0` waits forever. |
| [`queue.lease`](../reference/configuration.md) | `30` | Seconds a worker holds a step without a heartbeat. Lower recovers dead workers sooner. |

Queued and waiting steps per lane are exported as [`mquery_queue_depth`](../reference/metrics.md).

## Design decisions and trade-offs

- **Postgres instead of a broker.** One statement claims and locks a row, and the claim commits with the rest of the state, so there is no second system to keep in step. The cost is that every batch is a few writes in Postgres; at 100 files a batch this is far below what scanning costs.
- **Spreading small selects.** A hundred files a batch would leave most workers idle on a hunt of a few hundred files. When a select would make fewer batches than the group has live workers (busy ones count, and the workers kept for the interactive lane do not count for other lanes), it is cut into up to one batch per worker, with about equal bytes, in the same file order. Every batch holds at least 8 MiB of catalog bytes and at most 100 files, because a smaller batch saves less scan time than its extra lease and rule load costs. The cut is not made for shared sweeps or livehunts, before any worker has reported, or when the catalog has no sizes to weigh by; then the plain 100-file batches stay.
- **100 files a batch.** Small enough that a lost lease repeats little work and a cancel takes effect quickly, large enough that per-batch cost stays small next to scanning. Not for small files, though: with 50 files a batch, 40,000 files of 14 KB spent three quarters of their time on batches. So when 6,400 files or more are to be scanned, a batch takes up to 400 files and ends once it holds at least 100 files and 16 MiB. A search that reads every file queues one batch per worker first. Once some are scanned, the next ones take as many files as 0.1 seconds are enough for at that pace, up to 8,192.
- **A window of 128 batches.** A hunt with a million candidates does not fill the queue, so a hunt submitted after it still gets workers soon.
- **Lanes on the row.** A lane is a column, so reserved workers need no second queue.

## Edge cases and failure modes

- A worker killed with `kill -9`: its lease runs out, the step is queued again and another worker reruns the batch.
- A file that kills its worker every time: after three lost leases the attempt ends, so one file cannot keep a hunt going forever.
- A database error while recording a step: the step may or may not be on record. If it is not, its lease runs out and the step is retried.
- A worker missing a plugin the job needs fails the step with `Worker plugins unavailable` and ends that attempt.

## Related

- [Admission and lanes](admission-and-lanes.md)
- [Scan workers](scan-workers.md)
- [How a search runs](../concepts/how-a-search-runs.md)
- [Configuration](../reference/configuration.md)
