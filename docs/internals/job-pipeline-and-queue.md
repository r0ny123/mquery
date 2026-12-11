# Job pipeline and queue

This page explains how a submitted hunt becomes steps in Postgres and how workers claim them. It replaces the older Redis and rq queue with a leased table, and it covers cancellation, streaming full sweeps, and the cases that used to lose work.

!!! note "In short"
    - The `jobdelivery` table holds one row per step, in the states staged, waiting, queued, claimed, done, failed or cancelled.
    - Workers lease rows with `SELECT ... FOR UPDATE SKIP LOCKED`, renew a heartbeat and let a reaper recover steps from dead workers.
    - A scan step is a batch of at most 50 files; a select step queues up to 1,000 candidates; full sweeps stream ranges instead of shipping whole path lists.

## 1. What it does and where it sits

The queue decouples the web service from the daemons. The web writes a job and its steps; a daemon claims a step, runs it and acknowledges the result. Steps are ordered by lane, then by queue position. Lanes are `interactive`, `batch` and `sweep`, in that priority order; see [Admission and lanes](admission-and-lanes.md) for how a hunt gets one. For the place of the queue in the whole system, see the architecture diagram linked from [Architecture](../concepts/architecture.md).

Admission runs when a hunt is submitted, before its steps exist. A certificate and a canary audit run after the last step is acknowledged, so they sit downstream of the queue in the life of a hunt.

![Before, Redis lists handed work to rq workers; now, workers lease rows from the jobdelivery table in Postgres, with lanes and a streamed full sweep](../img/queue-before-after.svg)

*What to notice: the locked table replaces the broker, and the full sweep no longer materialises a path list inside the database.*

## 2. Before and now

| What changed | Why it matters | Evidence |
| --- | --- | --- |
| Redis lists and rq workers became a leased table in Postgres | Dispatch is no longer the bottleneck, and a worker crash does not drop a batch | 24 batches/s before against 448 with synchronous commit and 2,249 with it off |
| A hunt went from 12.49 s to 1.98 s end to end | Queue round trips stopped dominating a short hunt | 20,000 files with 207 matches at `--scale 4` |
| Full sweeps stream ranges instead of inserting whole path lists | A large sweep stops inflating memory and write-ahead log | Peak memory 522.4 MB to 2.9 MB on one million files |
| Workers use leases, heartbeats and a reaper | A killed worker gives its step back instead of losing it | 0 lost batches in a chaos run over 764,705 batches |

## 3. How it works

1. Admission compiles the rule, makes an index query and prices the hunt. A bad rule is refused here.
2. The web service inserts the job and its `jobdelivery` steps in state `staged`, then moves them to `waiting` and `queued` with a lane.
3. A worker claims the oldest eligible step with `SELECT ... FOR UPDATE SKIP LOCKED`, one statement that both picks and locks the row. Concurrent workers therefore get different rows.
4. A select step asks the index for up to 1,000 candidate ids and queues batches of at most 50 files. A scan step leases one such batch and runs it through a scan worker.
5. The worker heartbeats the lease while it makes progress and acknowledges outcomes, bytes and CPU time when the step ends.
6. When the last step is done, a certificate records coverage counts and digests, and a canary can audit the files the index left out.

```mermaid
flowchart LR
    S[staged] --> W[waiting]
    W --> Q[queued]
    Q --> C[claimed]
    C --> D[done]
    C --> F[failed]
    C --> X[cancelled]
    X --> R[reaper]
    R --> Q
```

*What to notice: `claimed` has three exits, and the reaper can put a failed or expired step back in `queued`.*

A lease is short and renewable. `queue.lease` bounds how long a worker may hold a step without a heartbeat; a deadline bounds the whole step even if heartbeats keep arriving. The reaper scans for leases whose time ran out, clears them and returns the step to the queue. Because the lease token names one holder, an older worker cannot acknowledge a step after its lease was taken back.

Cancellation marks the job and its queued steps as `cancelled`, so no worker picks them up. A worker already holding a step sees the cancellation on its next check and stops.

## 4. Why it is faster

Dispatch throughput on a harness with 50-file batches, four workers and load from 1.4 to 25 was 24 batches/s with Redis and rq, against 448 batches/s with the leased Postgres table at synchronous commit and 2,249 with synchronous commit off. Method: dispatch throughput harness; corpus: synthetic 50-file batches; box: load 1.4 to 25, quiet at the low end. The old rq path also capped one worker near 1,200 files/s before any scanning started. Details in [Performance](../concepts/performance.md).

An end-to-end hunt over 20,000 files with 207 matches at `--scale 4` took 12.49 s median with Redis and rq and 1.98 s with the Postgres queue. Method: end-to-end hunt, median of repeated runs; corpus: 20,000 files and 207 matches; box: measured in a cloud container (estimate). Details in [Performance](../concepts/performance.md).

A chaos run killed 32 workers 1,763 times over one hour, cancelled 59 jobs and processed 764,705 batches (38 million files) at 212.4 batches/s, with 0 lost and 0 double deliveries. Method: chaos stress with `kill -9`; corpus: 764,705 batches; box: measured in a cloud container (estimate). The old rq path lost 15 of 20 batches on a worker kill and 2,924 of 3,000 on a Redis restart. Details in [Performance](../concepts/performance.md).

Streaming a full sweep over one million files cut peak resident memory from 522.4 MB to 2.9 MB and the time to the first batch from 12.971 s to 0.163 s. Method: before, insert the full path list into Postgres; now, stream ranges; corpus: one million file paths; box: measured in a cloud container (estimate). The path JSON fell from 102,000,000 to 652,800 bytes and write-ahead log from 136,568,128 to 751,664 bytes. Details in [Performance](../concepts/performance.md).

Cancelling a small job behind a large one took 0.13 s on the leased table against 31 s on a FIFO rq queue. Method: cancel of a small job behind a large one; corpus: that paired job; box: harness load below the saturation point. Details in [Performance](../concepts/performance.md).

## 5. Configuration

| Key | Default | When to change |
| --- | --- | --- |
| `queue.job_timeout` | `300` | Raise for groups whose select or scan step legitimately runs longer than five minutes. |
| `queue.wait` | `86400` | How long a hunt may sit untouched before it is given up as incomplete; `0` waits forever. |
| `queue.lease` | `30` | Raise when heartbeats are delayed by a busy worker or a slow database; lower to recover dead workers sooner. |

All three are listed in [Configuration](../reference/configuration.md). Queue depth per lane is exposed as `mquery_queue_depth` in [Metrics](../reference/metrics.md).

## 6. Design decisions and trade-offs

`SELECT ... FOR UPDATE SKIP LOCKED` was chosen over a broker because it gives atomic claim and lock in one statement and needs no extra service. The cost is that Postgres takes the write load of every batch, so synchronous commit is worth turning off on hardware where losing a recent commit is acceptable.

A fixed 50-file batch keeps a leased step small. Smaller batches would multiply round trips; larger ones would make a crash replay more work and a cancellation slower. A select step queues up to 1,000 candidates at a time for the same reason.

Lanes live on the step row, so a worker can be reserved for interactive work without a second queue. The sweep lane goes further: one shared pass scans for all waiting hunts instead of giving each its own pass. A hunt that needs a file limit or a scan limit cannot join that pass and is scanned alone.

Admission and certificates stay outside the queue. Admission needs a decision before a job exists; a certificate needs all steps finished before it can count coverage.

## 7. Edge cases and failure modes

- A worker crash leaves a `claimed` row with a stale lease. The reaper clears the lease, records a `lease_lost` error for files already in flight and returns the step to `queued` so another worker reruns it.
- A full disk stops result writes. The step may fail to acknowledge; its lease then runs out and the reaper requeues it, so the batch is retried rather than counted as done.
- A cancelled job has its queued steps set to `cancelled`. A worker mid-step sees the cancellation and does not publish further verdicts; the hunt ends in the cancelled state.
- A bad rule is refused during admission, before any row is inserted. A rule that becomes untranslatable at runtime is failed with a retryable error, bounded by the compile retry setting.
- A worker whose plugins do not match the job's requirements fails the step at the start. The error is recorded and the step can be retried on a correctly configured worker.

## 8. Related

- [Performance](../concepts/performance.md)
- [Admission and lanes](admission-and-lanes.md)
- [Scan workers](scan-workers.md)
- [How a search runs](../concepts/how-a-search-runs.md)
