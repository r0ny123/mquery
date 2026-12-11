# Scan workers

This page explains how a leased batch of file paths becomes verdicts. It covers the worker, the long-lived YARA-X scan process, and the shared sweep that scans once for several hunts.

!!! note "In short"
    - A worker claims a batch of at most 50 files, publishes the paths to a scan child and acknowledges the verdicts.
    - The old path compiled libyara rules for each batch; the current path reuses a YARA-X Scanner, releases the GIL and reads files through zero-copy mmap.
    - A sweep batch holds at most 1 GiB or 4,096 files, sends 64 paths per engine request and falls back to a per-hunt scan when the shared pass gives no verdict.

## 1. What it does and where it sits

A scan worker turns the file ids in a leased step into matches, non-matches and errors. It runs inside a `mquery-daemon` process, takes steps from the Postgres queue and writes acknowledgements back there. The daemon owns the lease and the deadline; the worker owns the read and the scan. See [Job pipeline and queue](job-pipeline-and-queue.md) for how the step got there and [Architecture](../concepts/architecture.md) for the whole picture.

![Before, libyara compiled the rules for every 50-file batch; now, a YARA-X Scanner is reused across batches with GIL release and zero-copy mmap](../img/scan-before-after.svg)

*What to notice: the compile moved out of the batch loop, and file bytes go straight from mmap into the engine.*

## 2. Before and now

| What changed | Why it matters | Evidence |
| --- | --- | --- |
| Rules compiled once into a reused Scanner | Batch overhead no longer includes a compile | 457 files per CPU second on a 1,687-rule pack, against 59 for compile per batch |
| libyara replaced by YARA-X in the scan process | The engine itself scans several times more bytes per CPU second | 2.6 GiB per CPU second against 0.6 |
| GIL release plus zero-copy mmap | Four threads can scan in parallel without copying file bytes into Python | 174 files/s stock against 743 files/s patched |
| The read path was simplified | The worker spends fewer system calls per file and less CPU per file | 55.2 microseconds per file, gate 60, with 7.5 calls per file |

## 3. How it works

1. The worker claims the first step of a lane from Postgres. A scan step carries up to 50 file ids and a lease with a deadline.
2. It publishes the file paths, the stage and the deadline to one long-lived scan child through a shared slot.
3. The child reads each file through mmap, scans it with a cached YARA-X Scanner and releases the GIL while the engine works. It never executes the file's contents.
4. A journal receives one verdict line per finished file, so the parent can read outcomes while the child is still working.
5. The worker acknowledges outcome counts, bytes scanned, bytes read and CPU time to Postgres. A watchdog kills an overrun and keeps the verdicts already written.

```mermaid
sequenceDiagram
    participant DB as Postgres queue
    participant Worker as Scan worker
    participant Child as YARA-X child
    participant Journal as Result journal

    Worker->>DB: claim a batch with a lease
    DB-->>Worker: up to 50 file ids and a deadline
    Worker->>Child: publish paths, stage and deadline
    Child->>Child: read via mmap and scan with a cached Scanner
    Child->>Journal: one verdict line per file
    Worker->>DB: acknowledge outcomes, bytes and CPU time
    Note over Worker,DB: Over budget? Move the hunt down a lane
```

*What to notice: verdicts stream to the journal while the batch is still running, and accounting goes back with the acknowledgement.*

`yarax.scan_timeout` bounds one file inside the engine at 60 seconds, and `yarax.hard_timeout` bounds the whole fetch, read and scan at 180 seconds. The daemon refuses to start unless the hard timeout is larger. A file that overruns is marked as a timeout or an error, never as `no_match`. A child that panics or hits its memory limit is recycled.

The per-pattern match cap is the file size plus two, one match per start offset. If `yarax.match_cap_limit` is set below that, the file cannot be certified and ends `incomplete`. A clean full scan is the only way to get `no_match`.

Every acknowledged batch records outcome counts and bytes scanned and read. A stored sample counts its decompressed size as scanned and its compressed size as read; a file answered from a metadata record needs no read at all. When a hunt has scanned more bytes than its lane's budget, it moves down a lane.

## 4. Why it is faster

On 56,289 benign files with a pinned CPU, the worker's own CPU per file fell from 155 microseconds in an early loaded run to 91.5 in a quiet control, 70.6 in development and 55.2 after the read-path fix, against a gate of 60 microseconds, so the gate passed. System calls per file fell from 16.04 to 7.48 while read and scan throughput stayed near 1.27 GiB per CPU second. Method: taskset pinned CPU and `strace -c`; corpus: 56,289 benign files; box: measured in a cloud container (estimate). Details in [Performance](../concepts/performance.md).

On a retrohunt-shaped scan with a 1,687-rule signator pack, YARA-X scanned 2.6 GiB per CPU second against 0.6 for libyara. Compile once with Scanner reuse reached 457 files per CPU second on that pack, against 113 for the existing libyara path and 59 for a naive compile per batch. Method: 500-file batches and CPU time; corpus: signator 1,687 rules; box: measured in a cloud container (estimate). Details in [Performance](../concepts/performance.md).

With the GIL release and zero-copy mmap patch, four threads went from 174 files/s on the stock build to 743 files/s, about 3.8 times, with 40 to 55 percent less memory than four processes. The patch needs a recent Python runtime. Method: four-thread scan against the same pack; corpus: 1,500 Malpedia files and 1.54 GB with signator 1,687 rules; box: measured in a cloud container (estimate). Details in [Performance](../concepts/performance.md).

For the shared sweep, the sweep engine scanned 866 MB/s against 898 MB/s for an in-process scan, a ratio of 0.968 that passed the gate; an earlier smaller-corpus prototype measured 0.731 and failed. Method: throughput comparison over one pass; corpus: 6.13 GB of SOREL data with 516 rules; box: measured in a cloud container (estimate). Details in [Performance](../concepts/performance.md).

## 5. Configuration

| Key | Default | When to change |
| --- | --- | --- |
| `yarax.scan_timeout` | `60` | Raise for files that legitimately need longer inside the engine; must stay below the hard timeout. |
| `yarax.hard_timeout` | `180` | Raise for slow fetch or slow disks. The daemon refuses to start if it is not greater than `scan_timeout`. |
| `yarax.rules_cache` | `8` | Raise when a worker alternates between more than eight rulesets and pays for reloads. |
| `yarax.worker_memory` | `0` | Set an address-space limit for the scan child when a ruleset or a file can exhaust memory; 0 means no limit. |

The full set, including `yarax.max_file_size` and `yarax.match_cap_limit`, is in [Configuration](../reference/configuration.md). Scan CPU seconds are exported as `mquery_retained_scan_cpu_seconds` in [Metrics](../reference/metrics.md).

## 6. Design decisions and trade-offs

One long-lived scan child per worker avoids a fork and a ruleset compile per batch. The shared slot and journal add a small protocol, but keep the parent responsive and let verdicts survive a watchdog kill of the child.

Reading through mmap avoids copying file bytes into Python, and releasing the GIL lets several threads scan at once. The cost is a dependency on a recent Python runtime and a limit on how much memory a single file can pin. The hard timeout and the worker memory limit exist to bound that cost.

A sweep batch is capped at 1 GiB or 4,096 files, whichever comes first, and an engine request carries at most 64 local paths. Smaller requests would multiply round trips; larger ones would make a timeout or a namespace mix-up affect too many hunts. Each member of a shared sweep keeps a namespace in the ruleset, and matches are split back by namespace. A member whose own scan times out on three files leaves the sweep.

## 7. Edge cases and failure modes

- A worker crash loses its lease. The reaper returns the step to the queue and another worker scans the batch; verdicts already acknowledged are not repeated.
- A full disk can stall the journal or the acknowledgement. The step overruns its deadline and is requeued, so the batch is retried rather than silently accepted.
- A file over `yarax.max_file_size` is not read into memory; one that overruns `yarax.scan_timeout` or `yarax.hard_timeout` is recorded as a timeout or an error. Neither becomes `no_match`.
- A file changed while it was being scanned fails the stamp check and is treated as `incomplete`, because the bytes no longer match the candidate the index selected.
- A child that panics or hits `yarax.worker_memory` is recycled. Already written verdicts are kept and the file in flight is marked as an error.
- A shared sweep member with file or scan limits is scanned on its own. If the shared pass gives no verdict for a file, that member scans it again alone.

## 8. Related

- [Performance](../concepts/performance.md)
- [Job pipeline and queue](job-pipeline-and-queue.md)
- [Admission and lanes](admission-and-lanes.md)
- [Configuration](../reference/configuration.md)
