# Scan workers

This page explains how a leased batch of files becomes verdicts: the worker, its long-lived YARA-X scan process, and the shared sweep that scans once for several hunts. Read it before you change `src/scanworker.py`, `src/lib/yarax.py` or `src/sweep.py`.

!!! info "In short"
    - Each worker of `mquery-daemon` has one long-lived scan process that keeps up to 8 compiled rule sets loaded.
    - Files are read once (memory-mapped when large) and scanned by YARA-X with the GIL released. Each verdict is written to a journal as soon as it exists.
    - A file that times out or cannot be read is an error, never a `no_match`.

## What it does and where it sits

A worker leases a step from Postgres (see [Job pipeline and queue](job-pipeline-and-queue.md)), hands the batch's files to its scan process and records the verdicts with the step. The daemon owns the lease; the scan process owns the reads and the scan.

![Two panels with the same layout. Before: each 50-file batch compiled its rules, libyara opened each path with the GIL held and matches were read again for context. Now: the rule set is compiled once and cached, each file is read once or memory-mapped, a reused YARA-X scanner releases the GIL and verdicts go to a journal](../img/scan-before-after.svg)

*Notice that the compile left the batch loop, and nothing reads a file twice.*

## Before and now

| | Before | Now |
| --- | --- | --- |
| Engine | libyara | YARA-X 1.25 with a patch that releases the GIL and scans memory-mapped files |
| Compile | once per 50-file batch, in a forked process | once per rule set, cached in the scan process |
| Worker CPU per benign file | 1,125 to 1,190 us (quiet box) | 55.2 us, measured in a cloud container (estimate) |
| Engine speed, one thread | 0.44 GiB/s | 1.08 GiB/s, same files and rules |

The measurements and their limits are in [Performance](../concepts/performance.md#scan-speed).

## How it works

1. The worker starts its scan process once, with `spawn`, and keeps it. The process holds up to `yarax.rules_cache` compiled rule sets.
2. For each batch the worker writes the file list, the rule set and the deadline into a shared slot and wakes the scan process.
3. The scan process opens each file, checks its size against `yarax.max_file_size`, reads it (large files are memory-mapped) and scans it with YARA-X. The GIL is released during the scan.
4. Each verdict is appended to a memory-mapped journal, one line per file, so the worker can read verdicts while the batch runs.
5. The worker records outcome counts, bytes scanned, bytes read and CPU time with the step. A hunt that has scanned more bytes than its lane allows moves down a lane (see [Admission and lanes](admission-and-lanes.md)).

```mermaid
sequenceDiagram
    participant DB as Postgres
    participant W as Worker
    participant S as Scan process
    participant J as Journal
    W->>DB: lease a batch
    W->>S: files, rule set, deadline
    S->>S: read and scan each file
    S->>J: one verdict per file
    W->>J: read verdicts
    W->>DB: record verdicts and counters
```

*Notice that verdicts reach the journal one by one, so a killed scan process loses only the file in flight.*

**Timeouts.** `yarax.scan_timeout` (60 s) bounds one file inside YARA-X. `yarax.hard_timeout` (180 s) bounds one file from read to verdict; past it the worker kills the scan process and starts a new one. The daemon refuses to start unless the hard timeout is larger.

**Match cap.** YARA-X keeps a limited number of matches per pattern. mquery sets the cap to the file size plus two, so no match can be cut off. If `yarax.match_cap_limit` is lower than that for a file, the file cannot be certified and ends `incomplete`.

**Stored samples.** A sample kept in the [sample store](sample-store.md) counts its decompressed size as scanned and its compressed size as read.

**Shared sweep.** A sweep batch holds up to 1 GiB or 4,096 files, getting smaller towards the end of the pass so the workers finish together. Files go to the sweep engine 64 at a time. Every hunt in the sweep has its own namespace in the combined rule set, and matches are split back by namespace. If the shared scan gives no verdict for a file, each hunt scans it on its own.

## Why it is faster

Most of the old worker's CPU went outside rule matching: each batch forked a process, opened a connection and compiled the rules again. The current scan process keeps the compiled rule set, reads memory-mapped files and releases the GIL while YARA-X scans, so its threads scan in parallel. CPU per benign file fell from 1,125 to 1,190 us (quiet box) to 55.2 us (cloud container, estimate); the two runs were on different hosts. The engine alone gives about 2.5 times: YARA-X scanned 1.08 GiB/s and libyara 0.44 GiB/s on the same files and rules. On 4 threads the patched build scanned 743 files/s against 174 for the stock build. See [Performance](../concepts/performance.md#scan-speed).

## Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| [`yarax.scan_timeout`](../reference/configuration.md) | `60` | Seconds YARA-X may spend on one file. |
| [`yarax.hard_timeout`](../reference/configuration.md) | `180` | Seconds one file may take from read to verdict before the scan process is killed. |
| [`yarax.max_file_size`](../reference/configuration.md) | `1073741824` | Larger files are not read; they end as errors. `0` is no limit. |
| [`yarax.rules_cache`](../reference/configuration.md) | `8` | Compiled rule sets each scan process keeps loaded. |
| [`yarax.worker_memory`](../reference/configuration.md) | `0` | Address-space limit for the scan process in bytes; `0` is none. |
| [`yarax.match_cap_limit`](../reference/configuration.md) | `0` | Upper bound for the per-pattern match cap; `0` is none. |

Scan CPU is exported as [`mquery_retained_scan_cpu_seconds`](../reference/metrics.md).

## Design decisions and trade-offs

- **One long-lived scan process per worker.** No fork and no compile per batch, and a crash in YARA-X takes down only that process. The price is a small protocol between worker and process: the slot and the journal.
- **A patched YARA-X.** Releasing the GIL and scanning memory-mapped files gave 743 files/s with 4 threads against 174 for the stock build. The patched build also makes only the module fields a rule reads, checks and scans many files in one call, and carries later fixes for missed and wrong matches from YARA-X's own repository, so a few rare rules match differently from plain 1.25.0. It needs Python 3.11 or newer and is pinned as `yara-x 1.25.0+mquery.9`. Workers refuse to start with a YARA-X that lacks the patches.
- **Errors are never misses.** A timeout, a read error, a file over the size limit or a file that changed while it was read is recorded as an error, so the hunt can say it is incomplete instead of showing no match.

## Edge cases and failure modes

- A worker killed mid-batch: its lease runs out and another worker scans the batch again.
- A file that changes while it is read: the size, times and inode are compared before and after, and a difference is an error, `changed_while_reading`.
- A scan process that crashes or reaches `yarax.worker_memory`: the worker starts a new one; verdicts already in the journal are kept and the file in flight is an error.
- A hunt in a shared sweep whose own scans time out on 3 files leaves the sweep and ends incomplete; the other hunts carry on.

## Related

- [Job pipeline and queue](job-pipeline-and-queue.md)
- [Admission and lanes](admission-and-lanes.md)
- [Sample store](sample-store.md)
- [Performance](../concepts/performance.md#scan-speed)
