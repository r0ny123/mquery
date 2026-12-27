# Admission and lanes

This page explains how a submitted rule is accepted and how its hunt is placed in a lane. Admission decides whether the rule may run; the lane decides which workers take it first and whether it joins a shared sweep. Read it before you change `src/admission.py` or `src/lanes.py`.

!!! info "In short"
    - Each rule is compiled once, in a child process with time and memory limits. A rejected rule gets 400; when all compile slots stay busy for 2 seconds the answer is 503.
    - With lanes on, the hunt's candidate bytes as a share of the indexed bytes pick its lane: `interactive` below 0.001, `batch` below 0.025, `sweep` above.
    - Half of each daemon's workers take only interactive steps, so a selective hunt does not wait behind broad ones.

## What it does and where it sits

Admission runs in the web service before a job exists (see [Web, UI, and HTTP API](web-and-api.md)). The lane is stored on each step row, and workers take steps by lane (see [Job pipeline and queue](job-pipeline-and-queue.md)).

## Before and now

![Two panels with the same layout. Before: the web process parsed a rule with yaramod and every hunt went into one first-in first-out queue that workers took in order. Now: YARA-X compiles the rule in a child process and, with lanes on, the hunt is priced into one of three lanes, interactive, batch or sweep, with by default half of each daemon's workers reserved for interactive steps. Lanes are off by default](../img/admission-before-after.svg)

*Notice that with lanes on, the single queue becomes three lanes and some workers wait only for cheap hunts.*

| | Before | Now |
| --- | --- | --- |
| Rule check | yaramod parsed the rule in the web process | YARA-X compiles it in a child process with limits |
| Order of work | one first-in first-out queue | with `lanes.enabled`, three lanes and workers reserved for the interactive one; with lanes off (the default), one batch lane and no reserved workers |
| Broad hunts | each read its candidates on its own | broad hunts wait for one shared sweep |
| Selective hunt behind one broad hunt, p50 | 0.70 s alone, 14.27 s behind (quiet box) | 0.114 s alone, 0.113 s behind, measured in a cloud container (estimate) |

The measurements are in [Performance](../concepts/performance.md#selective-hunts-beside-broad-ones).

## How it works

1. YARA-X compiles the rule in a child process, limited by `yarax.compile_timeout` and `yarax.compile_memory`. At most `yarax.compile_concurrency` compiles run at once per web process. The translator then parses the rule again with the same YARA-X parser and builds the index query (see [Rule translator](rule-translator.md)).
2. A rule YARA-X rejects gets 400, a compile that runs out of time gets 422, and a compile pool that stays full for 2 seconds gets 503 with `Retry-After: 30`.
3. A rule the index cannot narrow at all needs a full scan. It is refused with 400 unless the server setting `query_allow_slow` is on and the request forces it.
4. With lanes off, every hunt goes to the batch lane and the steps below are skipped.
5. With lanes on, the cost guard counts the candidates' bytes on the pinned index as a share of all indexed bytes, within 2 seconds. It stops counting once the share is past the batch boundary, since more cannot change the lane. If the count does not finish in time, the hunt goes to the batch lane.
6. The share picks the lane. A rule that selects every file goes to the sweep, unless an earlier hunt with the same plan left results in one of its groups that no canary miss has revoked. A hunt with a file limit, or a server with a YARA scan limit, never goes to the sweep, because a sweep reads every file; it runs in the batch lane.
7. While it runs, a hunt that scans more bytes than its lane's share moves down a lane. A sweep step that has waited 60 seconds in the queue moves up to the batch lane, so steady batch work cannot starve it.

```mermaid
flowchart LR
    A[Rule] --> C{Compiles?}
    C -->|no| R[400, 422 or 503]
    C -->|yes| L{Lanes on?}
    L -->|no| B[batch]
    L -->|yes| S{Candidate byte share}
    S -->|below 0.001| I[interactive]
    S -->|below 0.025| B
    S -->|0.025 or more| W{File or scan limit?}
    W -->|yes| B
    W -->|no| SW[sweep]
```

*Notice that a hunt with a file limit never joins the sweep, however broad it is.*

**Reserved workers.** `lanes.reserved_workers` of each daemon's workers take interactive steps only. The default, -1, means half of them rounded down; one worker always takes every lane, so a daemon with `--scale 1` reserves none. With lanes off, no worker is reserved.

**Shared sweep.** Hunts in the sweep lane wait for a shared pass that reads each file once for all of them. The pass starts after `lanes.sweep_interval` seconds, or sooner once the waiting hunts would together read as much as the whole index. Each hunt keeps its own namespace in the combined rule set, and matches are split back by namespace. A hunt whose own scan times out on 3 files leaves the sweep and ends incomplete.

**Slow rules.** When `lanes.sweep_samples` names some indexed files, each sweep hunt's rules are timed on them first. A hunt above `lanes.sweep_rule_budget` CPU seconds per GB per rule, or with more than `lanes.sweep_max_rules` rules, waits for a separate sweep of slow hunts, so it does not slow down the pass of cheap ones. With `sweep_samples` empty, the default, no rule is timed.

**Cost line in the editor.** `POST /api/yara/check` prices a rule with the same model but a 0.15 second count limit, and shows an upper bound when the count does not finish.

## Why it is faster

A selective hunt used to wait behind every broad hunt queued before it. Now reserved workers take only interactive steps, so a cheap hunt finds a free worker even while broad hunts run. With lanes off, a selective hunt behind one broad hunt took 1.292 s p50 instead of 0.116 s alone; with two of four workers reserved it took 0.113 s. The price is broad throughput: four broad hunts at once took 7.41 s instead of 5.00 s. Measured in a cloud container (estimate); see [Performance](../concepts/performance.md#selective-hunts-beside-broad-ones).

## Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| `lanes.enabled` | `false` | Price hunts and use the three lanes. |
| `lanes.interactive` | `0.001` | Upper share for the interactive lane, and that lane's byte budget. |
| `lanes.batch` | `0.025` | Upper share for the batch lane, and that lane's byte budget. |
| `lanes.reserved_workers` | `-1` | Workers per daemon on interactive steps only; -1 is half. |
| `lanes.sweep_interval` | `3600` | Longest wait in seconds before a shared sweep starts. |
| `lanes.sweep_samples` | empty | Indexed files that sweep rules are timed on; empty turns timing off. |
| `lanes.sweep_rule_budget` | `0.5` | CPU seconds per GB per rule above which a hunt is slow. |
| `lanes.sweep_max_rules` | `1000` | Rules above which a hunt is slow; also the size of a slow sweep. |
| `yarax.compile_timeout` | `30` | Seconds a compile may take. |
| `yarax.compile_memory` | `2147483648` | Bytes a compile may use. |
| `yarax.compile_concurrency` | `2` | Compiles at once per web process. |

Every key is in [Configuration](../reference/configuration.md). Queued steps per lane are exported as [`mquery_queue_depth`](../reference/metrics.md).

## Design decisions and trade-offs

- **A child process per compile.** It costs a process start, but a rule that compiles forever or eats memory cannot take the web service down.
- **A rough, bounded estimate.** Pricing must not hold up a submission, so it stops at 2 seconds or at the batch boundary. A mispriced hunt is corrected while it runs, when it overruns its lane's budget.
- **Strict reservation.** Reserved workers never take broad steps, even when idle. With 2 of 4 workers reserved, four broad hunts at once took 7.41 s instead of 5.00 s. Letting idle reserved workers take broad work was measured too, and left a selective hunt at 2.08 times its solo p95.
- **Lanes off by default.** Pricing needs an index lookup on every submission, and a small install gains little from it.

## Edge cases and failure modes

- Compile pool full: with `yarax.compile_concurrency` compiles running, a new submission waits up to 2 seconds for its turn, then gets 503 with `Retry-After: 30`.
- Compile runs too long: past `yarax.compile_timeout` the rule gets 422.
- Compile runs out of memory or crashes: past `yarax.compile_memory` the child process dies. That is not a verdict on the rule, so the answer is 503 and the rule can be sent again.
- Estimate does not finish: if the byte count does not finish within 2 seconds, the hunt goes to the batch lane.
- Slow rule: a batch still running after 5 seconds is cut. The files it has not reached go back to the queue in smaller pieces, in the last lane, so other hunts go first. The oldest slow batch keeps its worker, so a slow hunt still finishes.
- Lane overrun: a hunt that scans more bytes than its lane's share moves down a lane while it runs. A hunt that cannot join a sweep, such as one kept live or one the sweep could not take, stays in the batch lane instead.
- Sweep starved: a sweep step that has waited 60 seconds moves up to the batch lane.
- Unnarrowable rule: refused with 400 unless `query_allow_slow` is on and the request forces it.

## Related

- [Performance](../concepts/performance.md#selective-hunts-beside-broad-ones)
- [Rule translator](rule-translator.md)
- [Job pipeline and queue](job-pipeline-and-queue.md)
- [Scan workers](scan-workers.md)
