# Admission and lanes

This page explains how a submitted rule is accepted and how its hunt is priced and queued. Admission decides whether the rule may run; lanes decide which workers take it first and whether it joins a shared sweep.

!!! note "In short"
    - One compile runs in a bounded child process, and busy compile slots answer 503 while a rejected rule answers 400.
    - Lanes are `interactive`, `batch` and `sweep`, chosen by the hunt's share of indexed bytes.
    - A shared sweep scans once for all waiting hunts, and reserved workers keep selective hunts from queueing behind broad ones.

## 1. What it does and where it sits

Admission runs before a job exists. It compiles the rule in isolation, translates it to an index query, and checks whether the rule is slow enough to need a full scan. Lanes then price the hunt against the pinned index and put its steps in one of three queues. The queue itself is described in [Job pipeline and queue](job-pipeline-and-queue.md); the wider flow is linked from [Architecture](../concepts/architecture.md).

A full scan is refused by default. It is allowed only when the server's `query_allow_slow` setting is on and the request sets `force_slow_queries`. That decision is separate from the lane choice: a forced full scan goes to the sweep lane.

## 2. Before and now

| What changed | Why it matters | Evidence |
| --- | --- | --- |
| Reserved workers for the interactive lane | A selective hunt no longer waits behind a long batch | Before, 0.70 s alone became 14.27 s behind one broad hunt |
| Slow rules are checked and priced before queuing | A few expensive rules no longer dominate a shared pass | Three rules accounted for 97.9 percent of rule time |
| Known slow rules are rewritten or routed to the slow lane | Rewrites remove the cost instead of hiding it | Rewrites of 42, 9.5 and 3 times on three rules |
| Broad hunts share one sweep | One pass replaces one pass per hunt | About 2.5, 5.9 and 12.6 times less work at 3, 10 and 33 hunts |

## 3. How it works

1. The rule is compiled in a child process bounded by time and memory. At most two compiles run at once in one web process.
2. A YARA-X pattern that the engine calls slow is a compile error, so the rule is refused with a 400. Slow loops and wide `xor` ranges are warnings that travel with the answer.
3. The rule is translated to an index query. If no plan is possible, the hunt is priced as a sweep; if it needs a full scan and slow queries are not allowed, it is refused with a 400.
4. With lanes enabled, the cost guard counts candidate bytes on the pinned index in steps and stops after about two seconds or once the batch boundary is passed. The count is a share of the indexed bytes in all the hunt's groups.
5. The share picks a lane. A hunt later found to scan more bytes than its lane's budget moves down a lane; a sweep step that has waited too long moves up to batch.

```mermaid
flowchart LR
    A[Rule submitted] --> B[Compile in a bounded child]
    B -->|rejected| R[HTTP 400]
    B -->|no slot| U[HTTP 503, retry later]
    B --> C[Translate and price]
    C --> D{Full scan?}
    D -->|not allowed| R
    D -->|forced| S[Sweep lane]
    D -->|no| E{Candidate byte share}
    E -->|below 0.001| I[Interactive]
    E -->|below 0.025| B2[Batch]
    E -->|0.025 or more| S
    I --> W[Reserved workers take these first]
    B2 --> K[Any worker]
    S --> K
```

*What to notice: both the compile result and the byte share can send a rule to the sweep lane.*

When lanes are off, every hunt is in the batch lane, first come first served, and none of the lane rules below apply. With lanes on, the boundaries are `lanes.interactive` and `lanes.batch`:

| Share of indexed bytes | Lane | Budget |
| --- | --- | --- |
| below 0.001 | interactive | 0.001 of the indexed bytes |
| below 0.025 | batch | 0.025 of the indexed bytes |
| 0.025 or more | sweep | no per-hunt byte budget |

A rule with no index plan is priced as a sweep. File limits and scan limits keep a hunt out of the sweep, because a shared pass cannot honour them per member. Each member keeps a namespace in the shared ruleset; matches are split back by namespace. If the shared scan gives no verdict for a file, that member scans the file on its own.

`lanes.reserved_workers` defaults to -1, which means half of the workers of each daemon, rounded down, take interactive steps only. One worker of each process always takes every lane. With a scale of one, no worker is reserved. The editor's cost line uses the same model with a 150 ms count deadline, shows a corpus-size upper bound when the count does not finish, and is described in [API reference](../reference/api.md) through `POST /api/yara/check`.

## 4. Why it is faster

Before reservations, a selective hunt took 0.70 s at p50 on its own and 14.27 s at p50 behind one broad hunt, with 35.59 s behind two. Method: head-of-line blocking harness; corpus: one selective hunt with one or two broad hunts; box: quiet box with load below 1.5 and four workers. Details in [Performance](../concepts/performance.md).

On a full Yara-Rules set, scanning 100 Malpedia files and 40.2 MB took 117.05 s; removing the top three rules took 2.49 s, so 97.9 percent of rule time came from three of 12,911 rules. The same three rules were rewritten from 94.4 s to 2.23 s, from 8.41 s to 0.89 s and from 3.36 s to 1.13 s. Method: median of three runs before and after each rewrite; corpus: 100 Malpedia files and the Yara-Rules set; box: measured in a cloud container (estimate). Details in [Performance](../concepts/performance.md).

One shared pass over waiting hunts saves about 2.5 times of work at three hunts, 5.9 times at ten and 12.6 times at 33. Method: cost-model arithmetic over queued hunts, not a production run; corpus: 3, 10 and 33 queued hunts; box: cost model. Details in [Performance](../concepts/performance.md).

`xor` patterns are genuinely slow. They are routed to the slow lane by the 0.5 CPU-second-per-GB-per-rule budget, measured against a fixed pack of rules that match nothing. Method: timing a fixed non-matching rule pack; corpus: 516 rules on 6.13 GB of SOREL data for the sweep comparison; box: measured in a cloud container (estimate). Details in [Performance](../concepts/performance.md).

## 5. Configuration

| Key | Default | When to change |
| --- | --- | --- |
| `lanes.enabled` | `false` | Turn on to price hunts and use the three lanes. |
| `lanes.interactive` | `0.001` | Raise to put more hunts on the reserved workers; it is also that lane's byte budget. |
| `lanes.batch` | `0.025` | Raise to send fewer hunts to the sweep; it is also the batch lane's byte budget. |
| `lanes.sweep_interval` | `3600` | Longest wait before a shared sweep starts; a sweep also starts sooner when waiting hunts would read as much as the whole index. |
| `lanes.sweep_rule_budget` | `0.5` | CPU seconds per GB per rule added to a shared pass; lower it to route more rules as slow. |
| `lanes.sweep_max_rules` | `1000` | Hunts above this rule count are treated as slow; a slow sweep holds at most this many rules. |
| `lanes.reserved_workers` | `-1` | Workers per daemon on interactive steps only; -1 means half of the scale. |
| `yarax.compile_timeout` | `30` | Seconds the compile child may take before the rule is rejected. |
| `yarax.compile_memory` | `2147483648` (2 GiB) | Memory the compile child may use. |
| `yarax.compile_concurrency` | `2` | Compiles at once per web process; further submissions get a 503. |
| `yarax.compile_retry_after` | `600` | Seconds a rule with no translation answer is remembered, so it stops taking slots. |

Every key is listed in [Configuration](../reference/configuration.md); lane depth is exposed as `mquery_queue_depth` in [Metrics](../reference/metrics.md).

## 6. Design decisions and trade-offs

Compile isolation costs a process per compile but keeps a pathological rule from taking down a web worker. A timeout is not cached, so a rule can be tried again; a rejection is cached by rule source, engine build and options. A missing child or a busy server gets 503 rather than an arbitrary wait.

Lanes are off by default because the price estimate needs an index lookup at submission time. When they are on, the estimate is deliberately rough: it stops after about two seconds and uses the batch boundary as an early exit. A mispriced hunt is corrected later by moving down a lane, which is cheaper than a perfect estimate up front.

A shared sweep trades isolation for throughput. Members with file or scan limits cannot join it, and a member that times out on three files leaves and finishes alone. Reserved workers trade some broad-hunt throughput for a much shorter wait on selective hunts.

## 7. Edge cases and failure modes

- A compile that runs past `yarax.compile_timeout` is rejected with 400. The verdict is not cached, so the same rule can be submitted again after a fix or a retry.
- A busy admission pool has no free compile child. The caller gets 503 with a hint to retry instead of blocking an HTTP worker; the rule is remembered for the retry window if translation keeps failing.
- An `xor` rule above the slow-lane budget is not refused. It waits for a sweep of slow searches, with at most `lanes.sweep_max_rules` rules in one pass, so it cannot steal CPU from a shared pass of cheap rules.
- A rule that needs a full scan without the slow-query setting is refused with 400. With both settings on it goes to the sweep lane and runs as a full scan.
- A sweep member whose own scan times out on three files leaves the shared pass and ends `incomplete`; other members are unaffected.

## 8. Related

- [Performance](../concepts/performance.md)
- [Rule translator](rule-translator.md)
- [Job pipeline and queue](job-pipeline-and-queue.md)
- [Scan workers](scan-workers.md)
