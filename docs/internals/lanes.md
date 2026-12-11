# Admission and lanes

Admission decides whether a rule can run. Lanes decide how its work is
queued. This page explains both, including the shared sweep.

```mermaid
flowchart TD
    A[Rule submitted] --> B[Compile in a bounded child]
    B -->|rejected| R[HTTP 400]
    B -->|no slot or child unavailable| U[HTTP 503, retry later]
    B --> C[Translate to an index query]
    C --> D{Full scan needed?}
    D -->|yes, not allowed| R
    D -->|yes, forced| S[Sweep lane]
    D -->|no| E[Count candidate bytes on the pinned index]
    E --> F{Share of indexed bytes}
    F -->|below 0.001| I[Interactive]
    F -->|below 0.025| B2[Batch]
    F -->|at or above 0.025| S
    I --> W[Reserved workers take these steps first]
    B2 --> W2[Other workers]
    S --> SW[One shared sweep for all waiting rules]
```

## Admission

One compile runs in a child process, bounded by `yarax.compile_timeout`
(30 seconds) and `yarax.compile_memory` (2 GiB). At most
`yarax.compile_concurrency` (2) compiles run at once in a web process.
Verdicts are cached by the rule source, the engine build and the options.
A rejection is stored; a timeout is not, so the rule can be tried again.
A missing child or a busy server gets HTTP 503 with a retry hint. Rules
whose translation keeps timing out are remembered for
`yarax.compile_retry_after` seconds, 600 by default.

A rule that needs a full scan is refused with HTTP 400 unless the server's
`query_allow_slow` setting is `true` and the request sets
`force_slow_queries`. A pattern YARA-X calls slow is a compile error, and
the rule is refused with the reason. Slow loops and wide `xor` ranges are
warnings that travel with the answer; they never stop a submission.

## The cost guard

Lanes are off by default: with `lanes.enabled` set to `false`, every hunt
goes to the batch lane, first come first served, and nothing below applies.
With lanes on, before a hunt is queued, the cost guard counts candidate bytes on the
pinned index. It walks the candidate ids in steps of 500000 and stops
after about 2 seconds, or earlier once the batch boundary is passed. The
count is a share of the indexed bytes in all the hunt's groups:

| Share | Lane | Byte budget |
| --- | --- | --- |
| below 0.001 | interactive | 0.001 of the indexed bytes |
| below 0.025 | batch | 0.025 of the indexed bytes |
| 0.025 or more | sweep | no per-hunt budget |

The boundaries are `lanes.interactive` and `lanes.batch`. A hunt that scans
more than its lane's budget moves down a lane. A sweep step that has been
queued for 60 seconds moves up to the batch lane, so it cannot wait
forever.

A rule with no index plan is priced as a sweep. File limits and scan
limits keep a hunt out of the sweep, because a shared pass cannot honour
them per member. Each member keeps a namespace in the shared ruleset, and
matches are split back by namespace. If the shared scan gives no verdict
for a file, that member scans it on its own.

## Workers

`lanes.reserved_workers` defaults to -1, which means half of the workers
of each daemon, rounded down, take interactive steps only. One worker of
each process always takes every lane. With `--scale 1`, no worker is
reserved. The reservation keeps a selective hunt from queueing behind a
batch whose step may take minutes. Measurements with reservations showed
a selective hunt about 1.15 times slower at p50 and a concurrent broad
hunt about 1.5 times slower; without reservations the broad hunt's p95
was about twice as slow (measured in a cloud container, estimate).

The editor's cost line uses the same model with a 150 ms count deadline.
It stops sooner than the cost guard and shows the corpus size as an upper
bound when the count does not finish.
