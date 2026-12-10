# How a search runs

This page follows one hunt from submission to its certificate. It is for
contributors who need to know where each step happens.

```mermaid
sequenceDiagram
    participant UI as Web UI or client
    participant API as FastAPI
    participant Admission as Admission and translator
    participant DB as Postgres
    participant Index as ursadb segments
    participant Worker as Scan worker
    participant Canary as Canary auditor

    UI->>API: POST /api/query with a YARA rule
    API->>Admission: compile and translate in a bounded child
    Admission-->>API: errors, warnings, compiled ruleset, index query
    API->>API: refuse full-scan rules unless forced and allowed
    API->>DB: create the hunt, pin each group's index generation, choose a lane
    Worker->>DB: lease the select step
    Worker->>Index: select candidate ids on the pinned generation
    Index-->>Worker: catalog ids whose grams could satisfy the query
    Worker->>DB: write the candidates in batches of up to 50 files
    Worker->>DB: lease a batch
    Worker->>Worker: scan the files with YARA-X in a child process
    Worker->>DB: record verdicts, bytes and CPU time
    DB-->>UI: matches and progress while the hunt runs
    Worker->>DB: the last batch finishes the hunt and builds its certificate
    Canary->>DB: claim the audit of a finished hunt
    Canary->>Index: sample files the index left out
    Canary-->>DB: audit result attached to the certificate
    UI->>DB: GET /api/job/{JOB} and /api/matches/{JOB}
```

## Compilation and translation

Admission compiles the rule once in a child process, bounded by
`yarax.compile_timeout` and `yarax.compile_memory`. The same child asks
`yx2ursa` to turn the YARA-X parser's tree into an index query. The query
may select extra files, but never a file the rule matches. A rule that
cannot be narrowed becomes `{}`, which stands for every file. Slow rules
are refused unless the server allows them and the caller forces them.

The translator only emits a query when its YARA-X build matches the engine
build. An oversized or unavailable translation is dropped as a whole; it
is never shortened. `GET /api/job/{JOB}/translation` shows what it made.

## Lanes and batches

Lanes are off by default (`lanes.enabled` is `false`), and every hunt
then runs in the batch lane, first come first served. With
`lanes.enabled`, the cost guard counts the candidate bytes on the
pinned index and puts the hunt in the interactive, batch or shared sweep
lane. The shares are 0.001 and 0.025 of the indexed bytes by default. A
hunt that scans more than its lane's byte budget moves down a lane. Some
workers of each daemon take interactive steps only, so a selective hunt
does not wait behind a broad one. Broad rules waiting for a sweep share one
scan of the corpus.

Workers lease steps from Postgres. A lease has a deadline and a heartbeat;
a worker that dies loses its step after `queue.lease` seconds and the step
runs again. Each batch holds up to 50 files. The worker reads the bytes,
scans them with YARA-X and records one verdict per file.

## Completion and evidence

A hunt ends as `done` when every file got a verdict, `incomplete` when some
did not, or `cancelled` when asked to stop. Each finished hunt gets a
certificate: the pinned catalog scope and its hash, the rule plan hash, the
engine build hash, the candidate count and digest, the outcome counts and a
coverage check. When `canary.enabled` is true, an auditor thread in each daemon later
scans a sample of files the index left out under a relaxed plan, within
about 10 CPU seconds. Its result is attached to the same certificate.

Related pages: [Search with rules](../how-to/search.md),
[Read and explain results](../how-to/read-results.md) and the
[deep dive on the translator](../deep-dive/translator.md).
