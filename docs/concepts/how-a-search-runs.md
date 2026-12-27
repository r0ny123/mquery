# How a search runs

This page follows one hunt from `POST /api/query` to the certificate written when it finishes. It is for contributors who need to know where each step happens.

```mermaid
sequenceDiagram
    actor You
    participant API as Web and API
    participant DB as Postgres
    participant Worker as Scan worker
    participant Index as ursadb segments

    You->>API: POST /api/query with a YARA rule
    API->>API: compile and translate in a bounded child
    API->>DB: create hunt, pin generation, choose lane
    Worker->>DB: lease the select step
    Worker->>Index: select candidate ids
    Index-->>Worker: candidate ids
    Worker->>DB: write batches of files
    loop until no batch is left
        Worker->>DB: lease a batch
        Worker->>Worker: scan with YARA-X
        Worker->>DB: record verdicts, bytes, CPU time
    end
    Worker->>DB: finish the hunt, write its certificate
```

*Notice that the web service and the worker never talk to each other: every hand-off goes through Postgres.*

With the canary on, a certified hunt that excluded files can then be audited, once for each eligible worker group:

```mermaid
sequenceDiagram
    participant DB as Postgres
    participant Canary as Canary auditor
    participant Index as ursadb segments

    Canary->>DB: claim a pending audit of its group
    Canary->>Index: sample files the index left out
    Canary->>Canary: scan the sample with the hunt's rules
    Canary->>DB: attach the result to the group's entry in the certificate
```

*Notice that the audit runs after the hunt and only reads files the hunt skipped.*

## The walk

1. Submit. You send the rule to `POST /api/query`, or use the web UI, which sends the same request. The [web service](../internals/web-and-api.md) is the only entry point for a hunt.
2. Compile and translate. [Admission](../internals/admission-and-lanes.md) compiles the rule in a child process bounded by time and memory. The same child then runs the [translator](../internals/rule-translator.md), which parses the rule again with the YARA-X parser and builds the index query. The query may select extra files, but it never excludes a matching file.
3. Accept or refuse. A rule with no byte literal is slow: size bounds alone narrow it only by size, and with nothing it selects every file. An unavailable or oversized translation is not shortened; the hunt falls back to a full scan. A slow rule or a full scan is refused unless the server allows it and the caller forces it.
4. Create the job. The web service writes the job and one select step per dataset to the `jobdelivery` table, pins the current segment generation for each group and chooses a lane. The lanes are interactive, batch and sweep, in that priority order. The [job pipeline](../internals/job-pipeline-and-queue.md) owns this step.
5. Select. A worker leases the select step from Postgres and runs the index query on the pinned segments. The [index client](../internals/index-client.md) returns catalog ids whose grams could satisfy the query. Files added after that generation are not in it yet, so they are all candidates. Pinning the generation means a newer index cannot affect this hunt.
6. Batch. The worker writes those candidates back to Postgres in batches of up to 100 files. A small select is cut into up to one batch per live worker instead, each with at least 8 MiB of files, so all workers share it. When 6,400 files or more are left to scan, a batch takes up to 400 small files and ends once it holds at least 100 files and 16 MiB. A search that reads every file starts in the submission: its first batches go out before any worker selects, and the later ones are sized for about 0.1 seconds of scanning each. At most the first 128 batches are queued and the rest wait, so a later hunt does not queue behind all of them.
7. Scan. The worker leases a batch, reads each file once and scans the bytes with YARA-X in a child process. It records one verdict per file, plus bytes and CPU time. See [scan workers](../internals/scan-workers.md).
8. Report progress. Matches and counts become visible while the hunt runs. A broad rule waiting in the sweep lane shares one pass over the collection with other waiting rules; each hunt still counts its own candidates.
9. Finish. When every candidate has a verdict the hunt is `done`. If some files could not be scanned, after a timeout or a read error, it is `incomplete`, so a missing result is never shown as no match. The last batch triggers the [certificate](../internals/certificates-and-canaries.md): coverage counts and sha256 digests, not the full file list.
10. Audit. When canaries are enabled and the hunt is eligible, each pinned group that the index narrowed gets a pending audit. That group's auditor thread claims it and samples files the index left out under a relaxed plan. Each result is attached to the same certificate. A sweep member or a full-scan hunt is not audited.
11. Read. You fetch matches and the job record through the API, along with the translation and the explanation of why each file was or was not a candidate.

## Related

- [Certificates and canaries](../internals/certificates-and-canaries.md)
- [Admission and lanes](../internals/admission-and-lanes.md)
- [Job pipeline and queue](../internals/job-pipeline-and-queue.md)
- [Architecture](architecture.md)
