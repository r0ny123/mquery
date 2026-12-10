# Certificates and canaries

A hunt certificate is the evidence that a finished hunt scanned what it
was supposed to scan. The canary checks the other side: files the index
left out. This page describes both.

```mermaid
flowchart TD
    A[Hunt finishes] --> B[Pin the catalog scope]
    B --> C[Hash the query plan and engine build]
    C --> D[Count candidates and digest their ids]
    D --> E[Count verdict outcomes]
    E --> F{Coverage check passes?}
    F -->|yes| G[Certificate: coverage verified]
    F -->|no| H[Certificate: coverage not verified]
    G --> I{Canary enabled with exclusions?}
    H --> I
    I -->|yes| J[Draw a sample of excluded files]
    J --> K[Scan under a relaxed plan within a CPU budget]
    K --> L[Attach complete, partial, unavailable or miss]
    I -->|no| M[No audit]
```

## What a certificate holds

Version 1 records the time of the scope pin, the manifest hash, the number
of catalog rows, when raw paths were rechecked, retired rows, the count and
digest of files not indexed, the candidate count, and a SHA-256 digest of
the distinct candidate ids in ascending order. It also holds the rule plan
hash, the engine build hash, the outcome counts and a coverage check.

The ids digest is a fingerprint, not a list. Replaying a certificate
checks the catalog scope and the counts; it does not re-list every id.
Sweep members have no candidate digest, because their candidates come from
a shared pass. When a hunt takes over verdicts from an earlier hunt, those
files are counted as `reused` rather than scanned again.

## The canary auditor

The canary is off by default (`canary.enabled`). When it is on, a hunt
with excluded files and a passing coverage check queues one audit. The
auditor draws a sample of files the index left out and scans them with a
relaxed version of the query, so files near a gram boundary can still be
found. The draw uses a reservoir of 32 files per group and skips files
over 16 MiB. Listing excluded ids is capped at 65536 ids or 3 seconds;
above that the auditor probes random ids within a 0.5 CPU second budget.

The whole audit stays within about 10 CPU seconds. An audit that cannot
complete is retried up to three times and then shown as `unavailable`.
A draw that runs out of its share of the time budget is `partial`. A match
in the sample is `miss` and is recorded with the certificate; the job page
then warns that the index excluded a matching file. One auditor runs per
group, guarded by an advisory lock, and polls every 10 seconds.

In a held-out check on 4051 files, a relaxed plan found all 13 planted
excluded matches and a uniform sample found none (measured in a cloud
container, estimate).
