# Certificates and canaries

This page explains the two records a finished hunt leaves behind. A
certificate proves which files were in scope and what the scan did with them.
A canary checks the other side, the files the index left out.

> In short
> - The certificate stores counts and digests, not a list of every file id.
> - Verification replays the scope from the recorded pins and counts.
> - The canary runs only when enabled, when exclusions exist and when coverage passed.

## What it does and where it sits

A hunt certificate is attached to a finished hunt and can be read on its job
page. The canary is a separate audit job in the same group. In the
[architecture picture](../concepts/architecture.md) both sit after the scan
workers: the workers report outcomes, and the certificate and canary consume
those outcomes rather than taking part in the search.

## Before and now

| Component | Before | Now |
| --- | --- | --- |
| Scope proof | A full list of selected ids | Coverage counts and a sha256 digest of candidate ids |
| Engine identity | Not recorded | Rule plan hash and engine build hash in the certificate |
| Excluded files | Assumed safe by construction | Sampled and scanned under a relaxed plan when the canary is on |
| Audit draw | Uniform over excluded ids | Relaxed draw, so files near a gram boundary can still be found |
| Audit control | No budget | 10 CPU s, 32 files, 16 MiB cap, one auditor per group |

| What changed | Why it matters | Evidence |
| --- | --- | --- |
| Digest instead of id list | A certificate stays small enough to keep and replay | Candidate ids hashed in ascending order |
| Build hash recorded | A verdict can be tied to the engine that made it | Certificate holds the engine build hash |
| Relaxed canary draw | Finds exclusions a uniform sample misses | 13 of 13 planted faults found, against 0 of 13 with uniform sampling |
| Bounded audit | One group cannot starve its workers | 10 CPU s and 32 files per audit |

## How it works

1. When the hunt finishes, the scope is pinned: the time of the pin, the
   manifest hash, the catalog row count, the rows rechecked and retired, and
   the count and digest of files not indexed.
2. The candidate count and a sha256 digest of the distinct candidate ids in
   ascending order are recorded. The `candidate_digest` field is a fingerprint,
   not a list. Sweep members have no digest, because their candidates come from
   a shared pass.
3. The rule plan hash, the engine build hash and the outcome counts are added.
   Files whose verdicts were taken over from an earlier hunt count as reused,
   not scanned again.
4. A verification replays the scope from the pins and checks the counts and
   digest. It does not re-list every id.
5. When `canary.enabled` is true, a hunt with excluded files and a passing
   coverage check queues one audit. The auditor draws from the excluded ids and
   scans them with a relaxed plan.

```mermaid
flowchart TB
    A[Hunt finishes] --> B[Pin the catalog scope]
    B --> C[Count candidates and digest their ids]
    C --> D[Record plan and engine build hashes]
    D --> E[Count verdict outcomes]
    E --> F{Coverage check passes?}
    F -->|yes| G[Certificate: coverage verified]
    F -->|no| H[Certificate: coverage not verified]
    G --> I{Canary enabled with exclusions?}
    H --> I
    I -->|yes| J[Relaxed draw within budget]
    J --> K[Attach complete, partial or miss]
    I -->|no| L[No audit]
```

## Why it is safer

The canary is the part that checks the index, so its draw matters more than its
size. On 4,051 Malpedia files with planted exclusions, a relaxed plan found 13
of 13 faults, while a uniform sample found 0 of 13, measured in a cloud
container (estimate). Method: hold-out with planted excluded matches;
corpus: 4,051 Malpedia files; box: cloud container. See
[Performance](../concepts/performance.md).

The search near a gram boundary is widened on purpose. A file just outside a
recorded gram can still match, so the relaxed plan gives the canary a chance to
see it. Listing excluded ids is capped, and above that cap the auditor probes
random ids inside a 0.5 CPU s budget. The whole audit stays within about 10 CPU
s. That bound, plus one auditor per group under a lock, keeps the check from
competing with real scans.

## Configuration

| Setting | Default | When to change |
| --- | --- | --- |
| `canary.enabled` | `false` | Turn on when the index exclusions need an independent check and the extra CPU is acceptable. |

The setting is read when a process starts. The full key list is in
[Configuration](../reference/configuration.md), and the certificate is shown
through [HTTP API](../reference/api.md).

## Design decisions and trade-offs

A digest keeps the certificate small and still lets verification detect a
changed candidate set. The trade-off is that it cannot tell you which id
changed; for that you need a fresh hunt and its explain view.

The canary is off by default because it spends CPU on files the index said to
skip. Turning it on gives coverage of exclusions in exchange for a bounded
amount of extra work and a small chance of a partial result.

One auditor per group, guarded by a lock, avoids many groups of workers
scanning the same excluded sample at once. The price is that a large group may
wait for its turn.

## Edge cases and failure modes

- A draw that cannot finish its share of the time budget is recorded as
  `partial`, not as a clean pass.
- An audit that cannot run is retried up to three times and then shown as
  `unavailable`. It never claims coverage it did not check.
- A match in the sample is recorded as a `miss` with the certificate, and the
  job page warns that the index excluded a matching file. A later reply from an
  earlier audit cannot erase that miss; outcomes are appended by generation,
  not overwritten.
- When the CPU budget runs out, the auditor stops at the files already scanned
  and reports the limit it hit.
- Sweep members carry no candidate digest, so verification relies on their
  coverage counts and outcome counts instead.

## Related

- [Performance](../concepts/performance.md)
- [Configuration](../reference/configuration.md)
- [HTTP API](../reference/api.md)
- [Read results guide](../guides/read-results.md)
