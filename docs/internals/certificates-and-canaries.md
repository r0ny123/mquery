# Certificates and canaries

This page explains the two records a finished hunt can carry. The certificate says which files were in scope and what happened to them. The canary checks the other side: a sample of the files the index left out. Read it before you change `src/huntcertificate.py`, `src/huntcanary.py` or `src/lib/canaryplan.py`.

!!! info "In short"
    - A certificate holds counts and a sha256 digest of the candidate ids, not a list of them, and can be checked again later.
    - With `canary.enabled`, a certified hunt that excluded files queues an audit for each eligible worker group, again on each pass of a hunt kept live: a sample of excluded files is scanned with a widened plan.
    - An audit has a budget of 10 CPU seconds and 32 files; on 4,051 Malpedia files it found 13 of 13 planted faults.

## What it does and where it sits

Both are new; the old design recorded neither. The certificate is written after a hunt ends `done`, as a separate step that can fail without failing the hunt, and is shown on its job page. The canary is a separate audit that runs afterwards in the same group, one at a time per group. How to read both is in [Read results](../guides/read-results.md).

## How it works

**Certificate**

1. The hunt's scope is recorded from its pins: when the pin was taken, the generation's manifest hash, the catalog row count, the rows rechecked and retired, and the count and digest of files not yet indexed.
2. The candidate count is recorded with `candidate_digest`, a sha256 over the distinct candidate ids in ascending order. A hunt in a shared sweep has no digest, because its candidates came from the shared pass.
3. The rule plan hash, the YARA-X build hash and the outcome counts are added. Files answered from an earlier hunt's results count as reused.
4. A later check replays the scope from the pins and compares counts and digest; it does not need a stored list of ids.

**Canary**

1. After a hunt, or a pass of a hunt kept live, ends `done`, mquery tries to write its certificate. If `canary.enabled` is on, coverage was verified and the index excluded files, it also adds a pending audit for each group that was pinned to a generation and not read in full. A member of a shared sweep and a hunt whose plan is a full scan get none, and an audit that cannot be set up is left out without failing the certificate. The result of an audit of an earlier pass is not attached once a later pass has started; a miss it found is still logged.
2. The auditor widens the hunt's index plan: it admits every file the plan admits, plus files one gram, one branch of a threshold, a `near` or a size step away. A fault in the index or the translator is most likely to drop exactly those files.
3. It draws up to 32 excluded files that the widened plan admits, reads at most 16 MiB of each and scans them with the hunt's rules, within 10 CPU seconds.
4. The result is attached to that group's entry in the certificate: `complete`, `partial` when the budget ran out, `miss` when an excluded file matched, or `unavailable` with a reason.
5. A `miss` also revokes the plan's earlier results on that group (see below).

```mermaid
flowchart LR
    H[Hunt or pass certified] --> C[Certificate]
    C --> E{"Canary on, coverage verified, files excluded, not a sweep member or full scan?"}
    E -->|no| N[No audit]
    E -->|yes| G[One pending audit per pinned group]
    G --> P[Widen the plan]
    P --> D[Draw up to 32 excluded files]
    D --> S[Scan within 10 CPU s]
    S --> R[complete, partial, miss or unavailable]
```

*Notice that the canary only scans files the hunt skipped; it never repeats the hunt.*

**Revocation**

A miss proves the index left out a file the plan matches on that group, so the results earlier searches left there cannot be trusted. mquery records a revocation for the rule plan, YARA-X build, translator build, index salt and group, at the next place in the order in which results close. A search that selects after that reuses nothing from that ledger on the group, and none of it closes again; a search that selected before keeps what it counted. A rerun of the same rule therefore scans the files itself. A new ledger starts when the translator, the build or the index salt changes. An audit uses the index salt its pass recorded, not the running one.

## Why it is safer

A fault in the index or the translator shows up as a file the index left out that should have matched. A uniform sample of excluded files rarely contains such a file; the widened plan draws from the files one step from the plan's edge, where such faults land. On 4,051 Malpedia files with planted index faults, the widened draw found 13 of 13 faults and a uniform draw over all excluded files found 0 of 13. See [Performance](../concepts/performance.md#translation-and-correctness).

## Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| [`canary.enabled`](../reference/configuration.md) | `false` | Audit finished hunts that excluded files. |

## Design decisions and trade-offs

- **A digest, not a list.** The certificate stays small and still shows whether the candidate set changed. It cannot say which id changed; for that, run the hunt again and compare.
- **A widened draw, not a uniform one.** Index faults drop files close to what the plan admits, so sampling there finds them; a uniform sample over millions of excluded files almost never does.
- **Off by default.** The audit spends CPU on files the index said to skip. The budget keeps it small, and one auditor per group keeps it from competing with real scans.

## Edge cases and failure modes

- Listing the excluded files is bounded at 65,536 ids and 3 seconds of database time. Past that, the auditor tries random ids for at most 0.5 CPU seconds.
- An audit that reports `unavailable`, for example because the pinned generation is gone, is stored as it is and not retried. An attempt that fails without a report, such as a crash, is retried; after 3 such attempts the group is recorded as `unavailable`, "failed 3 times without a report". An audit never reports coverage it did not check.
- A worker with file filter plugins cannot audit; the result is `unavailable`.
- A miss is permanent for its ledger: revocations are never lifted. The upgrade that added them revokes the ledgers of misses recorded before it. See [Upgrade](../guides/upgrade.md).

## Related

- [Read results](../guides/read-results.md)
- [Rule translator](rule-translator.md)
- [Index client](index-client.md)
- [Configuration](../reference/configuration.md)
