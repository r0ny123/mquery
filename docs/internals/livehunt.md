# Livehunt

This page explains the two standing searches: livehunt rule sets, which scan each file added to the catalog, and finished hunts kept live, which take another pass on each new index generation. Read it before you change `src/livehunt.py` or `src/reuse.py`.

!!! info "In short"
    - All enabled livehunt rule sets compile into one versioned rule set, with a namespace per set. Each group has one standing job that follows the catalog by id.
    - An edit patches the changed rules onto the last full build, so it blocks a worker for about 0.13 s instead of several seconds.
    - A hunt kept live reuses its earlier verdicts and scans only files added since it ran.

## What it does and where it sits

Both features are new; the old design had neither. A livehunt job is an ordinary job in the [queue](job-pipeline-and-queue.md), in the interactive lane, whose steps are catalog files instead of index candidates. Results go to Postgres, and to a webhook when one is set (see [Webhooks and exports](webhooks-and-exports.md)). How to use both is in [Run live hunts](../guides/livehunt.md).

## How it works

**Livehunt rule sets**

1. Saving a rule set compiles it with YARA-X first; a rule that does not compile is refused and the current version stays in force.
2. The edit publishes a new version of the combined rule set under an advisory lock. Each set gets a namespace from its id, which is never reused, so a match always says which set made it.
3. A group's standing job starts after the group's newest catalog id, so files already indexed are not scanned again. It then takes new, non-retired catalog files in id order.
4. One shared scanner scans each batch for all enabled sets at once, and verdicts are split back by namespace. A set that times out or fails on a file loses only its own result for that file.
5. An edit of up to a size limit is patched onto the scan process's last full build, which takes a moment. A second process compiles the full build in the background and takes over when it is ready.

**Hunts kept live**

1. `POST /api/job/{id}/live` turns keep-live on for a finished hunt. With it on, the hunt takes one pass over files added since it ran, then one on each generation the indexer publishes.
2. Each pass reuses the earlier verdicts recorded for the same query plan and YARA-X build, and scans only the new files.
3. Each pass records new matches and the files whose matches went away because they were retired. `GET /api/job/{id}/diff` returns them, and a webhook POST is queued if one is set.

```mermaid
sequenceDiagram
    participant I as Indexer
    participant C as Catalog
    participant W as Worker
    participant R as Matches and diff
    I->>C: register new files
    W->>C: lease files after the last one seen
    W->>W: scan for every enabled set
    W->>R: record matches per namespace
    R->>R: queue a webhook POST
```

*Notice that the livehunt follows catalog ids, not the index, so it sees a file as soon as it is registered.*

## Why it is faster

An edit patches only the changed rules onto the last full build, so a worker is not blocked while the whole set recompiles. A kept hunt reuses the verdicts it already has and scans only new files, so a pass reads a small part of what a fresh hunt would.

| Measured | Result |
| --- | --- |
| Rule edit at 14,000 rules | worker blocked 0.13 s instead of 8.8 s for a full compile |
| Chaos: 300 files, 3 workers, 20 `kill -9`, a Postgres restart and a rule edit | 300 outcomes, 0 missing, 0 duplicates |
| Keep-live over 5 rounds and a 200-file pass | 0 differences from a fresh hunt, median 107 times fewer bytes, 4.8 times faster |

All measured in a cloud container (estimate); see [Performance](../concepts/performance.md#livehunt-and-keep-live).

## Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| [`webhook.url`](../reference/configuration.md) | empty | Where new matches are POSTed when a set or kept hunt has no webhook of its own. |
| [`webhook.secret_file`](../reference/configuration.md) | empty | File with the secret that signs each POST. |

## Design decisions and trade-offs

- **Follow catalog ids, not the index.** A rebuild or rollback of the index does not move a livehunt. The cost is that a new rule set does not search files already there; submit a normal hunt for those.
- **One rule set for all sets.** One scanner and one pass per file serve every set. An edit therefore changes a shared object, and all groups move to the new version together.
- **Reuse only what cannot change.** A kept hunt reuses a verdict only for a stored sample, which is written once, and only when the rules use modules whose answers depend on the file alone. A raw path can be written over, so it is always scanned again.

## Edge cases and failure modes

- A step that keeps losing its worker: after three lost leases its files get a `lease_lost` error instead of holding the job up.
- Cancelling a pass of a kept hunt turns keep-live off. A hunt in the sweep lane cannot be kept live.
- A hunt whose matches predate catalog ids cannot be kept live (409, "run it again"), since a pass could not drop its matches of retired files. One kept live by an older release stops being live at its next pass, with a warning in the log.
- A pass that ends incomplete is taken again from the same point, so a generation published while it ran is not skipped.
- A webhook that is down does not block a pass; the POST waits in the outbox and is retried.

## Related

- [Run live hunts](../guides/livehunt.md)
- [Webhooks and exports](webhooks-and-exports.md)
- [Job pipeline and queue](job-pipeline-and-queue.md)
- [Performance](../concepts/performance.md#livehunt-and-keep-live)
