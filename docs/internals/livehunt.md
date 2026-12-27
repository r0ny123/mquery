# Livehunt

This page explains the two standing searches: livehunt rule sets, which scan each file added to the catalog, and finished hunts kept live, which take another pass when the catalog has grown past their last one. Read it before you change `src/livehunt.py` or `src/reuse.py`.

!!! info "In short"
    - All enabled livehunt rule sets compile into one versioned rule set, with a namespace per set. Each group has one standing job that follows the catalog by id.
    - An edit patches the changed rules onto the last full build, so it blocks a worker for about 0.13 s instead of several seconds.
    - A hunt kept live scans only catalog ids past its last pass; a separate hunt can reuse an earlier hunt's verdicts for files that have not changed.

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

1. `POST /api/job/{id}/live` turns keep-live on for a finished hunt. Turning it on starts a pass if the catalog has ids above the hunt's floor. After that, each published generation is checked: a pass starts if the generation changed and the catalog's newest id is above the floor.
2. A pass scans only catalog ids above the floor, up to the catalog's newest id when it starts, which becomes the next floor. A pass that ends incomplete runs again from its previous floor at the next check that qualifies. This is a position in the catalog, not reuse of verdicts: a file below the floor is not scanned again, stored sample or raw path.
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

An edit patches only the changed rules onto the last full build, so a worker is not blocked while the whole set recompiles. A kept hunt scans only files past its floor, so a pass reads a small part of what a fresh hunt would.

| Measured | Result |
| --- | --- |
| Rule edit at 14,000 rules | worker blocked 0.13 s instead of 8.8 s for a full compile |
| Chaos: 300 files, 3 workers, 20 `kill -9`, a Postgres restart and a rule edit | 300 outcomes, 0 missing, 0 duplicates |
| Keep-live over 5 rounds and a 200-file pass | 0 differences from a fresh hunt, median 107 times fewer bytes, about 4 times faster |

All measured in a cloud container (estimate); see [Performance](../concepts/performance.md#livehunt-and-keep-live).

## Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| [`webhook.url`](../reference/configuration.md) | empty | Where new matches are POSTed when a set or kept hunt has no webhook of its own. |
| [`webhook.secret_file`](../reference/configuration.md) | empty | File with the secret that signs each POST. |

## Design decisions and trade-offs

- **Follow catalog ids, not the index.** A rebuild or rollback of the index does not move a livehunt. The cost is that a new rule set does not search files already there; submit a normal hunt for those.
- **One rule set for all sets.** One scanner and one pass per file serve every set. An edit therefore changes a shared object, and all groups move to the new version together.
- **Two mechanisms, kept apart.** A kept hunt moves forward through catalog ids, as above. A separate hunt can reuse the verdicts of an earlier one, for stored samples, which are written once, and for raw files that still have the size and times they were registered with, given the same plan, YARA-X build and verdict settings, and rules whose modules depend on the file alone. A file limit, a server YARA limit or a plugin turns that reuse off. A raw file whose change time moved is scanned again. A search that reads every file, sent again while the first one is still being certified, waits for that certificate for up to 30 seconds, or half of [`queue.job_timeout`](../reference/configuration.md) if that is less, and then reuses it.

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
