# Livehunt on catalog ids

This page explains the standing search that follows new samples. Livehunt does
not keep an index cursor per rule set. It leases catalog ids that appeared
after the ones it last saw, and it works the same on an in-place collection and
on a sample store.

> In short
> - Every enabled rule set compiles into one versioned ruleset with a namespace per set.
> - Each group leases the non-retired ids newer than its last seen id and scans them as an ordinary batch.
> - A done hunt can be kept live, taking one pass on each published index generation.

## What it does and where it sits

A livehunt rule set watches the catalog, so files added later are searched
without submitting a new hunt. In the
[architecture picture](../concepts/architecture.md) it sits beside the indexer
and the worker queue: the indexer adds ids to the catalog, and the livehunt
daemon leases them into the interactive lane. Results go to Postgres and, when
configured, to a webhook.

## Before and now

| Component | Before | Now |
| --- | --- | --- |
| Position tracking | One index cursor per rule set | One last-seen catalog id per group |
| Compilation | Recompile the whole ruleset on an edit | Delta compile; an edit blocks one worker briefly |
| Namespaces | One namespace for all rules | One namespace per rule set and version |
| New generations | Rescan by hand | A kept hunt takes one pass per published generation |
| Change feed | Poll results for differences | A recorded diff with new and gone matches |

Legend: solid boxes take part in a scan, and the hatched box is the catalog of
ids that drives it. Both layouts are lease, scan, then report.

| What changed | Why it matters | Evidence |
| --- | --- | --- |
| Catalog ids instead of cursors | No cursor to lose when the index is rebuilt | 300 files, 20 kills and a database restart: 300 outcomes, 0 missing, 0 duplicates |
| Delta compile | An edit does not stall a worker for seconds | 0.13 s block at 14,000 rules instead of 8.8 s for a full compile |
| Keep-live on each generation | Old verdicts reused instead of files rescanned | 107x fewer bytes and 4.8x faster across 5 rounds and a 200-file pass |
| Recorded diff and webhook | Downstream systems see only what changed | One POST per pass with new or gone matches |

![A hunt becomes query IR, the index returns candidates, and a leased step scans them with YARA-X](../img/deep-dive-hunt.svg)

*Notice that the scan is a separate step: keeping a hunt live reuses that step on each published generation.*

## How it works

1. When a rule set is enabled, the daemon starts its group after the largest
   catalog id, so files already indexed are not scanned again.
2. Every lease asks for non-retired ids newer than the group's last seen id.
   Those ids become an ordinary batch in the interactive lane.
3. All enabled sets compile into one ruleset. Each set gets a namespace derived
   from its version, so a rule id from an older version is never reused. One
   engine scans the batch for all sets at once and verdicts are split back by
   namespace.
4. An edit publishes a new version under an advisory lock. Only the changed
   rules are compiled, and every group's progress moves to the new version.
5. A pass records new matches and the ids whose matches went away because a
   file was retired. `GET /api/job/{JOB}/diff` and `mquery live diff JOB` return
   them, and a webhook POST goes out through an outbox with the same idempotency
   key.

```mermaid
sequenceDiagram
    participant Indexer as Indexer
    participant Catalog as Postgres catalog
    participant Daemon as Livehunt daemon
    participant Engine as YARA-X engine
    participant Results as Matches, diff, webhook

    Indexer->>Catalog: register new file ids
    Daemon->>Catalog: lease ids after the group's last seen id
    Daemon->>Engine: scan new files in per-set namespaces
    Engine-->>Daemon: verdicts per rule set and file
    Daemon->>Results: store matches, drop retired ones
    Results->>Results: record the pass as a diff
    Results->>Results: POST new and gone matches if a webhook is set
```

## Why it is faster and safer

Reusing verdicts instead of scanning files again is the main saving. A kept
hunt over 5 rounds and a 200-file pass produced 0 diffs against a fresh hunt,
with a median of 107x fewer bytes and 4.8x less wall time, measured in a cloud
container (estimate). Method: compare kept hunt against a fresh full hunt;
corpus: 5 rounds plus a 200-file pass; box: cloud container. See
[Performance](../concepts/performance.md).

An edit must not stall the worker holding the engine. In a 14,000-rule ruleset,
a full compile blocked a worker for 8.8 s, while the delta path blocked it for
0.13 s, measured in a cloud container (estimate). Method: timed the compile
block on a worker; corpus: 14,000 rules; box: cloud container. See
[Performance](../concepts/performance.md).

Durability comes from the catalog lease, not from a local cursor. Under chaos
with 300 files, 3 workers, 20 kill signals, a database restart and a rule edit,
the daemon produced 300 cursor positions and 300 outcomes with 0 missing and 0
duplicates, measured in a cloud container (estimate). Method: chaos stress;
corpus: 300 files; box: cloud container. See
[Performance](../concepts/performance.md). A new group starts after its newest
file, so to search what is already there you submit a normal hunt.

## Configuration

| Setting | Default | When to change |
| --- | --- | --- |
| `webhook.url` | empty | Set the destination for new and gone matches of rule sets that have no webhook of their own. Empty sends nothing. |
| `webhook.secret_file` | empty | Point at a file holding the signing secret when the receiver verifies HMAC-SHA256. |

Only an admin can set a webhook URL when keeping a hunt live. The signing and
retry rules are covered on [Webhooks and exports](webhooks-and-exports.md), and
the keys are listed in [Configuration](../reference/configuration.md).

## Design decisions and trade-offs

Tracking catalog ids rather than index positions means a rebuild or a rollback
does not disturb a standing search. The cost is that a brand new group starts
after its newest file and misses what is already there, which is why a normal
hunt is still needed for a first pass.

One versioned ruleset with a namespace per set keeps a single engine loaded.
An edit changes a shared object, so all groups move to the new version together
instead of drifting apart. We chose that over one engine per set, which would
cost more memory.

A kept hunt can only take over verdicts when the rule plan, engine build and
rule set are deterministic. Rules that read time, environment or unknown
modules are excluded, because their old answers would not be safe to reuse.

## Edge cases and failure modes

- Cancelling a pass of a kept hunt turns keep-live off. A sweep-lane hunt
  cannot be kept live at all.
- A missing or slow webhook does not block the pass. The POST stays in the
  outbox and is retried with the same idempotency key.
- A retired file whose matches went away appears in the diff as gone. It is not
  reported as a new match on a later pass.
- A rule that cannot be compiled leaves the previous version in force. The
  new version is only published after a successful delta compile.

## Related

- [Live hunt guide](../guides/livehunt.md)
- [Performance](../concepts/performance.md)
- [Webhooks and exports](webhooks-and-exports.md)
- [HTTP API](../reference/api.md)
