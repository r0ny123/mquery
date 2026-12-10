# Livehunt on catalog ids

Livehunt is a standing search that follows the catalog. It does not keep an
index cursor per rule set; it leases new catalog ids instead. This page
explains how that works, including versions and result reuse.

```mermaid
sequenceDiagram
    participant Indexer as Indexer
    participant Catalog as Postgres catalog
    participant Daemon as Livehunt daemon
    participant Engine as YARA-X engine
    participant Results as Matches, diff, webhook

    Indexer->>Catalog: register new file ids
    Daemon->>Catalog: lease ids after the group's last seen id
    Daemon->>Engine: scan the new files in per-set namespaces
    Engine-->>Daemon: verdicts per rule set and file
    Daemon->>Results: store matches, drop retired ones
    Results->>Results: record the pass as a diff
    Results->>Results: POST new matches to the webhook if set
```

## Following the catalog

When a rule set is enabled, a standing job starts after the largest catalog
id of each group, so files already indexed are not scanned again. Every
lease calls the same check: which non-retired ids are newer than the last
id this group has seen? Those ids become an ordinary batch in the
interactive lane. A new group starts after its newest file; to search what
is already there, submit a normal hunt.

All enabled rule sets compile into one ruleset. Each set gets a namespace
derived from its version, so a rule id from an older version is never
reused. Editing a set publishes a new version under an advisory lock, and
every group's progress moves to it. One engine scans a batch for all sets
at once, and its verdicts are split back by namespace.

## Diff and webhooks

A pass records the matches that are new and the ids of files whose matches
went away because they were retired. `GET /api/job/{JOB}/diff` and
`mquery live diff JOB` return them, with a cursor for paging. A webhook
POST goes out for each pass that has new or gone matches, from an outbox
that retries with the same idempotency key. See
[Live hunts](../how-to/livehunt.md) for the URL rules and headers.

A done hunt can also be kept live. It takes one pass when switched on and
another on each published generation, scanning only files added since it
last ran. A sweep-lane hunt cannot be kept live. Cancelling a pass of a
kept hunt turns keep-live off.

## Result reuse

A new hunt may take over the verdicts of an earlier hunt instead of
scanning files again. Reuse needs the same rule plan, the same engine build
and a deterministic rule set. Rules that import time, environment or
unknown modules are excluded. There are no file limits or byte-changing
filter plugins. The newest row of a path wins, and a clean rescan drops an
old match for a file that no longer matches.

A metadata-only edit changes none of that: the plan is the same, so the
earlier verdicts are reused.

In a rerun of a hunt over 1,000 files after 50 more were added, reuse
answered the rerun in 0.18 seconds, against 3.46 seconds for a full scan
of the 1,050 files (measured in a cloud container, estimate). A kept hunt over five rounds
and a 200-file pass produced no differences from a fresh run, using about
107 times fewer bytes and 4.8 times less wall time (measured in a cloud
container, estimate).
