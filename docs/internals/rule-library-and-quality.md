# Rule library and quality

This page explains how rule sets enter mquery and how a rule is checked before
it is trusted. The library imports files or syncs git sources and keeps every
version. The quality check searches a known-good group and a known-family group
to report false positives and missed families.

> In short
> - A file import or a git sync creates rule set versions with a diff between them.
> - A git source defaults to branch main, glob *.yar and an interval of 86400 seconds.
> - The quality check uses `goodware_group` and `family_group`, waits 20 s and runs at most 4 at once.

## What it does and where it sits

The library is a store of rule sets, each with its own history and search. A
change to a set is searched once over the corpus and picked up by livehunt for
new files. The quality check is a separate tool that runs a candidate rule
against two groups. In the
[architecture picture](../concepts/architecture.md) both sit in the web service
and hand searches to the queue.

## Before and now

| Component | Before | Now |
| --- | --- | --- |
| Rule source | Local files on disk | Imported files and synced git sources |
| History | No stored versions | Each change saved as a version with a source diff |
| Updates | Copy files by hand | Branch, glob and interval, with a sync command |
| Check | Read the rule and guess | Search goodware and family groups and count hits and misses |
| Access | Editor only | API endpoints and `mquery check` on the CLI |

| What changed | Why it matters | Evidence |
| --- | --- | --- |
| Versions per set | A bad change can be identified and rolled back | History view shows who saved each version |
| Bounded git sync | One source cannot consume the whole disk | 10,000 files per source, 1 MiB per file |
| Two-sided quality check | False positives and missed families are both visible | Reported as goodware hits and family misses |
| Concurrent cap | Checks cannot crowd out ordinary hunts | At most 4 checks per web process |

## How it works

1. `mquery library import FILE` makes one rule set from a `.yar` file. A
   directory adds every `.yar` and `.yara` file below it, named by its path in
   that directory. Empty sets and sets YARA-X rejects are listed as failed.
2. An admin adds a git source with an https URL, a branch or commit, a path glob
   and an interval. The defaults are branch `main`, glob `*.yar` and 86400
   seconds; 0 means sync only when asked.
3. A sync is shallow and reads files straight from git's object store. No hooks,
   filters, submodules or LFS objects run, and symlinks are skipped. One sync
   takes at most 10,000 files, 1 MiB per file and 256 MiB in total.
4. Each new or changed set is saved as a version and searched once over the
   corpus. The history view lists every version and the diff of its source. A
   metadata-only edit takes over the last search's results instead of scanning
   again.
5. The quality check takes a rule and optional family groups. It searches the
   configured goodware group for false positives and the family group for
   misses, waits up to `quality.timeout` and reports what it found.

```mermaid
flowchart LR
    A[Import file] --> B[Saved rule set version]
    C[Git sync] --> B
    B --> D[Search over corpus]
    B --> E[History and diff]
    B --> F[Livehunt picks up new files]
    G[Quality check] --> H[Goodware group]
    G --> I[Family group]
    H --> J[Hits and misses report]
    I --> J
```

## Why it is safer

The quality check looks in both directions. A match in the goodware group is a
false positive; a file in the family group that the rule misses is a recall
gap. The check reports counts per rule, a short text line and the first examples
of each, so a rule can be judged before it is put into a standing search.

With `family_group` named, a user who may download files also gets the search
of a family miss, kept until their next check or an hour. That lets
`GET /api/job/{JOB}/explain?file=FILE` say which step left the file out.
Check searches run in the interactive lane and stay out of job lists, so these
groups should be small.

The git fetch is deliberately narrow. Reading the object store directly avoids
running code from the source repository, and the file and byte caps bound what
a single sync can do. Private hosts are refused unless
`webhook.allow_private_networks` is set.

## Configuration

| Key | Default | When to change |
| --- | --- | --- |
| `library.cache_dir` | empty | Put sync checkouts on a disk with room for one full source. |
| `library.max_bytes` | `268435456` (256 MiB) | Raise for a large source, lower to bound disk use. |
| `library.fetch_timeout` | `300` | Raise for a slow host. |
| `quality.goodware_group` | empty | Name the groups of known-good files; empty turns that half off. |
| `quality.family_group` | empty | Name the groups of files a rule should match. |
| `quality.timeout` | `20` | Seconds a check waits before reporting what it has so far. |

An admin adds git sources through `mquery library source` and the API. The keys
are listed in [Configuration](../reference/configuration.md) and the endpoints
in [HTTP API](../reference/api.md).

## Design decisions and trade-offs

Every change is saved as a version rather than overwriting a set, because the
history and diff are the only way to explain why a rule's results changed. The
extra storage is small compared with the searches it triggers.

A sync searches each changed set once instead of using livehunt alone. That
gives a complete view of the corpus at the time of the change, at the cost of a
search per version. A metadata-only edit reuses results, since the rule plan is
unchanged.

The quality check is a bounded preview, not a certification. It waits a fixed
20 seconds and reports what it found by then, so a large group gives a partial
answer. Keeping the groups small is the trade-off for a fast check.

## Edge cases and failure modes

- An empty set or one YARA-X rejects is listed as failed. The other sets in the
  same import are still saved.
- A sync that takes too many files, too many bytes or too long is given up, and
  the source keeps its previous state.
- A git URL on a private or loopback address is refused unless explicitly
  allowed, so a source cannot reach services inside the network.
- A check that runs out of its 20 s window answers with `complete` set false and
  the hits and misses found so far.
- With either group empty, that half of the check is skipped and the report
  contains only the other side.

## Related

- [Rule library guide](../guides/rule-library.md)
- [Check a rule guide](../guides/check-a-rule.md)
- [Configuration](../reference/configuration.md)
- [HTTP API](../reference/api.md)
