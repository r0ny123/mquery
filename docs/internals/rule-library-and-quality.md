# Rule library and quality

This page explains how rule sets enter mquery from files or git, and how the quality check tests a rule before you trust it. Read it before you change `src/library.py` or `src/quality.py`.

!!! info "In short"
    - Imported files and synced git sources become livehunt rule sets, with every version and its diff kept.
    - The daemon searches the corpus once for each new or changed set; livehunt then matches it against new files.
    - The quality check searches a goodware group for false positives and a family group for misses, within 20 seconds.

## What it does and where it sits

Both are new; the old design had neither. The library feeds [livehunt](livehunt.md): each library file is a livehunt rule set named `<source>/<path>`. The daemon runs syncs and the corpus searches; the web service runs quality checks. How to use them is in [Rule library](../guides/rule-library.md) and [Check a rule](../guides/check-a-rule.md).

## How it works

**Import and sync**

1. `mquery library import` makes one rule set from a `.yar` file, or one per `.yar` and `.yara` file below a directory.
2. An admin adds a git source: an https URL, a branch or commit (default `main`), a path glob (default `*.yar`, where `*` also matches `/`) and an interval in seconds (default 86400; 0 syncs only when asked).
3. A sync fetches the tip shallowly into a fresh bare repository under `library.cache_dir`, within `library.max_bytes` and `library.fetch_timeout`. It reads matching files from git's object store; nothing is checked out, so no hook, filter, LFS or submodule runs, and symlinks are skipped. git runs with no user or system config.
4. At most 10,000 files of at most 1 MiB each are taken. The files whose source changed are saved as one new livehunt version; files gone upstream are deleted. A file that is skipped (a symlink, over 1 MiB or not UTF-8) keeps the rule set it had. A file that is empty or that YARA-X rejects fails alone.
5. The daemon then searches the corpus once for each set it has not searched in its current form. An edit that changes only metadata takes over the last search's results and scans nothing.

**Quality check**

1. `POST /api/yara/quality` (or `mquery check`) runs the rule as hidden searches over `quality.goodware_group` and `quality.family_group`, in the interactive lane.
2. It waits for the searches up to `quality.timeout` seconds, then cancels any still running, and reports the goodware matches and the family files the rule missed, with up to 5 examples of each. Each part that ran has a `complete` field. It is false when time ran out (the answer holds what was found so far), when a configured group does not exist, or when its search could not start. Family misses are listed only when the family search completed, since a file not scanned yet is not a miss. A part with no group configured has only a text line and no `complete` field, so it does not count as incomplete. `mquery check` exits with status 2 when any part is incomplete, unless `--fail-on-hits` found goodware hits, which exits 1 first.
3. At most 4 checks run at once per web process. For a user who may download files, the search behind a family miss is kept for an hour, so `GET /api/job/{id}/explain?file=...` can say which step left the file out.

```mermaid
flowchart LR
    I[Import] --> V[New livehunt version]
    G[Git sync] --> V
    V --> S[One corpus search per changed set]
    V --> L[Livehunt on new files]
    Q[Quality check] --> GW[Goodware group]
    Q --> F[Family group]
```

*Notice that a sync never scans the corpus itself; it saves a version, and the search follows from that.*

## Why it is safer

The library never runs anything from a source: it reads blobs from git's object store with no checkout, no hooks and no user config, under a byte cap and a wall-clock timeout that kills a stalled git. The quality check runs as hidden searches in the interactive lane. `quality.timeout` is how long the request waits for them; after it the check cancels them, writes the summary and cleans up, which takes a little longer. The limits are listed above and in [Configuration](../reference/configuration.md).

## Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| [`library.cache_dir`](../reference/configuration.md) | empty | Where syncs fetch git sources. |
| [`library.max_bytes`](../reference/configuration.md) | `268435456` | Most bytes one sync may fetch. |
| [`library.fetch_timeout`](../reference/configuration.md) | `300` | Seconds one fetch may take. |
| [`quality.goodware_group`](../reference/configuration.md) | empty | Groups of known-good files; empty skips that half. |
| [`quality.family_group`](../reference/configuration.md) | empty | Groups of files the rule should match; empty skips that half. |
| [`quality.timeout`](../reference/configuration.md) | `20` | Seconds a check waits. |

## Design decisions and trade-offs

- **Keep every version.** The history and diff are the only way to explain why a rule's results changed. The storage is small next to the searches a change triggers.
- **Read git objects, never check out.** Nothing from the source repository runs on the server. Hosts on private networks are refused unless `webhook.allow_private_networks` is set, the same rule as for webhooks.
- **A short, bounded check.** The quality check is a preview. With large groups it returns a partial answer, so keep the groups small.

## Edge cases and failure modes

- Skipped file: a symlink, a file over 1 MiB or one that is not UTF-8 is listed under `skipped` in the sync report and keeps the rule set it had.
- Too much to fetch: over 10,000 matching files, or more bytes than `library.max_bytes`, fails the whole sync with a reason in the source's report; nothing is saved.
- Fetch timeout: a git that runs past `library.fetch_timeout` is killed and the sync fails with "git went over library.fetch_timeout".
- Concurrent import: `POST /api/library/import` answers 409 "Another import is running".
- Another user's name: a non-admin import that names another user's rule set is refused with 409; a name taken between that check and the save is listed under `failed`.
- Quality check busy: with 4 checks running in a web process, another gets 503 with `Retry-After: 10`.
- Missing group: a configured goodware or family group that does not exist makes that part incomplete, and `mquery check` exits 2 (or 1 if `--fail-on-hits` found goodware hits).

## Related

- [Rule library](../guides/rule-library.md)
- [Check a rule](../guides/check-a-rule.md)
- [Livehunt](livehunt.md)
- [HTTP API](../reference/api.md)
