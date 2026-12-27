# Architecture

This page shows the parts of mquery and how they fit together. Read it first if you want a map of the system before following one search through it.

!!! info "In short"
    - The web service accepts rules and Postgres holds the queue, results and catalog.
    - Daemon workers lease steps, ask the index for candidates and scan those files with YARA-X.
    - The indexer writes new segments and publishes them as generations; a search pins one generation.

![The mquery components: web UI and API, Postgres queue and catalog, daemon scan workers, the indexer, immutable ursadb segments and the sample store, with arrows labelled by what flows between them](../img/architecture.svg)

*Notice that every path between the web service and the workers goes through Postgres. The workers read segments and sample bytes, but they never coordinate with each other directly.*

<a id="parts"></a>

## Components

| Component | Runs as | What it does | More |
|---|---|---|---|
| Web and API | the `web` service | Serves the UI and HTTP API, checks submitted rules and creates jobs | [Web and API](../internals/web-and-api.md) |
| Admission and lanes | in the web service | Refuses rules that cannot be narrowed and picks a lane | [Admission and lanes](../internals/admission-and-lanes.md) |
| Translator | a child process with time and memory limits | Turns the parsed rule into an index query | [Rule translator](../internals/rule-translator.md) |
| Queue and catalog | Postgres | Holds jobs, leases, matches, settings and indexed file records | [Job pipeline and queue](../internals/job-pipeline-and-queue.md) |
| Scan workers | `mquery-daemon --scale N` | Lease steps, select candidates and scan with YARA-X | [Scan workers](../internals/scan-workers.md) |
| Index client | in workers and the web service | Runs queries against the pinned segments | [Index client](../internals/index-client.md) |
| Indexer | `mquery-indexer run` | Adds files, merges segments and publishes generations | [Add samples](../guides/add-samples.md) |
| Sample store | files on disk | Keeps the bytes that get scanned, grouped into packs | [Sample store](../internals/sample-store.md) |
| Livehunt | a standing job per group | Scans each newly added file with the saved livehunt rules | [Livehunt](../internals/livehunt.md) |
| Certificates | written at job end | Records coverage counts and digests for a finished hunt | [Certificates and canaries](../internals/certificates-and-canaries.md) |
| Auth and roles | web middleware | Decides who can submit, read and export | [Auth and roles](../internals/auth-and-roles.md) |
| Rule library | web service (import, quality check), daemon (git sync, corpus search) | Imports and versions rule sets and runs quality checks | [Rule library and quality](../internals/rule-library-and-quality.md) |
| Webhooks and exports | daemon (POSTs), web service (exports) | Sends notifications and writes result files | [Webhooks and exports](../internals/webhooks-and-exports.md) |

There is no separate message broker. A worker takes a step from Postgres with a lease and keeps it alive with a heartbeat. The parent daemon returns the steps of a worker that dies, so a crash does not lose a job.

With lanes on, small hunts run in the interactive lane and broad ones wait in the shared sweep lane. A sweep reads the collection once for all the waiting rules, and only reads a file if at least one rule's index query selected it. Without lanes every hunt is in the batch lane, first come first served. The byte shares and the lane order are described in [Admission and lanes](../internals/admission-and-lanes.md).

## How a search runs

A hunt goes from the web service through Postgres to the workers and back; [How a search runs](how-a-search-runs.md) follows it step by step.

## Why the index never hides a match

The index only decides which files to skip. It checks conditions every match must meet: grams a match must contain, combined with and, or and min-of, and file size bounds. A file is skipped only when it fails them, and YARA-X makes the final decision on the file bytes. A rule with no byte literal, only size bounds or nothing, selects nearly every file, so it is refused unless an admin sets `query_allow_slow` and the user forces the search.

## Index generations

The indexer never changes a segment in place. A build or merge writes new segment files, then publishes a list of them as a generation in one transaction. This is what lets a search pin the generation that was current when it started, so the index cannot change under a running hunt. The newest three generations are kept for a day after they are replaced, and one of them can be made current again, as described in [Roll back the index](../guides/add-samples.md#roll-back-the-index).

## Worker groups

A group name, `default` unless set, ties a catalog, an index and a set of workers together. Several groups let one instance search collections that live on different disks. The daemon and indexer only take work from their own group.

## Related

- [How a search runs](how-a-search-runs.md)
- [What changed](what-changed.md)
- [Performance](performance.md)
- [Glossary](glossary.md)
