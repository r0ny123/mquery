# Internals

These pages are for contributors and for readers who want the reasoning behind
mquery. Each one covers a single component: what it does, how it differs from
the old design, and the settings that change it.

For the short tour, read [Architecture](../concepts/architecture.md) and
[How a search runs](../concepts/how-a-search-runs.md) first.

## The pages

The first five follow a search in order.

- [Web, UI, and HTTP API](web-and-api.md): how the server admits a rule and serves the results back.
- [Job pipeline and queue](job-pipeline-and-queue.md): steps leased from a Postgres table, and what happens when a worker dies.
- [Rule translator](rule-translator.md): how a YARA-X rule becomes an index query that cannot miss a file.
- [Admission and lanes](admission-and-lanes.md): the compile gate, the cost guard and the three lanes.
- [Scan workers](scan-workers.md): how a batch is leased, read, scanned and reported.

The rest cover storage and the features around a search.

- [Index client](index-client.md): the in-process Python binding and the ursadb CLI replace the old ZMQ daemon.
- [Sample store](sample-store.md): 1 GiB packs of checksummed compressed samples and how they are fenced.
- [Livehunt](livehunt.md): standing rule sets that follow new catalog files, and hunts kept live.
- [Certificates and canaries](certificates-and-canaries.md): a scope proof for each hunt and an audit of the files the index left out.
- [Auth and roles](auth-and-roles.md): who gets which roles, and what each role may do.
- [Rule library and quality](rule-library-and-quality.md): imported and synced rule sets and the false positive check.
- [Webhooks and exports](webhooks-and-exports.md): the signed outbox and the four export formats.

## Reading the numbers

Numbers marked "measured in a cloud container (estimate)" come from a cloud
machine with four shared virtual CPUs. They show the size of a change, not the
speed of your hardware. How each was measured is on
[Performance](../concepts/performance.md).

## Related

- [Architecture](../concepts/architecture.md)
- [How a search runs](../concepts/how-a-search-runs.md)
- [Writing docs](../contributing/writing-docs.md)
