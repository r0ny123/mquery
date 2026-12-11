# Internals

These pages are for contributors and for readers who want the reasoning behind
mquery. Each one covers a single component, the evidence for its design, and
the settings that change its behaviour.

For the short tour, read [Architecture](../concepts/architecture.md) and
[How a search runs](../concepts/how-a-search-runs.md) first.

## The pages

- [Internals index](index.md): this page, with the full list and the reading order.
- [Web and API](web-and-api.md): how the server admits a rule and serves the results back.
- [Job pipeline and queue](job-pipeline-and-queue.md): leased steps in Postgres, with lanes and a reaper.
- [Rule translator](rule-translator.md): how a YARA-X rule becomes an index query that cannot miss a file.
- [Admission and lanes](admission-and-lanes.md): the compile gate, the cost guard and the three lanes.
- [Scan workers](scan-workers.md): how a batch is leased, read, scanned and reported.
- [Index client](index-client.md): the in-process Python binding and the ursadb CLI replace the old ZMQ daemon.
- [Sample store](sample-store.md): 1 GiB packs of checksummed compressed samples and how they are fenced.
- [Livehunt](livehunt.md): standing rule sets that follow catalog ids instead of an index cursor.
- [Certificates and canaries](certificates-and-canaries.md): a scope proof for each hunt and an audit of the files the index left out.
- [Auth and roles](auth-and-roles.md): nobody, user and admin, plus action roles and owner-scoped results.
- [Rule library and quality](rule-library-and-quality.md): imported and synced rule sets and the false positive check.
- [Webhooks and exports](webhooks-and-exports.md): the signed outbox and the four export formats.

## Reading the numbers

A measured number on these pages carries its method, the corpus and the box it
was taken on. Numbers marked "measured in a cloud container (estimate)" come
from a four virtual CPU cloud machine and show order of magnitude, not the
speed of your hardware. The full method is on [Performance](../concepts/performance.md).

## Related

- [Architecture](../concepts/architecture.md)
- [How a search runs](../concepts/how-a-search-runs.md)
- [Writing docs](../contributing/writing-docs.md)
