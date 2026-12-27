# Glossary

Short definitions of the words used across the concepts and internals pages. Each link leads to the page that explains the term in more detail.

- [Candidate](how-a-search-runs.md):
  A file the index query said could match a rule. It is a file to check, not a match.
- [Gram, n-gram](../internals/rule-translator.md):
  A short byte sequence taken from a file and stored in the index. The index stores every four neighbouring bytes, which also answer literals of three bytes and UTF-16LE strings.
- [Segment](../internals/index-client.md):
  An immutable index file holding the grams of a set of files. The indexer writes segments; workers and the web service read them.
- [Generation](../guides/add-samples.md):
  A published list of segments. A hunt pins the generation that was current when it started, so the index cannot change under it.
- [Lane](../internals/admission-and-lanes.md):
  A priority class for jobs in the queue. Interactive, batch and sweep are tried in that order.
- [Lease](../internals/job-pipeline-and-queue.md):
  A time-limited claim on a job step. A heartbeat keeps it alive and a reaper returns the step if the worker dies.
- [Sweep](../internals/scan-workers.md):
  One shared pass over the collection for several queued broad hunts. A file is read only if at least one rule's index query selected it.
- [Canary](../internals/certificates-and-canaries.md):
  A sampled check of files the index left out. The result is attached to a finished hunt's certificate.
- [Certificate](../internals/certificates-and-canaries.md):
  The record written when a hunt finishes. It holds coverage counts and sha256 digests, not the full file list.
- [Keep-live](../internals/livehunt.md):
  A finished hunt kept running on each new index generation. It reuses the earlier results and scans only what the new generation adds.
- [Pack](../internals/sample-store.md):
  A file of the sample store that holds many compressed samples back to back, up to 1 GiB.
- [Fast copy](../guides/fast-disk.md):
  A copy of the small, often read parts of each index segment on a fast disk. The bulk of the index, its rows and tiles, stays on the large disks.
- [YARA-X](../internals/scan-workers.md):
  The matching engine. It compiles rules and makes the final decision on the bytes of each candidate file.
- [Query IR](../internals/rule-translator.md):
  The intermediate index query built from the parsed rule. It can select extra files but never drops a file the rule would match.
- [Admission](../internals/admission-and-lanes.md):
  The web-side step that compiles and translates a submitted rule, checks it and decides whether to accept it.
- [Match cap](../internals/scan-workers.md):
  The most matches of one pattern that YARA-X keeps per file. mquery sets it to the file size plus two, so no match can be dropped; a lower `yarax.match_cap_limit` leaves larger files incomplete.
- [Incomplete](how-a-search-runs.md):
  The state of a hunt when some candidates got no verdict, after a timeout or a read error. A missing result is not shown as no match.

## Related

- [Architecture](architecture.md)
- [How a search runs](how-a-search-runs.md)
- [Performance](performance.md)
