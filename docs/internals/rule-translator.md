# Rule translator

This page explains how a YARA rule becomes an index query. The translation has one job: let the index skip files that cannot match, while never leaving out a file that does match.

!!! note "In short"
    - The old path used yaramod and yaraparse; the current path uses yx2ursa on the YARA-X parser and emits an intermediate representation.
    - Literals of four bytes or more become exact grams, printable UTF-16LE becomes wide grams, shorter literals widen to all files, and a filesize leaf carries size bounds.
    - If a rule has no usable gram, an unsupported modifier, an oversized query or a translation timeout, the hunt falls back to a full scan instead of a narrowed query.

## 1. What it does and where it sits

The translator sits between admission and the index. Admission compiles a rule and asks the translator for a query; the index uses that query to return candidate files; the scan workers apply the real rule and remove the extras. The guarantee is one-way: the index returns a superset of matching files. Extra candidates cost scan time, but a missing candidate would be a wrong answer.

Where the translator fits in the whole flow is shown in the architecture diagram linked from [Architecture](../concepts/architecture.md).

![Before, yaramod and yaraparse lowered a rule into a query; now, the YARA-X parser feeds yx2ursa, which emits an intermediate representation and then an index query](../img/translator-before-after.svg)

*What to notice: the parser and the lowering now share one engine, and the intermediate representation is checked separately from the final query text.*

## 2. Before and now

| What changed | Why it matters | Evidence |
| --- | --- | --- |
| yaramod and yaraparse replaced by yx2ursa on the YARA-X parser | Rule syntax and matching use one parser, so the query follows what the engine actually reads | 3,980 of 3,992 rule files translated, with 0 false negatives on the live index |
| The lowering emits an intermediate representation before query text | The IR can be checked on its own, including the chunker and its seam bytes | Both the IR and the query text are evaluated in the equivalence harness |
| A filesize leaf carries comparisons on file size | Size bounds cut candidate bytes before scanning | 6.4 times fewer candidate bytes and class A p95 from 2.5 s to 1.4 s |
| `near` is optional and bounded by the chunk window | Close grams narrow chunked segments without breaking whole-file segments | 0 false negatives across 43,766 true pairs |

![A parsed rule becomes gram lookups, posting lists intersect shortest first, and the result is candidate file ids](../img/deep-dive-translator.svg)

*Notice that the gram lookups decide which files are read; the YARA-X scan still decides which ones match.*

## 3. How it works

1. The YARA-X parser produces a syntax tree. The lowering walks its condition and builds a "must" query: anything that satisfies the rule also satisfies the query.
2. A conjunction becomes the conjunction of its parts' queries; a disjunction becomes their disjunction. Counts, `of` and `for ... of` become minimum-count nodes. Expressions the lowering cannot constrain become `all`.
3. A pattern contributes its literals. Literals of four bytes or more use exact four-byte grams; printable UTF-16LE text uses wide grams; a literal of exactly three bytes gets a three-byte gram. Shorter literals give no gram, so that part becomes `all`.
4. Size comparisons are collected only from the operands of a conjunction. Less than, at most, greater than and at least become size leaves; equality becomes both bounds. A comparison elsewhere adds no bound.
5. The IR is turned into query text over a fixed character set and checked against the query limit. A rule that needs more than the limit gets no index plan at all.

```mermaid
flowchart LR
    R[Rule text] --> P[YARA-X parser]
    P --> L[Lower condition]
    L --> G[Gram and filesize leaves]
    G --> I[IR]
    I --> C{Within query limit?}
    C -->|no| A[All files]
    C -->|yes| Q[Index query]
    A --> S[Full scan]
    Q --> S
```

*What to notice: a limited or unconstrained rule widens to all files, and the whole query is used or nothing is.*

Hex jumps, masks and not-bytes become gaps between fixed bytes. `xor` enumerates its keys as separate patterns. Base64 becomes three encodings, one for each alignment of the text, trimmed to characters that do not depend on neighbouring bytes. `nocase` and `wide` widen the variants. Regexes are conservative: repetitions that can match nothing, non-ASCII classes and lookarounds become gaps. Inline flags add no constraint, so they are not used to narrow a query.

Expansions are bounded. Too many alternatives, a wide key set or an oversized tree falls back to `all` rather than producing a query the index cannot run. An include or an unknown public rule does the same. The condition matcher has no catch-all branch, so a new parser form breaks the build until someone handles it.

## 4. Why it is faster and safer

The size leaf was the largest single change. On the D10 stack it cut candidate bytes by 6.4 times, took class A hunts routed to the sweep from 10 to 0 and cut class A p95 from 2.5 s to 1.4 s on a busy box. Method: the filesize leaf compared against the prior lowering; corpus: 4,423 Malpedia files and 2.59 GB in three segments; box: measured in a cloud container (estimate), with the p95 taken under load. Details in [Performance](../concepts/performance.md).

Correctness is checked by an equivalence harness that evaluates the index query and YARA-X on the same inputs. A file that YARA-X matches but the query does not select is a false negative. The harness runs crafted cases, generated rules, planted bugs and real rule and file pairs, and evaluates both the IR and the query text. On the D10 gate it found 0 false negatives in 43,766 true pairs across 1,840 hunts. Method: held-out equivalence check; corpus: 43,766 true pairs; box: measured in a cloud container (estimate). Details in [Performance](../concepts/performance.md).

The current translator translated 3,980 of 3,992 rule files, with 0 false negatives on the live index. On one signator pack the candidate counts were identical for all 1,687 rules: 11,764 candidates in total, p50 of 6, p95 of 13 and a maximum of 490. Method: batch translation and index lookup; corpus: 3,992 rule files and a 1,687-rule pack; box: live index. Details in [Performance](../concepts/performance.md).

## 5. Configuration

| Key | Default | When to change |
| --- | --- | --- |
| `yarax.translator_max_query` | `1048576` (1 MiB) | Raise only for rule sets that legitimately produce long queries and that you accept as full scans; an oversized query is dropped whole, never shortened. |
| `yarax.translator_near` | `0` (off) | Enable on segments built with chunks so close grams narrow further. `true` means 256 bytes, the chunk window; a number sets the span. Keep it at or below 256. |

Both keys are described in [Configuration](../reference/configuration.md). The resulting query for a hunt is visible through `GET /api/job/{id}/translation`, listed in [API reference](../reference/api.md).

## 6. Design decisions and trade-offs

`near` is opt-in because it only helps on chunked segments. On a segment without chunks the node falls back to whole-file matching, and the text form of a query drops locality while keeping the inner query. That is still a superset, but it can cost scan time. Spans of two to seven bytes are refused because they cannot be expressed safely.

The query text is checked against a fixed character set and capped at one MiB. Dropping the whole query avoids a partial translation that silently narrows a hunt. The price is that a large but harmless rule loses its index plan and is scanned fully.

Translation is allowed only when the parser version equals the engine version and the build id matches. The build id is part of the cache key, so a translation made by another build is never reused. This makes a mixed rollout conservative: hunts fall back to full scans rather than trust a stale plan.

## 7. Edge cases and failure modes

- Unsupported syntax or a modifier the lowering cannot constrain yields `all` for that part. The hunt still runs, but as a full scan; the translation endpoint shows the resulting query.
- An oversized query is discarded whole. Admission treats the rule as slow, so it needs the slow-query setting to run, and the cost line shows a whole-corpus estimate.
- A translation that runs past its deadline is remembered for the compile retry window. The slot is freed and the rule can be tried again later; meanwhile other submissions are not blocked.
- A rule with an include or an unknown public rule widens to `all` rather than guessing at the referenced content.
- An oversized expansion, a wide key set or a regex form that cannot be constrained becomes a gap or `all`. The scan stage, not the index, makes the final decision.

## 8. Related

- [Performance](../concepts/performance.md)
- [Admission and lanes](admission-and-lanes.md)
- [Scan workers](scan-workers.md)
- [Configuration](../reference/configuration.md)
