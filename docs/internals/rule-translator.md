# Rule translator

This page explains how a YARA rule becomes an index query. The translation has one job: let the index skip files that cannot match, and never leave out a file that does. Read it before you change `yx2ursa/` or `src/translator.py`.

!!! info "In short"
    - yx2ursa, a Rust library on the YARA-X parser, turns the rule's condition into a query that every matching file satisfies.
    - It replaced yaramod and the Python yaraparse module, so the index query and the scan now read the rule with the same parser.
    - When the translator has no trustworthy answer, the rule has no index plan and needs a full scan. A query is used whole or not at all.

## What it does and where it sits

The translator runs during admission, in the same child process as the YARA-X compile (see [Admission and lanes](admission-and-lanes.md)). Its query goes to the index, which returns candidate files; the scan workers then run the real rule on them (see [Scan workers](scan-workers.md)). Extra candidates only cost scan time. A missing candidate would be a wrong answer, so every rule the translator cannot constrain becomes "every file".

![Two panels with the same layout. Before: rule text went to yaramod and the Python yaraparse module to make query text, and libyara parsed the rule a second time. Now: YARA-X compiles the rule first, then yx2ursa parses it again with the same YARA-X parser and makes a query](../img/translator-before-after.svg)

*Notice that before, two different parsers read the rule; now both use the YARA-X parser.*

## Before and now

| | Before | Now |
| --- | --- | --- |
| Parser | yaramod, separate from libyara | YARA-X's own parser |
| Lowering | Python, to query text | Rust, to a small query tree, then text |
| File size conditions | not used | sent to the index as size bounds |

## How it works

1. The lowering walks the rule's condition and builds a "must" query: anything that satisfies the rule also satisfies the query. `and` and `or` map to themselves; counts, `of` and `for ... of` become minimum-count nodes; anything it cannot constrain becomes "every file".
2. Each string contributes the byte sequences it can match. Hex jumps, masks and not-bytes become gaps between fixed bytes. `xor` lists each key as its own sequence, `base64` gives one encoding per alignment, and `nocase` and `wide` add variants. In regexes, repeats that can match nothing, non-ASCII classes and lookarounds become gaps.
   Conditions on named values add sequences too, when YARA-X reads the value from bytes in the file: parts of a certificate, imported and exported functions, DLL and section names, debug paths and version information. Text that YARA-X makes up itself, such as the name of a function imported by number, is left out.
3. Size comparisons that are operands of a top-level `and` become size bounds; `==` gives both bounds. A comparison anywhere else adds none.
4. The query tree is written as text and checked against `yarax.translator_max_query`. A longer query, a version mismatch between the translator's parser and the YARA-X engine, or a query that selects every file means no plan.
5. The index looks up every four neighbouring bytes of each sequence, wide text included, or all three bytes of a sequence of exactly 3. A shorter sequence constrains nothing.

```mermaid
flowchart LR
    R[Rule] --> P[YARA-X parser]
    P --> L[Lower the condition]
    L --> Q[Query tree]
    Q --> C{Fits and constrains?}
    C -->|yes| I[Index query]
    C -->|no| F[No plan: full scan]
```

*Notice that there is no path from an oversized query to a shortened one.*

Expansions are bounded. Too many alternatives, too many `xor` keys or too large a tree become "every file" for that part. The lowering of conditions has no catch-all branch, so a new parser form fails the build until someone handles it.

The query for a hunt can be read back through `GET /api/job/{id}/translation` (see [API reference](../reference/api.md)).

## Why it is safer and faster

The translator and the compile each parse the rule, but with the same YARA-X parser, and a version mismatch between the two means no plan. That removes the yaramod and libyara mismatch as a source of missed files; it does not prove the two can never disagree. On 4,423 Malpedia files, the index kept all 43,766 true file and rule pairs of four rule packs, and 1,840 complete hunts missed no match. Sending `filesize` bounds to the index is new, and cut candidate bytes 6.4 times. Both were measured in a cloud container (estimate); see [Performance](../concepts/performance.md#translation-and-correctness).

## Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| [`yarax.translator_max_query`](../reference/configuration.md) | `1048576` | Longest query in bytes. A longer one is dropped whole and the rule needs a full scan. |
| [`yarax.translator_near`](../reference/configuration.md) | `0` | Ask for `near` nodes: strings whose matches lie within this many bytes. `true` means 256. Only helps on segments built with `--chunk-bytes`; 2 to 7 is refused as too short. |

## Design decisions and trade-offs

- **The engine's own parser.** A second parser can read a rule differently from the engine that scans it, and every difference is a chance to miss a file. Using YARA-X's parser removes that class of bug.
- **Whole query or none.** Cutting a long query down could drop a branch and miss files. The cost is that a large, harmless rule set loses its index plan and is scanned in full.
- **Translations are tied to a build.** A stored translation records the translator build that made it and is not reused by another build, even one with the same version number. During a mixed rollout hunts fall back to full scans rather than trust a stale plan.
- **`near` is opt-in.** It helps only on chunked segments; on others it falls back to whole-file matching, which is still correct.

## Edge cases and failure modes

- An `include`, or a condition on a rule the translator cannot see, becomes "every file" for that part.
- A translation that does not finish in time is remembered for `yarax.compile_retry_after` seconds, so the rule stops taking compile slots.
- A rule whose query selects every file is refused unless slow queries are allowed and forced; see [Admission and lanes](admission-and-lanes.md).

## Related

- [Admission and lanes](admission-and-lanes.md)
- [Scan workers](scan-workers.md)
- [Performance](../concepts/performance.md#translation-and-correctness)
- [Configuration](../reference/configuration.md)
