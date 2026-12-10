# Translator

The translator turns a YARA-X rule into a query for the index. This page
explains the rules it follows so the index can skip files without losing a
match.

![From a YARA rule through the parser and yx2ursa to an index query, with the equivalence harness as a gate](../img/deep-dive-translator.svg)

## What the query must guarantee

The index returns a superset of the files that match. It may return extra
files, which YARA-X removes later, but it must never leave out a file that
matches. The lowering in `yx2ursa/core/src/cond.rs` builds a "must" query:
a file that satisfies the rule also satisfies the query.

A conjunction gets the conjunction of its parts' must-queries. A
disjunction gets their disjunction. A pattern's presence contributes a
literal query. Counts, `of` and `for ... of` lower to minimum-count nodes.
Expressions the lowering cannot constrain become `all`, the query for every
file. There is no catch-all arm in the condition matcher, so adding a new
parser form breaks the build until someone handles it.

Size bounds are collected only by following the operands of a conjunction.
The comparisons `<`, `<=`, `>` and `>=` against an integer become size
leaves, and equality becomes both `>=` and `<=`. A comparison elsewhere
adds no bound.

## Literals and modifiers

The translator emits literals of at least three bytes, and ursadb looks
them up as exact grams: 4-byte windows for longer literals, a 3-byte gram
only for a literal of exactly three bytes, and wide grams for printable
UTF-16LE text. A shorter literal gives no usable gram, so that part becomes
`all`.

Hex jumps, masks and not-bytes become gaps between fixed bytes. `xor`
enumerates its keys as separate patterns. Base64 becomes three encodings,
one for each alignment of the text, trimmed to the characters that do not
depend on the neighbouring bytes. `nocase` and `wide` widen the variants.
A modifier the translator does not support makes that rule's query `all`,
never a narrowed query that might miss files. Regexes are conservative:
repetitions that can match nothing, non-ASCII classes and lookarounds
become gaps. Inline flags add no constraint because of a YARA-X 1.25.0
bug, so they are not used to narrow.

Expansions are bounded. A rule with too many alternatives, a wide key set
or an oversized tree falls back to `all` instead of producing a query the
index cannot run. A rule with an include or an unknown public rule does
the same.

## Near and the query text

When `yarax.translator_near` is set, a pattern whose longest possible match
fits the span can be wrapped in a `near` node. The span must be at most the
window used to build chunked segments, 256 bytes by default. On a segment
without chunks the node falls back to whole-file matching. The text form
of the query drops locality and keeps the inner query, which is still a
superset.

The query text is checked against a fixed character set and capped at
`yarax.translator_max_query`, 1 MiB by default. An oversized query is
dropped whole, never shortened. The whole query is used or nothing is, so
a partial translation cannot silently narrow a hunt.

## The build pin

Translation is allowed only when the YARA-X parser version equals the
engine version and the build id matches. The cache key includes that build
id, so a translation made by another build is never reused. When the
translator is unavailable or times out, admission falls back to a full
scan rather than to an empty query.

## The equivalence harness

`tools/equiv` checks the guarantee by evaluating both the index query and
YARA-X on the same inputs. A false negative is a file YARA-X matches that
the query does not select. The layers are:

```sh
(cd yx2ursa && cargo build --release --locked -p yx2ursa)
(cd yx2ursa && cargo build --locked -p yx2ursa --features mutate)
python tools/equiv/equiv.py cases --yx2ursa yx2ursa/target/release/yx2ursa
python tools/equiv/equiv.py fuzz --yx2ursa yx2ursa/target/release/yx2ursa
python tools/equiv/equiv.py mutation --yx2ursa yx2ursa/target/debug/yx2ursa
python tools/equiv/equiv.py real --yx2ursa yx2ursa/target/release/yx2ursa \
    --rules RULES --corpus CORPUS
```

`--yx2ursa` takes the path of a translator binary, or `module` for the
Python module. The mutation layer needs the debug build with the `mutate`
feature, which carries the planted bugs.

`cases` runs crafted rules and regressions, `fuzz` generates random rules,
`mutation` plants known bugs to prove the checks notice them, and `real`
needs a local corpus. Both the JSON IR and the query text are evaluated,
including the chunker and its seam bytes. CI runs the release build and a
debug build with planted bugs.

The held-out check over about 1.2 million matching rule and file pairs
found no false negatives; the near check over chunked segments also found none on 7,657
matching pairs (measured in a cloud container, estimate).
