# Search with rules

This page covers the controls above the rule editor: quick search, the cost preview, speed warnings, slow rules and the buttons that run or stop a hunt. It assumes you have an indexed catalog; start with [Run your first search](../get-started/first-search.md).

## Write or generate a rule

Paste a YARA rule into the editor and click **Query**. Click **Parse** to see how the translator reads the rule without running a search. The editor checks the rule as you type and underlines errors and warnings.

The **Quick search** row makes a rule for you. Choose `text`, `hex` or `md5 / sha1 / sha256`, enter a value and click **Make rule**. The rule appears in the editor for review before you run it. Text values accept the `ascii`, `wide` and `nocase` modifiers. Hex values are pairs of digits. A hash rule uses the `hash` module, which the index cannot answer, so it needs the slow-query approval described below. The first search for a kind of hash scans every file and keeps each file's value; later ones scan only the files that can match, and need no approval once most values are known. The same holds for `pe.imphash() == "..."`.

![The quick search row with a hex value and the Make rule button, above the rule it generated](../img/quick-search.png)

From the command line, `mquery quick hex VALUE` asks the server for the same rule, prints it to stderr and submits the hunt. Use `mquery quick text VALUE` or `mquery quick hash VALUE` for the other kinds; see [Use the CLI and Python client](use-the-cli-and-sdk.md).

## Read the cost line

Under the editor, **Search cost now** estimates what a search of the current rule would read and take, for example `about 15 MB, about 1 s, batch lane`. The editor counts candidates on the pinned index and stops after 150 ms. On a large catalog the count may not finish in time: the line then shows the corpus size as an upper bound, as `at most ... (estimate)`. A rule that goes to the sweep lane shows `up to` its size and waits for the next shared sweep. It is a preview, not a promise. Each finished hunt records the wall time it actually took.

## Understand slow patterns and speed warnings

mquery compiles rules with YARA-X's slow-pattern check turned into an error. A pattern YARA-X calls slow is refused, with a reason in plain words. A short text or a run of common bytes makes YARA-X check almost every place in a file. Modifiers such as `wide` and `nocase` multiply the variants searched for. A jump of 1000 bytes or more looks far ahead from each hit. Where a faster pattern keeps exactly the same files matching, the message offers it.

Two things are warnings instead, and never stop a save or a search:

- A loop over every byte, such as `for any i in (0..filesize)`, which can run once per byte.
- A `xor` range of 64 keys or more. Each key is a separate pattern, which costs about 0.3 to 1.1 CPU seconds per GB scanned, however short the text is (measured in a cloud container, estimate). Narrowing the range is faster but changes which files match, so mquery does not offer a rewrite.

![A rule with a wide xor range and a loop over every byte, both underlined as warnings, with the xor warning open in the editor](../img/cost-speed-warning.png)

## Fix a rule the index can't narrow

The index finds files by the fixed bytes a rule needs. When a rule can match without any, mquery would have to scan every file, or every file of the right size if the rule limits it. Under the cost line, **Slow search** then says which rule is the problem and what in it the index can't use. Take this rule:

```yara
rule loader {
    strings:
        $a = "LoadPayloadFromMemory"
        $b = "MZ"
    condition:
        $a or $b
}
```

`$a` alone would be fast to look up, but a file can also match through `$b`, which is too short:

> Rule loader: the index can't use $b (under 3 fixed bytes in a row, or too many variants).

The fix is to make every way the rule can match need a text or byte sequence of at least 3 fixed bytes, the longer the better. Here that means `$a and $b`, or a longer `$b`. The same goes for `$a or filesize < 10KB`, where the size test needs no text at all. Such a change can also change which files match, so mquery leaves it to you.

The line doesn't appear for hash and `pe.imphash()` rules like the ones above, because the first search stores what later ones need. It also stays away when mquery can't tell what the problem is, for example with a rule too large to translate, so its absence doesn't promise a fast search. The cost line is the better guide to that.

## Run or cancel a hunt

A rule with no fixed bytes cannot be narrowed by the index. mquery refuses it with a message that lists the slow rules and, where it can, [what to change](#fix-a-rule-the-index-cant-narrow), unless the server has `query_allow_slow` set to `true` and you ask to force it. With permission, the **Query** button changes to **Force query (may be very slow!)**. The command line equivalent is `--force-slow-queries` on `mquery hunt` or `mquery quick`.

A new hunt takes over the verdicts of an earlier hunt with the same rule plan instead of scanning the files again, unless a canary audit found a miss for that plan on the group. Add `--full-run` to `mquery hunt` or `mquery quick` to scan every candidate again. Reuse covers stored samples, raw files that have not changed since they were registered, and rules whose modules depend on the file alone, and is off with a file limit, a server YARA limit or plugins; [Livehunt](../internals/livehunt.md#design-decisions-and-trade-offs) explains why.

While a hunt is running, the cancel button next to the timer stops it. You can also cancel from **Recent jobs** or with `DELETE /api/job/{JOB}`. The job ends as `cancelled`; matches already found stay.

## Related

- [Admission and lanes](../internals/admission-and-lanes.md)
- [Rule translator](../internals/rule-translator.md)
