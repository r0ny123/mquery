# Read and explain results

This page covers the matches table, its workbench, exports and the explanations of why a file matched or did not. Start a hunt first, as in [Run your first search](../get-started/first-search.md).

## Filter and tag matches

Above the matches table, four menus narrow the view by size, file type, rule and tag. The counts in each menu come from all the matches the current filter keeps, so they change as you narrow. File types include `unknown`. The 50 most common values of each facet are counted; a value you filter on stays in its menu without a count even when it is not among them. Clicking a rule label on a match sets the rule menu to that rule; clicking it again clears it. When you change filters or pages quickly, the table, the counts, tagging and exports all follow the latest filter.

Select the checkboxes of matches on the current page and enter a tag name to tag them, or use **Tag all filtered**. A tag is stored on the catalog file, so other hunts that match the same file show it too. Only the user who set a tag can remove it. Matches that have no catalog file, as added by a live search, are left alone.

![The workbench with facet menus, a tag input and tag buttons, export links and matches with their rule and tag labels](../img/results-workbench.png)

## Export matches

The **Export** links download the filtered matches as CSV, JSON lines, a STIX 2.1 bundle or a MISP event. Exports need the `can_download_files` permission. Two exports can run at once; a third gets HTTP 429. If a client stops reading for 60 seconds, its export fails instead of returning a short file. Filter plugins also hide files from exports, as they do from downloads.

From the CLI, use `mquery export JOB --format csv|jsonl|stix|misp` and add `--keep FACET=VALUE` for a facet. From Python, use `Client.export()`.

## Explain a match

The **why?** link beside a match rescans that one file and lists the rules and patterns that hit, their first offsets, and hex and ASCII context. The file's bytes are read, never executed.

![A why? panel for a match, with the offset, hex and text context of each matching pattern](../img/why-panel.png)

## Explain a non-match

Enter a catalog id, SHA-256 or path in the box under the progress line and click **Why not?** to see the first step that left the file out. The answer has a `stage` and a `reason`:

| Stage | Meaning |
| --- | --- |
| `match` | The search matched the file. |
| `not_found` | No catalog row of the search's groups has that name. |
| `not_pinned` | The search has no index pin, or the file joined after it. |
| `retired` | The file was retired before the pin. |
| `gate` | A filter plugin, the maximum file size or the rule's size bounds left it out. |
| `no_verdict` | A batch tried the file but the scan gave no verdict; the reason says why. |
| `index` | The index left it out; the answer lists the literals it lacks. |
| `condition_false` | It was scanned, but no rule's condition held. |
| `not_scanned` | The search did not finish, and no batch scanned the file. |
| `unknown` | The index check did not finish in time. |

![A why not? panel for a file the index ruled out, with the missing literals](../img/why-not-panel.png)

Explanations rescan one file in a child process. At most two run at once, each with a 20 second budget. Above 200 rules, the explanation skips the extra probes and reports what it can. The same answer is available from `GET /api/job/{JOB}/explain?file=FILE`, `Client.explain()` and `mquery why JOB FILE`.

## Read the certificate

A certificate is written after a hunt ends `done`, in a transaction of its own; if that fails, the hunt has none. An incomplete, failed or cancelled hunt has none. Expand **Hunt certificate** to see the pinned catalog scope, the compiled rule plan hash, the engine build, the candidate count and a digest of the candidate ids, the outcome counts, and whether the catalog coverage check passed. When the canary is enabled, its audit of index-excluded files is recorded here too.

![An expanded hunt certificate with the scope, candidate digest, outcome counts and canary result](../img/hunt-certificate.png)

A canary may end as `complete`, `partial` or `unavailable`, and as `miss` if it finds a match the index excluded. After a miss, later hunts with the same rule plan do not reuse earlier results on that group and scan its files again. An audit that reports `unavailable` is not retried; one that fails without a report is tried up to three times. The certificate is evidence, not a separate result list.

## Related

- [Certificates and canaries](../internals/certificates-and-canaries.md)
- [Webhooks and exports](../internals/webhooks-and-exports.md)
