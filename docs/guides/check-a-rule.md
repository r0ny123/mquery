# Check a rule before using it

The rule quality check runs a rule against a known-good set and a known family. It reports false positives and misses, so you can see how a rule behaves before you hunt with it. The check needs those two groups to be configured on the server.

## Run the check

In the rule editor, click **Check rule**. The answer appears below the button: false positives in the goodware set, recall on the family set, and the first few hits and misses. Each miss has a **why?** link to explain it.

![A rule check reporting false positives in goodware and misses on a family](../img/rule-quality-check.png)

The check is also available from the API and the CLI:

```sh
mquery check rule.yar --family my_family --fail-on-hits
```

`POST /api/yara/quality` takes `raw_yara` and an optional `family_group`, which must be one of the configured family groups. `Client.check(rule, family_group=...)` does the same. A check waits for its searches up to `quality.timeout` seconds, 20 by default, then cancels any still running and reports what they found by then. At most four checks run at once in a web process.

If the index can't narrow the rule, the server refuses the check unless `query_allow_slow` is on. The error says why and what to change, and the CLI exits with `1`. With the setting on, the check runs, the CLI prints the same text first, and the API answer has it in `index.text`. The exit code then depends only on the check. See [Fix a rule the index can't narrow](search.md#fix-a-rule-the-index-cant-narrow).

## Configure the sets

The goodware and family sets are worker groups of indexed files:

| Key | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `quality.goodware_group` | `QUALITY_GOODWARE_GROUP` | empty | Groups of known-good files. Matches are false positives. |
| `quality.family_group` | `QUALITY_FAMILY_GROUP` | empty | Groups of files the rule should match. |
| `quality.timeout` | `QUALITY_TIMEOUT` | `20` | Seconds to wait for the searches. |

Empty groups turn that part of the check off. Keep these groups small; their searches run in the interactive lane and stay out of job lists. A user who may download files also gets a kept family search with misses, so that **why?** can explain them. It is kept until the next check or an hour.

## Exit codes

`mquery check` exits with the first code that applies:

| Code | Meaning |
| --- | --- |
| `1` | Goodware hits with `--fail-on-hits`, even if another part is incomplete, or a client error. |
| `2` | A part of the check is incomplete: a search was still running when time ran out, a named group does not exist, or its search could not start. A part with no group configured is not incomplete. |
| `0` | Anything else. |

Add `--json` to print the full answer instead of the short text. The `--family` flag accepts comma-separated group names from `QUALITY_FAMILY_GROUP`.

## Related

- [Rule library and quality](../internals/rule-library-and-quality.md)
- [Quality settings](../reference/configuration.md#quality)
