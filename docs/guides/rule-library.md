# Manage the rule library

The library collects rule sets that are imported from files or synced from git sources. Each set has a version history, and every changed version is searched once over the corpus. This page covers the **Library** page and its commands.

## Import rule sets

A single `.yar` file becomes one rule set named after the file. A directory adds every `.yar` and `.yara` file below it, named by its path in that directory:

```sh
mquery library import rules/my_rule.yar --tag my_tag
mquery library import rules/
```

An empty rule set or one YARA-X rejects is listed as failed; the others are saved as one version. A user without the `can_manage_all_queries` permission, which the `admin` role has, gets 409 for the whole import if a name already belongs to another user's rule set. If another user saves that name between this check and the save, only that set is listed as failed. A user with that permission may update anyone's rule set. Any import gets 409 while another one runs. The daemon then searches the corpus for each new or changed set. New files are covered by livehunt from then on.

## Add a git source

An admin can add a source that the daemon fetches and syncs:

```sh
mquery library source my_source https://example.org/rules.git \
  --branch main --glob '*.yar' --interval 86400
mquery library ls
mquery library sync SOURCE_ID
mquery library rm-source SOURCE_ID
```

A source is an `https://` URL of a public host, a branch or commit, a path glob and a sync interval in seconds. `0` means sync only when asked. Each file that matches the glob becomes a rule set named `<source>/<path>`.

The fetch is shallow and reads files straight from git's object store. No hooks, filters, submodules or LFS objects run, and symlinks are skipped. A sync takes at most 10,000 files, `library.max_bytes` (256 MiB by default) and `library.fetch_timeout` (300 seconds by default). Private hosts are refused unless `webhook.allow_private_networks` is set, as for webhooks.

## Read the history

Open **Library** in the web UI. It lists the rule sets, their tags, owner, state, last update and the search of each set. For an admin it also lists git sources with their last sync and a **Sync now** button. Click **History** on a rule set to see each version, who saved it and the diff of its source.

![Rule set history with two versions and the diff of the source](../img/library-version-diff.png)

From the CLI, `mquery library log RULE_ID` prints the same history as JSON. A metadata-only edit takes over the last search's results instead of scanning the corpus again.

## Related

- [Rule library and quality](../internals/rule-library-and-quality.md)
- [Library settings](../reference/configuration.md#library)
