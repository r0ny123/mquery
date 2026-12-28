# HTTP API reference

This page lists the HTTP endpoints of mquery meant for clients and scripts.
Interactive API docs are served at `/docs`. The web UI also uses internal endpoints for its own
pages; those are not listed here and may change.

With authentication off, every caller has every role. With authentication
on, the roles in the table are required. `view`, `manage`, `list` and
`download` mean `can_view_queries`, `can_manage_queries`, `can_list_queries`
and `can_download_files`. The `user` role implies all four. `admin` implies
them too and can manage all hunts and library sources. A user who can
manage but is not an admin may only change their own hunts.

## Hunts

| Method and path | Role | Returns |
| --- | --- | --- |
| `POST /api/query` | manage | A `query_hash` and warnings. Starts a hunt; `method: "parse"` returns the parsed rules instead. |
| `GET /api/job` | list | All hunts the caller may list, newest first, with status and counters. `limit` (1 to 1000) and `offset` give one page; `rule_name`, `rule_author` and `status` then keep only the hunts with those values. |
| `GET /api/job/{JOB}` | view | One hunt: status, counters, certificate, lane and live state. |
| `DELETE /api/job/{JOB}` | manage | Cancels the hunt. |
| `POST /api/job/{JOB}/live` | manage | Keeps a done hunt live or stops it. Only an admin may set `webhook`. |
| `GET /api/job/{JOB}/diff` | view | The last pass of a live hunt: new matches, gone files and, for the owner, webhook POSTs. |
| `GET /api/job/{JOB}/translation` | view | The index query the translator made for the hunt. |
| `GET /api/job/{JOB}/explain?file=FILE` | view + download | Why a file matched, or the first step that left it out. FILE is a catalog id, SHA-256 or path. |
| `DELETE /api/query/{JOB}` | manage | Removes a hunt from the lists. |

## Matches

| Method and path | Role | Returns |
| --- | --- | --- |
| `GET /api/matches/{JOB}` | view | A page of matches with metadata; `limit`, `after`, `offset`, `size`, `type`, `rule` and `tag` narrow it. |
| `GET /api/facets/{JOB}` | view | Counts by size, file type, rule and tag for the filtered matches. |
| `POST /api/tags/{JOB}` | manage | Changes tags on the named matches or all filtered ones; returns how many changed. |
| `GET /api/export/{JOB}` | download | The filtered matches as `csv`, `jsonl`, `stix` or `misp`. Two exports may run at once. |
| `GET /api/download` | download | The bytes of one match. Use `job_id` and `match_id`; `file_path` is accepted for older clients. |
| `GET /api/download/hashes/{JOB}` | view | The matches' SHA-256 values, one per line. |
| `GET /api/download/files/{JOB}` | user + download | A zip of the matched files, with `MISSING.txt` for those it could not read. |

## Rule tools

| Method and path | Role | Returns |
| --- | --- | --- |
| `POST /api/yara/check` | manage | Errors, plain-language speed warnings and a cost preview for a rule. `weak` says why the index can't narrow it, when it can't. |
| `POST /api/quick` | manage | The rule generated for a hex string, text or hash. |
| `GET /api/yara/modules` | manage | Modules and fields available for editor completion. |
| `POST /api/yara/quality` | manage + view | Goodware hits and family misses for a rule, and in `index` why the index can't narrow it, when it can't and the server allows slow searches; see [Check a rule](../guides/check-a-rule.md). |

## Livehunt

| Method and path | Role | Returns |
| --- | --- | --- |
| `POST /api/livehunt/rules` | manage | A new livehunt rule set and the ruleset version. |
| `GET /api/livehunt/rules` | list | Rule sets, the version and each group's progress. |
| `PUT /api/livehunt/rules/{ID}` | manage | The updated rule set and a new version. |
| `DELETE /api/livehunt/rules/{ID}` | manage | Deletes the rule set. |
| `GET /api/livehunt/matches` | list | Matches in id order; `version`, `limit` and `after` narrow them. |

## Rule library

| Method and path | Role | Returns |
| --- | --- | --- |
| `GET /api/library` | list | Rule sets, and git sources for an admin. |
| `GET /api/library/{ID}/log` | list | Each version that changed a set, with the source diff. |
| `POST /api/library/import` | manage | New and failed rule sets of the import. 409 if another import is running, or, without `can_manage_all_queries`, if a name belongs to another user's rule set; a name taken during the import is listed as failed instead. |
| `POST /api/library/sources` | admin | The id of a new git source. |
| `POST /api/library/sources/{ID}/sync` | admin | Asks the daemon to sync a source soon. |
| `DELETE /api/library/sources/{ID}` | admin | Deletes a source and its rule sets. |

## Public

| Method and path | Role | Returns |
| --- | --- | --- |
| `GET /api/server` | none | Version, authentication state, OpenID settings and the About HTML. |

The health check and Prometheus metrics live at `/api/health` and
`/metrics`; see [Monitor](../guides/monitor.md).

## Related

- [Web, UI, and HTTP API](../internals/web-and-api.md)
- [Auth and roles](../internals/auth-and-roles.md)
- [Use the CLI and SDK](../guides/use-the-cli-and-sdk.md)
