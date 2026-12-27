# Configuration

This page lists every mquery setting: the ones read from environment variables or an ini file at startup, and the ones stored in the database and edited on the Config page of the web UI.

!!! info "In short"
    - Startup settings come from `SECTION_KEY` environment variables first, then `mquery.ini` files.
    - A bad value in the `mquery`, `yarax`, `lanes`, `canary`, `webhook`, `library` or `quality` section stops the process at start.
    - Settings stored in the database, such as authentication, are edited by an admin on the Config page.

## Where settings come from

The web server, `mquery-daemon` and `mquery-indexer` read the same settings. Each setting belongs to a section and has a key. mquery looks for it in these places, in this order, and uses the first value it finds:

1. The environment variable `SECTION_KEY`, in upper case. For example, `yarax.scan_timeout` is `YARAX_SCAN_TIMEOUT`.
2. `mquery.ini` in the current working directory.
3. `~/.config/mquery/mquery.ini`.
4. `/etc/mquery/mquery.ini`.

None of the files has to exist. In the container image the working directory is `/var/lib/mquery` and `HOME` is `/tmp`. An ini file uses the section names below:

```ini
[database]
url = postgresql://mquery@db.example.org:5432/mquery

[yarax]
scan_timeout = 120
hard_timeout = 300

[lanes]
enabled = true
```

Boolean settings take `true`, `1`, `yes` or `on`, and `false`, `0`, `no`, `off` or an empty value, in any case. Anything else is an error. The `mquery`, `yarax`, `lanes`, `canary`, `webhook`, `library` and `quality` sections are read when a process starts, so a bad value there stops it at once. `database` and `queue` values are read when first used.

## database

| Key | Environment variable | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| `url` | `DATABASE_URL` | string | `postgresql://localhost:5432/mquery` | SQLAlchemy URL of the Postgres database. Each mquery process keeps up to 15 connections open. If the server supports LZ4, mquery stores long values with it: such a data directory cannot move to a Postgres built without LZ4, but a dump can be restored there. |
| `password_file` | `DATABASE_PASSWORD_FILE` | path | empty | File holding the database password, for a `url` without one (a Docker secret, for example). A trailing line break is ignored. |

## queue

| Key | Environment variable | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| `job_timeout` | `QUEUE_JOB_TIMEOUT` | integer, more than 0 | `300` | Seconds one search step (a dataset select or a batch scan) may run. |
| `wait` | `QUEUE_WAIT` | integer | `86400` | Seconds a search may sit in the queue with no worker touching it before it is given up as incomplete. `0` waits forever. |
| `lease` | `QUEUE_LEASE` | integer, more than 0 | `30` | Seconds a worker holds a step without a heartbeat. A step of a worker that died is run again after this. |

## mquery

| Key | Environment variable | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| `metrics_public` | `MQUERY_METRICS_PUBLIC` | boolean | `false` | Serve `/metrics` without authentication. See [Metrics](metrics.md). |
| `plugins` | `MQUERY_PLUGINS` | string | empty | Comma-separated plugin specifications, `module:Class`, for example `mquery.plugins.archive:GzipPlugin`. |
| `yara_limit` | `MQUERY_YARA_LIMIT` | integer | `0` | Most files one search may scan with YARA-X. A search that goes over it stops and ends incomplete. `0` means no limit. |
| `match_limit` | `MQUERY_MATCH_LIMIT` | integer | `1000000` | Most matches one search may store. A search that finds more keeps the ones it has and ends incomplete. `0` means no limit. |
| `about` | `MQUERY_ABOUT` | string | empty | HTML shown on the About page. |
| `scrub_days` | `MQUERY_SCRUB_DAYS` | integer | `30` | Days between full verifications of each index segment. The indexer scrubs by this period (`--scrub-days` overrides it there), and `/api/health` warns about segments overdue by twice this. |
| `ursadb_fast_dir` | `MQUERY_URSADB_FAST_DIR` | path | empty | Directory on a fast disk (NVMe) for a copy of each index segment without its rows and tiles, made with `ursadb fast-copy` when the indexer builds or compacts a segment. Searches then read most index pages from there. Set it for the indexer, the workers and the web service. Each group gets a subdirectory. A copy that is missing or does not match its segment is not used. Segments built before it was set get no copy until compacted; `ursadb fast-copy SEGMENT DIR/GROUP` makes one in a directory that exists. See [Put the index on a fast disk](../guides/fast-disk.md). |

## yarax

| Key | Environment variable | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| `legacy_regex` | `YARAX_LEGACY_REGEX` | boolean | `false` | Compile rules with YARA-X's relaxed regex syntax, for rules written for classic YARA. |
| `externals` | `YARAX_EXTERNALS` | string | empty | Comma-separated externals to declare and set for every file. Allowed: `filename`, `filepath`, `extension`. |
| `scan_timeout` | `YARAX_SCAN_TIMEOUT` | integer | `60` | Seconds YARA-X may spend on one file before it gives up. |
| `hard_timeout` | `YARAX_HARD_TIMEOUT` | integer | `180` | Seconds one file may take from fetch to verdict before the worker kills its scan process. Must be larger than `scan_timeout`, or `mquery-daemon` refuses to start. |
| `max_file_size` | `YARAX_MAX_FILE_SIZE` | integer, bytes | `1073741824` (1 GiB) | Files larger than this are not read into memory. `0` means no limit. |
| `match_cap_limit` | `YARAX_MATCH_CAP_LIMIT` | integer | `0` | Upper bound for the per-pattern match cap. A file whose size plus 2 is above it can't be certified and is left incomplete. `0` means no bound. |
| `rules_cache` | `YARAX_RULES_CACHE` | integer | `8` | Compiled rulesets each scan process keeps loaded. |
| `compile_timeout` | `YARAX_COMPILE_TIMEOUT` | integer, seconds | `30` | Time the child process that compiles a rule may take. A rule that needs more is rejected. |
| `compile_memory` | `YARAX_COMPILE_MEMORY` | integer, bytes | `2147483648` (2 GiB) | Memory the compiling child process may use. A compile that needs more is answered with 503. |
| `compile_concurrency` | `YARAX_COMPILE_CONCURRENCY` | integer | `2` | Compiles that may run at once in one web process. When all are busy, a new submission waits up to 2 seconds, then is told to try again. |
| `compile_retry_after` | `YARAX_COMPILE_RETRY_AFTER` | integer, seconds | `600` | How long to remember that the translator gave no answer for a rule, so the same rule doesn't keep taking compile slots. |
| `worker_memory` | `YARAX_WORKER_MEMORY` | integer, bytes | `0` | Address space limit of each worker's scan process. `0` means no limit. |
| `translator_max_query` | `YARAX_TRANSLATOR_MAX_QUERY` | integer, bytes | `1048576` (1 MiB) | Longest index query the translator may produce. A rule whose query is longer gets no index plan, so it counts as a slow rule (see `query_allow_slow`). |
| `translator_near` | `YARAX_TRANSLATOR_NEAR` | boolean or integer, bytes | `0` (off) | Ask the index for strings whose grams lie close together, so that chunked segments narrow searches further. `true` means 256 bytes, the window chunked segments are built with. A number sets the span; 2 to 7 are refused. Keep it at or below 256, or those strings fall back to whole-file matching. Only helps on segments built with `--chunk-bytes`. See [Index chunks](../guides/add-samples.md#index-chunks-for-closer-matches). |
| `file_records` | `YARAX_FILE_RECORDS` | boolean | `false` | Keep a record of every file indexed from now on (YARA-X's `pe`, `elf`, `dotnet` and `macho` output, the first 4 KiB and the size), and answer a search from those records instead of reading files when its rules need nothing else. Records assume samples are never changed in place. Needs the yx2ursa package. |

## lanes

| Key | Environment variable | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| `enabled` | `LANES_ENABLED` | boolean | `false` | Put every search in a lane when it is submitted: `interactive`, `batch`, or the shared `sweep` that scans every file once for all broad rules waiting for it. Workers take interactive steps first. When `false`, every search is in the batch lane, first come first served. |
| `interactive` | `LANES_INTERACTIVE` | number from 0 to 1 | `0.001` | A search whose candidates take less than this share of the indexed bytes is interactive. It is also the lane's byte budget: a search that scans more moves down a lane. Must not be above `batch`. |
| `batch` | `LANES_BATCH` | number from 0 to 1 | `0.025` | Below this share a search is batch, from here on it goes to the sweep. Also the batch lane's byte budget. |
| `sweep_interval` | `LANES_SWEEP_INTERVAL` | integer, 0 or more | `3600` | Longest time, in seconds, a search waits for a shared sweep. A sweep starts sooner once the searches waiting for it would together read as much as the whole index. |
| `sweep_samples` | `LANES_SWEEP_SAMPLES` | string | empty | Comma-separated paths of indexed files that a search's rules are timed on before its sweep. Empty turns timing off. |
| `sweep_rule_budget` | `LANES_SWEEP_RULE_BUDGET` | number, 0 or more | `0.5` | CPU seconds per GB per rule, over a fixed pack of rules that match nothing (the cost it adds to a shared sweep). A search timed above it waits for a sweep of such slow searches. |
| `sweep_max_rules` | `LANES_SWEEP_MAX_RULES` | integer, more than 0 | `1000` | A search with more rules than this is treated as slow, and a sweep of slow searches holds at most this many rules. |
| `reserved_workers` | `LANES_RESERVED_WORKERS` | integer | `-1` | Workers of each `mquery-daemon` process (out of its `--scale`) that take interactive steps only. `-1` means half, rounded down. One worker of each process always takes every lane. Only used when `enabled` is `true`. |

## canary

| Key | Environment variable | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| `enabled` | `CANARY_ENABLED` | boolean | `false` | After each search, scan a small sample of the files the index left out, against a relaxed version of the search's plan, within about 10 seconds of CPU. A match there means the index wrongly excluded a file, and it is recorded with the search. An audit that can't run is retried up to 3 times, then shown as unavailable. One that can't draw its full sample within its share of that time is shown as partial. |

## webhook

| Key | Environment variable | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| `url` | `WEBHOOK_URL` | http or https URL | empty | Where the new and gone matches of livehunt rule sets and searches kept live are POSTed, when they have no webhook of their own. Empty sends nothing. |
| `secret_file` | `WEBHOOK_SECRET_FILE` | path | empty | File holding the secret that signs each POST with HMAC-SHA256 (`X-Mquery-Signature`). Without one, POSTs are not signed. |
| `allow_private_networks` | `WEBHOOK_ALLOW_PRIVATE_NETWORKS` | boolean | `false` | Allow webhooks, and rule library git sources, on loopback, private, link-local and cloud metadata addresses. These are refused by default so that a URL cannot reach services inside your network. |

## library

| Key | Environment variable | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| `cache_dir` | `LIBRARY_CACHE_DIR` | path | empty | Directory that rule library syncs fetch git sources into, a fresh subdirectory each, deleted afterwards. Empty uses the system's temporary directory. That is `/tmp` in a container, a tmpfs, so a sync takes up to `max_bytes` of memory there; the Compose setup sets it to `LIBRARY_DIR` on the host. |
| `max_bytes` | `LIBRARY_MAX_BYTES` | integer, more than 0 | `268435456` (256 MiB) | A fetch that takes more bytes than this is given up. |
| `fetch_timeout` | `LIBRARY_FETCH_TIMEOUT` | integer, more than 0 | `300` | A fetch that takes more seconds than this is given up. |

## quality

The rule quality check (the editor's "Check rule", `POST /api/yara/quality`, `mquery check`) searches these worker groups for a rule, waits up to `timeout`, and reports the goodware files it matches and the family files it misses. Each web process runs at most 4 checks at once.

The endpoint takes `{"raw_yara": ..., "family_group": ...}` (`family_group` optional: some of the configured family groups, comma-separated) from a user who may search, and answers with a `goodware` and a `family` part: `files`, `matched`, matches per rule (`rules`), `complete`, a `text` line, the first goodware `hits` and the first family `misses`. A user who may also download files gets the `job` of a family search with misses, kept so that `GET /api/job/{job}/explain?file=` (`mquery why`) can say why a file was missed, until their next check or an hour. Check searches run in the interactive lane and stay out of job lists, so keep these groups small.

| Key | Environment variable | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| `goodware_group` | `QUALITY_GOODWARE_GROUP` | string | empty | Comma-separated worker groups of known-good files. Matches there are false positives. Empty turns that part of the check off. |
| `family_group` | `QUALITY_FAMILY_GROUP` | string | empty | Comma-separated worker groups of files a rule should match. A check may name some of them. Empty turns that part of the check off. |
| `timeout` | `QUALITY_TIMEOUT` | integer, more than 0 | `20` | Seconds a check waits for its searches before it reports what they found so far. |

## Other environment variables

| Variable | Used by | Meaning |
| --- | --- | --- |
| `MQUERY_URSADB_BIN` | `mquery-indexer run` | Path of the `ursadb` program, when `--ursadb-bin` is not given. Without either, `ursadb` is looked up on `PATH`. |

For the variables that `compose.yaml` reads, see [Compose](compose.md).

## Settings stored in the database

These settings live in the database and are edited on the Config page of the web UI, by an admin. They are not read from the environment.

| Key | Default when unset | Meaning |
| --- | --- | --- |
| `auth_enabled` | off | `true` turns authentication on for all users. |
| `auth_default_roles` | none: signed-in users get only their token's roles | Comma-separated roles every logged-in user gets, on top of the roles in their token. An unknown role name is refused when you save it. With authentication off, role checks are skipped; this then only decides whether users can list and cancel each other's searches. Roles: `admin`, `user`, `nobody`. |
| `openid_url` | none | OpenID Connect base URL. |
| `openid_client_id` | none | OpenID client ID. Roles are read from this client in the token. |
| `openid_secret` | none | Public key used to verify tokens (base64 DER). Required once `auth_enabled` is `true`. |
| `query_allow_slow` | off | `true` lets users run searches that end up scanning the whole sample collection. |

`auth_enabled` and `query_allow_slow` take the same boolean values as the environment settings (`true`, `1`, `yes`, `on`, or `false`, `0`, `no`, `off`). Any other value is refused when you save it.

See [Authentication](../guides/enable-auth.md) before turning on `auth_enabled`.

Each active plugin can add its own keys, listed on the Config page under the plugin's class name once a daemon that loads the plugin has started. The bundled plugins use these:

| Plugin | Keys |
| --- | --- |
| `RegexBlacklistPlugin` | `blacklist_pattern` |
| `CuckooAnalysisMetadata` | `path` |
| `MalwarecageUploadsMetadata` | `mwdb_url`, `mwdb_api_url`, `mwdb_api_token` |
| `ExampleTagPlugin` | `tag`, `tag_url` |

## Related

- [Deploy for production](../guides/deploy.md)
- [Admission and lanes](../internals/admission-and-lanes.md)
- [Compose files](compose.md)
