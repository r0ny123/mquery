# Command line

mquery installs two programs: `mquery-daemon`, which runs the scan workers, and `mquery-indexer`, which adds samples to the catalog and builds the index. The web server has no program of its own; run it with `uvicorn mquery.app:app`. All of them read the settings described in [Configuration](configuration.md).

!!! info "In short"
    - `mquery-daemon` runs the scan workers of one group; `--scale` sets how many.
    - `mquery-indexer` adds and retires samples, runs the indexer service and manages index generations (`run`, `rollback`, `gc`, `scrub`).
    - In a compose deployment, run both inside their containers with `docker compose exec`.

In a compose deployment, run them inside the containers, for example:

```sh
docker compose exec indexer mquery-indexer add default /mnt/samples/sample.exe
```

## mquery-daemon

Starts the workers that run searches. It registers its agent group, starts `--scale` worker processes and watches them. If a worker exits, the daemon exits too, so that a supervisor restarts them together.

```text
usage: mquery-daemon [-h] [--scale SCALE] [group_id]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `group_id` | `default` | Agent group to join. It must match the group the samples were indexed into. |
| `--scale SCALE` | `1` | Number of worker processes that scan files with YARA-X. With `lanes.enabled`, some of them take interactive steps only (see `lanes.reserved_workers`). |

The daemon refuses to start when `yarax.hard_timeout` is not larger than `yarax.scan_timeout`.

```sh
mquery-daemon --scale 4
```

## mquery-indexer

Manages the catalog of samples and the ursadb index generations built from it. Each command works on one agent group.

```text
usage: mquery-indexer [-h]
                      {add,retire,place,run,rollback,gc,scrub,migrate-store,compact-store,verify-store} ...
```

### add

Adds files to the group's catalog. The next `run` indexes them.

```text
usage: mquery-indexer add [-h] [--store STORE | --force]
                          group_id paths [paths ...]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `group_id` | required | Agent group to add the files to. |
| `paths` | required | Files to add, or folders. A folder stands for the regular files under it, at any depth; symlinks in it are not followed, and the store and the default data directory are left out. |
| `--store STORE` | none | Append the files, zstd-compressed, to the pack files of this sample store, and index the stored copies. |
| `--force` | off | Register raw files again even if they are unchanged. Not with `--store`. |

Without `--store`, files are indexed where they are. A raw file whose device, inode, size, modification and change time match its last registration is skipped. `run` also rechecks these stamps itself, up to 1000 files per step in a rolling pass, and registers changed files again, so a file changed in place is indexed again once the pass reaches it.

Every path is checked before any is registered. A path that is not a readable regular file, or whose name holds a newline, carriage return, NUL or bytes that are not UTF-8, stops the command with an error, and nothing from that call is added. Folders that cannot be read, and files like that inside a folder, are left out instead: the command adds the rest, prints what it left out and exits with status 1. Files are registered 10,000 at a time, so one that disappears in the middle of a long call can stop it after some were added; run it again to add the rest.

```sh
mquery-indexer add default /mnt/samples
```

### retire

Excludes files from searches: a retired file is no longer a candidate, swept or reused, in any group. It works on every registration of each path. Prints the number of registrations retired.

```text
usage: mquery-indexer retire [-h] paths [paths ...]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `paths` | required | Catalog paths, or for stored samples the paths they were added from. Symlinks are resolved. |

Files that are missing from disk are never retired on their own.

```sh
mquery-indexer retire /mnt/samples/a.exe
```

### place

Adds files to the sample store of the group whose disk has the most free space. A file that is already placed stays in its group. The files are stored zstd-compressed under the chosen root.

```text
usage: mquery-indexer place [-h] --sample-root GROUP DIR paths [paths ...]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `paths` | required | Files to add. |
| `--sample-root GROUP DIR` | required | An existing sample store directory and the group it belongs to. Give it once per group. |

```sh
mquery-indexer place --sample-root disk1 /srv/disk1 --sample-root disk2 /srv/disk2 new/*.exe
```

### run

Indexes new catalog files into `ursadb` segments. Each step builds one batch of new files or merges segments, publishes the result as the group's next generation, then deletes old generations. New files are still indexed and published while a merge runs. Without `--once` it keeps polling for new files. Every step is safe to kill and restart.

```text
usage: mquery-indexer run [-h] [--data-dir DATA_DIR]
                          [--keep-generations KEEP_GENERATIONS]
                          [--ursadb-bin URSADB_BIN] [--batch-size BATCH_SIZE]
                          [--batch-mib BATCH_MIB] [--min-merge MIN_MERGE]
                          [--memory-mib MEMORY_MIB] [--workers WORKERS]
                          [--chunk-bytes CHUNK_BYTES]
                          [--poll-interval POLL_INTERVAL]
                          [--scrub-days SCRUB_DAYS]
                          [--scrub-interval SCRUB_INTERVAL] [--once]
                          [group_id]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `group_id` | `default` | Agent group to index. |
| `--data-dir DATA_DIR` | `/var/lib/mquery/s2` | Directory of the index. Each group gets a subdirectory. It must be on a local filesystem, since the group lock is an `flock`. |
| `--keep-generations N` | `3` | Newest generations to keep. Older ones are deleted unless a running search still uses them. While the index is healthy, the running indexer also deletes one of the newest a day after it was replaced: after a merge it holds a second copy of the index. |
| `--ursadb-bin URSADB_BIN` | `$MQUERY_URSADB_BIN`, else `ursadb` on `PATH` | Path of the `ursadb` program. |
| `--batch-size N` | `100000` | Most files in one batch. |
| `--batch-mib N` | half of `--memory-mib` | End a batch once its files hold this many MiB. At least 1. The default is what a build has room for in one piece. |
| `--min-merge N` | `32` | Merge this many neighbouring segments of one kind and size class (sizes within a factor of two) at once. Smaller segments are merged early, 4 at a time, while they total under 1 GiB. When no new files wait, 4 segments of any class are merged if they total under 64 GiB and under a quarter of the free disk (not with `--once`). New files stop being indexed during a merge once 3 times this many segments of that size class or smaller wait, so a search never has to open too many. |
| `--memory-mib N` | `3072` (3 GiB) | Memory a build may work in, passed to `ursadb build --memory-mib`. A batch that needs more is built in pieces that are then merged: the same answers, but slower. The default fits the indexer's 4 GiB container. On a machine with memory to spare, raise this together with [`INDEXER_MEMORY`](compose.md). Where memory also has room for the files of two batches twice over, the next batch is read from disk while one is built; the default container has that room for small batches only. |
| `--workers N` | not passed | Passed to `ursadb build --workers`. Unset, `ursadb` uses one per usable CPU, at most 8. |
| `--chunk-bytes N` | off | Build chunked segments with chunks of about `N` bytes, at least 1020. Chunked segments merge only with chunked segments of the same chunk size, and whole-file segments only with whole-file ones. See [Index chunks](../guides/add-samples.md#index-chunks-for-closer-matches). |
| `--poll-interval SECONDS` | `5.0` | Wait between checks for new files when there is nothing to do. `mquery-indexer add` wakes the indexer after every 10,000 files and at its end. After fewer files than that, the next ones wait until the interval is over. After a failure the wait doubles, up to 300 seconds. |
| `--scrub-days N` | `scrub_days` setting, `30` | Days between full verifications of each segment. |
| `--scrub-interval SECONDS` | `600` | Least time between two scrubs. Each scrub verifies one segment. |
| `--once` | off | Index everything that is waiting, then exit. |

```sh
mquery-indexer run default --once
```

### rollback

Makes an older generation of the group current again. Searches use it at once.

```text
usage: mquery-indexer rollback [-h] [--generation GENERATION] [group_id]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `group_id` | `default` | Agent group. |
| `--generation N` | the previous one | Generation to make current. By default, the one that was current before the current one was published. |

```sh
mquery-indexer rollback default --generation 41
```

### gc

Deletes old generations and the segment files no remaining generation lists. `run` does this after every step, so you rarely need it.

```text
usage: mquery-indexer gc [-h] [--data-dir DATA_DIR]
                         [--keep-generations KEEP_GENERATIONS]
                         [group_id]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `group_id` | `default` | Agent group. |
| `--data-dir DATA_DIR` | `/var/lib/mquery/s2` | Directory of the index. |
| `--keep-generations N` | `3` | Newest generations to keep. The current generation and generations used by unfinished searches are always kept. At least 1. |

```sh
mquery-indexer gc default --keep-generations 2
```

### scrub

Verifies segments in full: every page checksum, the digest, and that the contents fit together. A segment built from files gets only a quick check when it is published, a merged one is read in full first, and `run` scrubs each segment once every `--scrub-days` in a separate process that holds no lock. This command does the same on demand.

```text
usage: mquery-indexer scrub [-h] [--data-dir DATA_DIR]
                            [--scrub-days SCRUB_DAYS] [--all] [--status]
                            [group_id]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `group_id` | `default` | Agent group. |
| `--data-dir DATA_DIR` | `/var/lib/mquery/s2` | Directory of the index. |
| `--scrub-days N` | `scrub_days` setting, `30` | A segment is due once its last scrub is this many days old. |
| `--all` | off | Scrub every segment now, due or not. |
| `--status` | off | Scrub nothing. Print the failed and overdue segments of every group as JSON, and exit with status 1 if any segment failed. |

```sh
mquery-indexer scrub default --status
```

### migrate-store, compact-store, verify-store

Look after a sample store written with `add --store`. See
[Look after the store](../guides/add-samples.md#look-after-the-store).

```text
usage: mquery-indexer migrate-store [-h] [--data-dir DATA_DIR] store
usage: mquery-indexer compact-store [-h] [--data-dir DATA_DIR] store
usage: mquery-indexer verify-store [-h] store
```

| Command | What it does |
| --- | --- |
| `migrate-store` | Moves the samples of a store kept a file each into packs. Stopped, it carries on when run again. |
| `compact-store` | Rewrites the packs that are mostly retired samples, and deletes the old packs. |
| `verify-store` | Checks every packed sample against its name and catalog size; exits with status 1 on a failure. |

`--data-dir` (default `/var/lib/mquery/s2`) is the indexer's data directory:
builds in progress there are waited for. Both commands that move samples
refuse to start while a search other than a livehunt is running.

## Related

- [Add samples](../guides/add-samples.md)
- [Sample store](../internals/sample-store.md)
- [Index client](../internals/index-client.md)
