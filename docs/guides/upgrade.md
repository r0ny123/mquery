# Upgrade and roll back

This page shows how to move to a new version and how to go back if it goes wrong. An upgrade is a new image plus database migrations. The web service runs the migrations when it starts, before it serves anything, and the daemon and indexer wait until it is healthy. If a migration fails, the web service logs the error and keeps restarting, `docker compose up --wait` fails, and the daemon and indexer do not start.

## Upgrade

1. [Back up](backup-and-restore.md). Migrations change the database, and the backup is how you go back.
2. Get the new code and build it under a new tag:

    ```sh
    git pull
    MQUERY_TAG=2026-12-08 docker compose build
    ```

3. Set `MQUERY_TAG=2026-12-08` in `.env`, stop the old workers and start the new version:

    ```sh
    docker compose stop daemon
    docker compose up -d --wait
    ```

4. Check that the services are healthy (`docker compose ps`) and run a search.

Some migrations rebuild an index on a large table, and writes to that table wait while it runs, so the web service takes longer to come up. The cost estimates added in December 2026 rebuild an index on the file catalog: about 1 second per 18 million catalog rows. Running searches are not lost: their steps are leased from Postgres, and a step whose worker stopped is picked up again by the new workers.

The old workers have to stop first because they do not know about revocations: when a [canary audit](../internals/certificates-and-canaries.md) finds a file the index missed, earlier results of that rule plan are no longer reused. The migration that added this also revokes the results of every miss already on record, and an old worker would keep using them.

To move to 2.0 from the original mquery 1.x, do not pull it into the old folder: follow [Test 2.0 beside an older mquery](move-from-1x.md), which leaves the old one running. The rest of this section is for an installation that already uses `compose.yaml`.

To move to 2.0, register every sample again with `mquery-indexer add`, which indexes it: 2.0 reads only the index format it writes. Let the web service finish its migrations first, then restart all workers together, since old and new workers must not share a queue. After replacing the YARA-X package in place, restart mquery as well: until then new rules are refused. The values that import hash searches keep, and earlier verdicts, belong to one build of YARA-X, so after it changes the first import hash search scans every file again.

The old names `mquery-s2-indexer`, `MQUERY_S2_BIN`, `--s2-bin` and `S2_DIR` are gone. Use `mquery-indexer`, `MQUERY_URSADB_BIN`, `--ursadb-bin` and `URSADB_DIR`. The script `src/utils/mquery.py` is gone too: use the [`mquery` command](use-the-cli-and-sdk.md), where `mquery matches JOB --wait --save DIR` downloads the samples.

## Roll back

```mermaid
flowchart TB
    A[Upgrade went wrong] --> B{Did the new version<br/>add a migration?}
    B -->|no| C[Set MQUERY_TAG back<br/>docker compose up -d --wait]
    B -->|yes| D[Restore the pre-upgrade backup<br/>into a fresh install with the old tag]
```

*Notice that only a version that added a migration needs the backup to go back.*

If the new version has not run any migration (check the release notes), set `MQUERY_TAG` back to the old tag and run `docker compose up -d --wait`.

If it has, the old version may not understand the new database. Restore the backup taken before the upgrade into a fresh install with the old tag (see [Back up and restore](backup-and-restore.md)). Searches run after the upgrade are lost.

## Index generations

A damaged index alone does not need a rollback of the whole install; see [Roll back the index](add-samples.md#roll-back-the-index).

## Related

- [Back up and restore](backup-and-restore.md)
- [Deploy for production](deploy.md)
- [Job pipeline and queue](../internals/job-pipeline-and-queue.md)
