# Upgrade and roll back

An upgrade is a new image plus database migrations. The web service runs
the migrations when it starts, before it serves anything, and the daemon
and indexer wait until it is healthy. If a migration fails, the web
service logs the error and keeps restarting, `docker compose up --wait`
fails, and the daemon and indexer do not start.

## Upgrade

1. [Back up](backup-and-restore.md). Migrations change the database, and
   the backup is how you go back.
2. Get the new code and build it under a new tag:

    ```sh
    git pull
    MQUERY_TAG=2026-12-08 docker compose build
    ```

3. Set `MQUERY_TAG=2026-12-08` in `.env` and restart:

    ```sh
    docker compose up -d --wait
    ```

4. Check that the services are healthy (`docker compose ps`) and run a
   search.

Some migrations rebuild an index on a large table, and writes to that
table wait while it runs, so the web service takes longer to come up. The
cost estimates added in December 2026 rebuild an index on the file
catalog: about 1 second per 18 million catalog rows.

Running searches are not lost: their steps are leased from Postgres, and a
step whose worker stopped is picked up again by the new workers.

## Roll back

```mermaid
flowchart TD
    A[Upgrade went wrong] --> B{Did the new version<br/>add a migration?}
    B -->|no| C[Set MQUERY_TAG back<br/>docker compose up -d --wait]
    B -->|yes| D[Restore the pre-upgrade backup<br/>into a fresh install with the old tag]
```

If the new version has not run any migration (compare `src/migrations` of
the two versions), set `MQUERY_TAG` back to the old tag and run
`docker compose up -d --wait`.

If it has, the old version may not understand the new database. Restore
the backup taken before the upgrade into a fresh install with the old tag
(see [Restore](backup-and-restore.md#restore)). Searches run after the
upgrade are lost.

## Index generations

A damaged index alone does not need a rollback of the whole install. See
[Roll back the index](add-samples.md#roll-back-the-index).
