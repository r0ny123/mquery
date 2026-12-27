# Back up and restore

This page shows how to back up a deployment and restore it into a fresh install. `deploy/backup.sh` copies the two things mquery cannot recreate on its own: the Postgres database (searches, matches, settings, the catalog of indexed files) and the index. It does not copy the samples; back those up your own way. If you keep them in a sample store, back up the store together with the database: the catalog names each sample's place in its pack, and `migrate-store` and `compact-store` move samples, so run those between backups, not during one.

## Back up

Run the backup from the repository root, where `compose.yaml` is:

```sh
deploy/backup.sh backup /mnt/backups/mquery-$(date +%F)
```

The script stops the indexer for the duration, so no generation is published or deleted while it copies. Searches keep running. It writes `mquery.dump` (a `pg_dump` custom-format archive) and an `s2/` copy of the index into a `.partial` folder and renames it only at the end, so a folder without `.partial` is always a complete backup. It refuses to write into a folder that already exists.

To run it every night, add a cron entry for the user that runs Docker:

```text
30 2 * * * cd /opt/mquery && deploy/backup.sh backup /mnt/backups/mquery-$(date +\%F)
```

Old backups are not deleted for you. Each one holds a full copy of the index, so remove old ones on a schedule too.

## Restore

Restore only goes into a fresh install: a database that has never been started and an empty index directory. That way it can never overwrite a live system by mistake.

```sh
docker compose down
mv postgres postgres.old
mv s2 s2.old
deploy/backup.sh restore /mnt/backups/mquery-2026-12-08
```

Use the `POSTGRES_DIR` and `URSADB_DIR` paths from your `.env` in place of `postgres` and `s2`. The script starts Postgres, checks that the database and index are empty, restores both and starts every service. The backup does not include your settings. `.env` and `secrets/` hold the database password and other credentials, so keep them in a protected backup or a secrets manager, never in version control; only a copy with the secrets taken out belongs there. Keep any `compose.override.yaml` with the backup too. Restore into the same mquery version the backup came from, then [upgrade](upgrade.md) if needed.

## Related

- [Upgrade and roll back](upgrade.md)
- [Compose files](../reference/compose.md)
- [Sample store](../internals/sample-store.md)
