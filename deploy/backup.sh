#!/bin/sh
# Back up a compose deployment, or restore one into a fresh install: the
# Postgres database (jobs, results, settings, the index catalog) and the
# index. Samples are not copied; back them up your own way. The index can
# always be rebuilt from the samples, the database can't. A sample store's
# packs are only appended to, so a copy of them taken after the database
# dump holds every sample the dump names, unless `mquery-indexer
# migrate-store` or `compact-store` ran in between.
#
#   deploy/backup.sh backup  /mnt/backups/mquery-2026-12-07
#   deploy/backup.sh restore /mnt/backups/mquery-2026-12-07
#
# Run it from the repository root, where compose.yaml is. Restore only
# goes into an empty index directory and a database that has never been
# started, so it can never destroy a live install: move the old ones
# aside first.
set -eu

usage() { echo "usage: $0 backup|restore DIR" >&2; exit 2; }
[ $# -eq 2 ] || usage
action=$1
case $2 in
/*) dir=$2 ;;
*) dir=$PWD/$2 ;;
esac

# Index files belong to the container user and may be unreadable from the
# host, so they are copied by a throwaway container that mounts the index
# where the services do.
in_index() { # in_index [MOUNT:PATH] COMMAND...: run as root next to the index
    mount=$1
    shift
    docker compose run --rm --no-deps -T --user 0:0 --cap-add CHOWN \
        --cap-add DAC_OVERRIDE --cap-add FOWNER -v "$mount" indexer "$@"
}

case $action in
backup)
    [ ! -e "$dir" ] || { echo "$dir already exists" >&2; exit 1; }
    tmp="$dir.partial"
    rm -rf "$tmp"
    mkdir -p "$tmp"
    # The indexer publishes generations and deletes old segments, so it
    # stays stopped from the database dump to the end of the index copy.
    running=$(docker compose ps --status running --services)
    case " $(echo "$running" | tr '\n' ' ') " in
    *" indexer "*) was_running=yes ;;
    *) was_running= ;;
    esac
    trap '[ -z "$was_running" ] || docker compose start indexer' EXIT
    trap 'exit 1' INT TERM HUP
    docker compose stop indexer
    docker compose exec -T postgres pg_dump -U postgres -Fc mquery >"$tmp/mquery.dump"
    # Owned by whoever runs the backup, so it can be read and deleted
    # without root. The services take the files back when they start.
    in_index "$tmp:/backup" sh -c \
        "cp -a /var/lib/mquery/s2 /backup/s2 && chown -R $(id -u):$(id -g) /backup/s2"
    mv "$tmp" "$dir"
    echo "Backed up to $dir"
    ;;
restore)
    [ -s "$dir/mquery.dump" ] && [ -d "$dir/s2" ] || {
        echo "$dir has no mquery.dump and s2/" >&2
        exit 1
    }
    docker compose up -d --wait postgres
    tables=$(docker compose exec -T postgres psql -U postgres -d mquery -Atc \
        "select count(*) from information_schema.tables where table_schema = 'public'")
    [ "$tables" = 0 ] || { echo "The database is not empty" >&2; exit 1; }
    in_index "$dir/s2:/backup:ro" sh -c \
        '[ -z "$(ls -A /var/lib/mquery/s2)" ] || { echo "The index directory is not empty" >&2; exit 1; }'
    docker compose exec -T postgres pg_restore -U postgres -d mquery \
        --single-transaction --no-owner <"$dir/mquery.dump"
    in_index "$dir/s2:/backup:ro" cp -a /backup/. /var/lib/mquery/s2/
    docker compose up -d --wait
    echo "Restored from $dir"
    ;;
*) usage ;;
esac
