# Put the index on a fast disk

This page shows how to keep the small, often-read parts of the index on a fast disk. A large index is cheapest on hard disks, but a search on a cold cache spends most of its time waiting for the disk to seek. Most of those seeks land in the small parts of each segment (header, directory and file tables), not in the rows and tiles that hold the bulk of the data. mquery can keep a copy of those small parts on a fast disk (an NVMe) and read only the rows and tiles from the hard disk.

The copy takes about 20 MB per large segment and a little more for its files: 30 MB for a segment of 2.3 GB of malware, 22 MB for one of 40,000 files with 0.58 GB. With the copy in memory, which stands for a much faster disk, a cold rule took 1.4 ms instead of 2.5 ms (p50, measured in a cloud container, estimate). A hard disk has to seek for each part, so it should gain more; that was not measured. See the [ursadb performance page](https://r0ny123.github.io/ursadb/concepts/performance/#fast-copy).

```mermaid
flowchart TB
    search[Search] --> fast[("Fast copy on NVMe<br>header, directory, file tables")]
    search --> hdd[("Segment on hard disk<br>rows and tiles")]
```

*Notice that once a segment is open with a valid fast copy, section lookups use the copy and only rows and tiles come from the hard disk.*

## Turn it on

Set `ursadb_fast_dir` (`MQUERY_URSADB_FAST_DIR`) to a directory on the fast disk, for the indexer, the workers and the web service. With Docker Compose, make the directory owned by the container user:

```sh
sudo install -d -o 10001 -g 0 /mnt/nvme/mquery-fast
```

Then mount it in all three services with a `compose.override.yaml` next to `compose.yaml`, which `docker compose` reads on its own:

```yaml
services:
  web:
    environment:
      MQUERY_URSADB_FAST_DIR: /var/lib/mquery/fast
    volumes:
      - /mnt/nvme/mquery-fast:/var/lib/mquery/fast:ro
  daemon:
    environment:
      MQUERY_URSADB_FAST_DIR: /var/lib/mquery/fast
    volumes:
      - /mnt/nvme/mquery-fast:/var/lib/mquery/fast:ro
  indexer:
    environment:
      MQUERY_URSADB_FAST_DIR: /var/lib/mquery/fast
    volumes:
      - /mnt/nvme/mquery-fast:/var/lib/mquery/fast
```

Use the same path inside every container. Only the indexer writes there. Apply it with `docker compose up -d`. The [Compose reference](../reference/compose.md) lists the mounts that come from `compose.yaml`.

## What the indexer does

From then on the indexer writes a fast copy of each segment it builds or compacts, under `<fast dir>/<group>/`, before it publishes the segment. Garbage collection deletes the copies of segments it removes. The copy is only ever an extra. A copy that fails to write is logged and the segment is read from the hard disk as before. A copy that is missing, out of date or unreadable is ignored. A scrub that finds a bad copy deletes it and leaves the segment healthy.

## Copy the segments you already have

Segments built before you set the directory get no copy until they are compacted. To make copies now, run `ursadb fast-copy` on each one:

```sh
docker compose exec indexer sh -c '
  mkdir -p /var/lib/mquery/fast/default
  for s in /var/lib/mquery/s2/default/segments/*.s2seg; do
    ursadb fast-copy "$s" /var/lib/mquery/fast/default
  done'
```

Replace `default` with the group name if you use more than one group. A copy of a segment that is no longer live is removed by the next garbage collection.

## Back up

The fast copy holds nothing that is not in the segments, so it does not need a backup. After a restore, copy the segments again as above.

## Related

- [Index client](../internals/index-client.md)
- [Configuration](../reference/configuration.md)
- [ursadb: fast copy and I/O](https://r0ny123.github.io/ursadb/internals/fast-copy-and-io/)
