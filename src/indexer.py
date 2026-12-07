#!/usr/bin/env python
import argparse
import hashlib
import logging
from multiprocessing import Pool
from time import sleep, time
import os
from zmq.error import Again  # type: ignore
from os import getpid
from typing import Optional

from .db import Database
from .lib import filerecord, yarax
from .plugins import PluginManager
from .util import setup_logging
from .models.queuedfile import QueuedFile
from .lib.ursadb import UrsaDb, clean_name, fs_path
from .config import app_config


COMPACT_THRESHOLD = 0
"""Global variable dependeng on number of workers"""

GROUP_ID = ""
"""The ursadb ("agent group") this indexer feeds."""

# A file that could not be indexed yet is looked at again after this long.
HOLD_BACK_SECONDS = 30


def file_snapshot(path: str) -> Optional[tuple[int, int, int]]:
    """Size, modification time and change time of a local file, None for
    anything else (a path that a plugin fetches, say)."""
    try:
        info = os.stat(fs_path(path))
    except OSError:
        return None
    return info.st_size, info.st_mtime_ns, info.st_ctime_ns


def still_being_written(path: str, min_age: int) -> bool:
    """Is this a local file that was written to in the last `min_age`
    seconds?

    ursadb indexes a file as it is right now and the entry is never
    refreshed. A file whose producer is still writing it has to wait in
    the queue until it has been quiet for a while. Producers that can
    pause for longer than that have to write somewhere else and rename
    the finished file into place.

    The time of the last write is taken from ctime, which the kernel
    sets on every write. The mtime can be anything: a file unpacked with
    a date in the future would wait in the queue until that date.
    """
    snapshot = file_snapshot(path)
    if min_age <= 0 or snapshot is None:
        return False
    return time() - snapshot[2] / 10**9 < min_age


def is_empty(path: str) -> bool:
    snapshot = file_snapshot(path)
    return snapshot is not None and snapshot[0] == 0


def supports_empty_files(ursa: UrsaDb) -> bool:
    try:
        result = ursa.status().get("result")
    except Again:
        return False
    capabilities = (
        result.get("capabilities") if isinstance(result, dict) else None
    )
    return isinstance(capabilities, list) and "empty_files" in capabilities


def save_record(db: Database, path: str, stored: bool = False) -> None:
    """Keep YARA-X's view of the file (of the bytes it holds, when it is
    a `stored` sample), so that rules which need nothing else can later
    be answered without reading it again. The stamp comes from the
    descriptor the bytes were read from."""
    try:
        data, info = yarax.read_file_stat(
            path, app_config.yarax.max_file_size, stored=stored
        )
        db.save_file_record(
            path,
            filerecord.stamp(info),
            hashlib.sha256(data).hexdigest(),
            yarax.engine_version(),
            len(data),
            filerecord.extract(data),
        )
    except yarax.ReadFailed:
        pass  # Too large, or gone: the scan worker reads it as usual.
    except Exception:
        logging.warning("No YARA-X record for %s", path, exc_info=True)


def filter_paths(
    plugins: PluginManager, paths: list[str], pid: int
) -> list[str]:
    """Run the filter plugins on every path, and return the paths to index.

    A file that a plugin can't handle (missing from s3, broken archive...)
    is skipped. It used to take the whole worker down, and since the file
    stayed in the queue the next worker picked up the same batch and died
    the same way, forever.
    """
    result = []
    for file_path in paths:
        try:
            final_path = plugins.filter(file_path)
        except Exception:
            logging.warning(
                "%s: Filter failed for %s, skipping it",
                pid,
                file_path,
                exc_info=True,
            )
            continue
        if final_path is None:
            logging.debug("%s: Filtering out file %s", pid, file_path)
            continue
        if not clean_name(final_path):
            # ursadb keeps one name per line. This one would come back
            # from a search as something else.
            logging.warning(
                "%s: %r cannot be stored in the index, skipping it",
                pid,
                final_path,
            )
            continue
        result.append(final_path)
    return result


def index_batch(
    job: tuple[list[QueuedFile], list[str], list[str]],
) -> list[QueuedFile]:
    """Index a batch and return the files that are done with the queue.
    Files that are still being written are not: they stay queued."""
    batch, index_types, tags = job
    pid = getpid()
    assert batch, (
        "This function shouldn't be called without files, likely a bug."
    )

    min_age = app_config.mquery.index_min_file_age
    index_empty = app_config.mquery.index_empty_files
    seen = {}
    ready = []
    for row in batch:
        if still_being_written(row.path, min_age):
            continue
        seen[row.path] = file_snapshot(row.path)
        ready.append(row)
    if len(ready) < len(batch):
        logging.info(
            "%s: %s files are still being written, leaving them queued",
            pid,
            len(batch) - len(ready),
        )
    if not ready:
        return []

    db = Database()
    ursa = UrsaDb(app_config.mquery.backend)
    plugins = PluginManager(app_config.mquery.plugins, db)
    db.engine.dispose()

    while True:
        try:
            while len(ursa.datasets()) > COMPACT_THRESHOLD:
                if db.searches_running(GROUP_ID):
                    # A search holds on to its datasets by id, and
                    # compaction would take them away under it. It can
                    # wait: more datasets only make ursadb a bit slower.
                    logging.info(
                        "%s: A search is running, compacting later", pid
                    )
                    break
                ursa.execute_command("compact smart;")
            break
        except Again:
            logging.info("%s: (worker temporarily blocked)", pid)
            sleep(15)

    try:
        if index_empty is None:
            index_empty = supports_empty_files(ursa)
        prepared = [
            (row, filter_paths(plugins, [row.path], pid)) for row in ready
        ]

        # Look again, now that the slow part is over and ursadb is next:
        # a file written to since the first look goes back to the queue.
        # So does an empty one, unless the ursadb in use is known to index
        # empty files: older ones skip them without a word, and the file
        # would be gone from the queue and missing from every search.
        done = []
        ursadb_batch = []
        for row, final in prepared:
            if file_snapshot(row.path) != seen[row.path] or (
                still_being_written(row.path, min_age)
            ):
                logging.info(
                    "%s: %s changed, leaving it queued", pid, row.path
                )
                continue
            if not index_empty and any(is_empty(path) for path in final):
                logging.warning(
                    "%s: %s is empty and empty file indexing is disabled, "
                    "leaving it queued",
                    pid,
                    row.path,
                )
                continue
            done.append(row)
            ursadb_batch.extend(final)

        if not ursadb_batch:
            logging.debug("%s: Nothing left to index in this batch.", pid)
            return done

        logging.debug(
            "%s: Batch preprocessed, asking ursadb to index it.", pid
        )

        while True:
            try:
                ursa.index(
                    ursadb_batch,
                    index_types=index_types,
                    tags=tags,
                    verify_duplicates=False,
                )
                logging.debug("%s: Ursadb indexing completed", pid)
                break
            except Again:
                logging.info("%s: (worker temporarily blocked)", pid)
                sleep(15)

        if app_config.yarax.file_records and filerecord.usable():
            for path in ursadb_batch:
                save_record(db, path)
    finally:
        # Also when something went wrong: filters may have downloaded or
        # unpacked files that would otherwise stay on disk.
        plugins.cleanup()
        logging.debug("%s Cleanup completed", pid)

    return done


def index_batch_job(
    job: tuple[list[QueuedFile], list[str], list[str]],
) -> tuple[list[QueuedFile], list[QueuedFile]]:
    """index_batch for the pool: the files that are done with the queue,
    and the ones that have to stay in it."""
    done = index_batch(job)
    done_ids = {row.id for row in done}
    return done, [row for row in job[0] if row.id not in done_ids]


def indexer_main(group_id: str, scale: int) -> None:
    """Do the indexing in an infinite loop."""
    logging.info("Starting indexer for group %s", group_id)
    logging.info("Workers: %s", scale)

    global COMPACT_THRESHOLD, GROUP_ID
    GROUP_ID = group_id
    COMPACT_THRESHOLD = scale * 20 + 40
    logging.info("Compact threshold: %s", COMPACT_THRESHOLD)

    db = Database()

    # How many files should one worker index at once
    BATCH_SIZE = 1000

    # Don't get all the files from the database at once, to avoid huge queries
    LIMIT = scale * 100 * BATCH_SIZE

    while True:
        pending = db.get_pending_files(group_id, LIMIT)
        if not pending:
            logging.debug("No pending files left.")
            sleep(15)  # Wait a bit to collect some files.
            continue

        index_types, tags = pending[0].index_types, pending[0].tags
        logging.debug("We are indexing type=%s, tags=%s", index_types, tags)

        batches = []
        next_batch = []
        for f in pending:
            next_batch.append(f)
            if len(next_batch) >= BATCH_SIZE:
                batches.append(next_batch)
                next_batch = []

        if next_batch:
            batches.append(next_batch)

        types_str = ",".join(type for type in index_types)
        tags_str = ",".join(tag for tag in tags)
        logging.info(
            "[0/%s] Collected batches (%s files), with [%s], with tags [%s]",
            len(batches),
            len(pending),
            types_str,
            tags_str,
        )

        jobs = [(batch, index_types, tags) for batch in batches]

        done = 0
        removed = 0
        pool = Pool(processes=scale)
        for completed_batch, left in pool.imap_unordered(
            index_batch_job, jobs, chunksize=1
        ):
            done += 1
            if completed_batch:
                db.remove_from_pending(completed_batch)
                removed += len(completed_batch)
            if left:
                # Out of the way for a while, or they would be all this
                # loop ever sees.
                db.hold_back_pending(left, HOLD_BACK_SECONDS)
            logging.info("[%s/%s] Batch completed.", done, len(batches))

        logging.info("[%s/%s] Indexing completed", done, len(batches))
        if not removed:
            # Only files that are still being written: give them time.
            sleep(15)


def main() -> None:
    """Spawns a new indexer process. Indexer will work in the background all the time."""

    parser = argparse.ArgumentParser(
        description="Start mquery indexer worker."
    )
    parser.add_argument(
        "group_id",
        help="Name of the agent group to join to",
        nargs="?",
        default="default",
    )
    parser.add_argument(
        "--scale",
        type=int,
        help="Specifies the number of concurrent workers to use for yara matching.",
        default=1,
    )
    args = parser.parse_args()

    setup_logging(logging.INFO)
    indexer_main(args.group_id, args.scale)


if __name__ == "__main__":
    main()
