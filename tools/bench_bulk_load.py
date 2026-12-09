"""Compare the shipped indexer loop with one ursadb build on the same files."""

import argparse
from collections import Counter
import os
from pathlib import Path
import random
import resource
import subprocess
from time import perf_counter
from unittest.mock import patch
from uuid import uuid4


def cohort(root):
    paths = sorted(
        p for p in root.rglob("*") if p.is_file() and not p.is_symlink()
    )
    random.Random(73).shuffle(paths)
    chosen, total = [], 0
    for path in paths:
        size = path.stat().st_size
        if 0 < size <= (1 << 30) - total:
            chosen.append(str(path))
            total += size
        if total >= 1_000_000_000:
            return chosen, total
    raise ValueError("The corpus did not supply 1 GB of files")


def cpu_seconds():
    usage = [
        resource.getrusage(who)
        for who in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN)
    ]
    return sum(row.ru_utime + row.ru_stime for row in usage)


def measure(label, total, run):
    cpu, start = cpu_seconds(), perf_counter()
    result = run()
    wall, cpu = perf_counter() - start, cpu_seconds() - cpu
    print(
        f"{label}: {total / wall / 1e6:.2f} MB/s, {wall:.2f} s wall, {cpu:.2f} CPU-s",
        flush=True,
    )
    return result, wall


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument(
        "work_dir", type=Path, help="a directory to create for this run"
    )
    parser.add_argument("--ursadb-bin", required=True)
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument(
        "--batch-mib",
        type=int,
        help="end batches at this size, so that merges happen",
    )
    parser.add_argument("--min-merge", type=int)
    parser.add_argument(
        "--scrub",
        action="store_true",
        help="then time a scrub of every live segment",
    )
    args = parser.parse_args()
    paths, total = cohort(args.corpus.resolve())
    work = args.work_dir.resolve()
    work.mkdir()
    print(
        f"Cloud-container estimates for {len(paths)} files, {total} bytes",
        flush=True,
    )

    if args.build_only:
        ids = range(1, len(paths) + 1)
    else:
        if not os.environ.get("DATABASE_URL"):
            parser.error("Set DATABASE_URL to a migrated, disposable database")
        from sqlmodel import select

        from src import indexer
        from src.db import Database
        from src.lib.indexbackend import parse_manifest
        from src.models.generation import IndexGeneration

        db = Database()
        group = f"bulk-bench-{uuid4().hex}"
        ids = indexer.add_files(db, group, paths)

    manifest, segment = work / "files.manifest", work / "reference.s2seg"
    manifest.write_text(
        "".join(
            f"{cid}\t{path}\n" for cid, path in zip(ids, paths, strict=True)
        ),
        encoding="utf-8",
    )
    _, build_wall = measure(
        "ursadb build",
        total,
        lambda: subprocess.run(
            [args.ursadb_bin, "build", segment, manifest], check=True
        ),
    )
    segment.unlink()
    if args.build_only:
        return

    written = Counter()
    run_ursadb = indexer._run_ursadb

    def record_output(cmd, lock_fd=None):
        run_ursadb(cmd, lock_fd)
        written[cmd[1]] += Path(cmd[2]).stat().st_size

    given = {
        "batch_mib": args.batch_mib,
        "min_merge": args.min_merge,
    }
    opts = indexer.Options(
        data_dir=work / "index",
        ursadb_bin=args.ursadb_bin,
        scrub_days=0,
        **{k: v for k, v in given.items() if v is not None},
    )
    with patch.object(indexer, "_run_ursadb", record_output):
        steps, drain_wall = measure(
            "indexer.drain", total, lambda: indexer.drain(db, group, opts)
        )
    with db.session() as session:
        current = session.exec(
            select(IndexGeneration).where(
                IndexGeneration.agent_group == group, IndexGeneration.current
            )
        ).one()
        assert current.file_count == len(ids) and current.watermark == max(ids)
        specs = parse_manifest(current.manifest)
        final = sum(s.size for s in specs)
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // 1024
    print(f"{len(specs)} live segments; largest child peak RSS {peak} MiB")
    ratio = written.total() / final
    print(f"{steps} steps, {dict(written)} output bytes, {final} live bytes")
    print(
        f"Time vs build: {drain_wall / build_wall:.3f}x; published index writes: {ratio:.3f}x"
    )
    if args.scrub:
        measure(
            f"scrub of {len(specs)} segments",
            final,
            lambda: indexer.scrub_all(db, group, opts, force=True),
        )
    if drain_wall > 1.5 * build_wall or ratio > 2:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
