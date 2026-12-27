"""The corpus page: each group's index generations and their health, the
files added over the last day, the unindexed tail and the retired
files, and the disk the index, the sample store and Postgres take.

The catalog is read through its indexes, for the tail, the retired rows,
the last day's rows and one stored path per store directory only, and
the report is kept for CACHE_SECONDS."""

import os
import time
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Set, Tuple

from sqlalchemy import text

from .lib import indexbackend, samples
from .lib.paths import decode_path, encode_path, fs_path

CACHE_SECONDS = 30
# A store with a file per sample takes a probe per <xx> directory.
STORE_PROBES = 10_000
DAY_NS = 86400 * 10**9

GENERATIONS = text(
    "SELECT agent_group, id, generation, watermark, file_count,"
    " cardinality(not_indexed), manifest, published_ns, current"
    " FROM indexgeneration ORDER BY agent_group, generation DESC"
)
# The active files above the current watermark: the scans' direct reads.
TAIL = text(
    "SELECT count(*), coalesce(sum(size), 0) FROM catalogfile"
    " WHERE agent_group = :group AND id > :watermark AND retired_ns IS NULL"
)
# A row superseded by a newer registration of its path is no retirement.
RETIRED = text(
    "SELECT agent_group, count(*) FROM catalogfile"
    " WHERE retired_ns IS NOT NULL AND superseded_by IS NULL"
    " GROUP BY agent_group"
)
ADDED = text(
    "SELECT agent_group, count(*), coalesce(sum(size), 0) FROM catalogfile"
    " WHERE added_ns >= :since GROUP BY agent_group"
)
FIRST_ADDED = text(
    "SELECT min(added_ns) FROM catalogfile WHERE added_ns IS NOT NULL"
)
# The next stored sample path after :after, from the stored path index.
NEXT_STORED = text(
    "SELECT path FROM catalogfile WHERE source IS NOT NULL AND path > :after"
    " ORDER BY path LIMIT 1"
)

_cache: Dict[str, Any] = {"until": 0.0, "report": None}


def _dir_bytes(dirs: Iterable[Optional[Path]], suffix: str = "") -> int:
    """Bytes of the files right in `dirs` whose name ends with `suffix`."""
    total = 0
    for path in {d for d in dirs if d is not None}:
        try:
            with os.scandir(fs_path(str(path))) as entries:
                for entry in entries:
                    name = os.fsdecode(entry.name)
                    if entry.is_file(follow_symlinks=False) and name.endswith(
                        suffix
                    ):
                        total += entry.stat(follow_symlinks=False).st_size
        except OSError:
            pass
    return total


def _stores(session: Any) -> Tuple[Set[Path], Set[Path]]:
    """The packs directories, and the stores that keep a file per sample
    (<store>/<xx>/<name>), of every stored sample: one index probe per
    directory (a packs directory, or one <xx> of a store), each past all
    the paths under the one before, STORE_PROBES at most."""
    packs: Set[Path] = set()
    legacy: Set[Path] = set()
    after = b""
    for _ in range(STORE_PROBES):
        path = session.execute(NEXT_STORED, {"after": after}).scalar()
        if path is None:
            break
        name = decode_path(bytes(path))
        found = samples.locate(name)
        # A store's <xx> directories sort before its packs: skip one <xx>
        # at a time, so the packs are still found.
        skip = Path(found[0]).parent if found else Path(name).parent
        (packs if found else legacy).add(skip if found else skip.parent)
        # Just past every path under skip/, and always past this one.
        prefix = encode_path(f"{skip}/")
        after = max(
            prefix[:-1] + bytes([prefix[-1] + 1]), bytes(path) + b"\x00"
        )
    return packs, legacy


def _health(specs: list) -> Dict[str, Any]:
    scrubs = [indexbackend.scrub_state(spec.path).last for spec in specs]
    copies = [indexbackend.fast_copy(spec.path) for spec in specs]
    return {
        "last_scrub": max(scrubs, default=0) or None,
        "never_scrubbed": scrubs.count(0.0),
        # None when fast copies are off.
        "fast_copies": None
        if None in copies
        else sum(c is not None and c.exists() for c in copies),
    }


def build(db: Any, now_ns: Optional[int] = None) -> Dict[str, Any]:
    now_ns = time.time_ns() if now_ns is None else now_ns
    since = now_ns - DAY_NS
    groups: Dict[str, Dict[str, Any]] = {}
    segment_dirs: Set[Path] = set()
    fast_dirs: Set[Optional[Path]] = set()
    with db.session() as session:
        for row in session.execute(GENERATIONS):
            group, *_, manifest, published, current = row
            specs = indexbackend.parse_manifest(manifest)
            entry = groups.setdefault(group, {"generations": []})
            entry["generations"].append(
                {
                    "id": row[1],
                    "generation": row[2],
                    "watermark": row[3],
                    "files": row[4],
                    "not_indexed": row[5],
                    "segments": len(specs),
                    "bytes": sum(spec.size or 0 for spec in specs),
                    "age_seconds": (now_ns - published) // 10**9
                    if published
                    else None,
                    "current": current,
                }
            )
            segment_dirs.update(Path(spec.path).parent for spec in specs)
            if not current:
                continue
            fast_dirs.update(indexbackend.fast_dir(s.path) for s in specs)
            entry["health"] = _health(specs)
            count, size = session.execute(
                TAIL, {"group": group, "watermark": row[3]}
            ).one()
            entry["tail"] = {"files": count, "bytes": int(size)}
        for group, count in session.execute(RETIRED):
            groups.setdefault(group, {"generations": []})["retired"] = count
        for group, count, size in session.execute(ADDED, {"since": since}):
            entry = groups.setdefault(group, {"generations": []})
            entry["added"] = {"files": count, "bytes": int(size)}
        first = session.execute(FIRST_ADDED).scalar()
        packs, legacy = _stores(session)
        postgres = session.execute(
            text("SELECT pg_database_size(current_database())")
        ).scalar_one()
    report = indexbackend.scrub_report(db)
    for failed in report["failed"]:
        groups[failed["group"]].setdefault("failed", []).append(failed)
    return {
        "groups": groups,
        "overdue_segments": report["overdue"],
        # The span "added" covers: the last day, or less on a younger
        # catalog.
        "added_seconds": (now_ns - max(since, first or now_ns)) // 10**9,
        "disk": {
            "index": _dir_bytes(segment_dirs),
            "fast_copies": _dir_bytes(fast_dirs),
            # None when there are no packs; a store with a file per
            # sample is not counted, only named.
            "sample_store": _dir_bytes(packs, ".pack") if packs else None,
            "stores_not_counted": sorted(map(str, legacy)),
            "postgres": int(postgres),
        },
    }


def cached(db: Any) -> Dict[str, Any]:
    """The report, built at most every CACHE_SECONDS."""
    now = time.monotonic()
    if _cache["report"] is None or now >= _cache["until"]:
        _cache.update(report=build(db), until=now + CACHE_SECONDS)
    return _cache["report"]
