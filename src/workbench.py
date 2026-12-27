"""Facets, tags and exports of a search's matches."""

import csv
import io
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional

from pydantic import BaseModel, Field
from sqlalchemy import (
    delete,
    exists,
    func,
    literal,
    literal_column,
    select,
    tuple_,
)
from sqlalchemy.dialects.postgresql import aggregate_order_by, insert
from sqlalchemy.orm import aliased
from sqlmodel import col

from .lib.paths import display_path
from .models.generation import CatalogFile
from .models.job import Job
from .models.match import FileTag, Match

UNKNOWN = "unknown"
# Literal SQL, without bound parameters, for the facet values.
SIZE = literal_column(
    "CASE WHEN catalogfile.size IS NULL THEN 'unknown'"
    " WHEN catalogfile.size < 65536 THEN '<64K'"
    " WHEN catalogfile.size < 1048576 THEN '64K-1M'"
    " WHEN catalogfile.size < 16777216 THEN '1M-16M'"
    " ELSE '>=16M' END"
)
SIZES = ("<64K", "64K-1M", "1M-16M", ">=16M", UNKNOWN)
TYPE = literal_column(
    "coalesce(match.meta #>> '{file_type,display_text}', 'unknown')"
)
SHA256 = literal_column("match.meta #>> '{sha256,display_text}'")
# A match's tags, in order.
TAGS = (
    select(
        func.array_agg(aggregate_order_by(col(FileTag.tag), col(FileTag.tag)))
    )
    .where(col(FileTag.catalog_file_id) == col(Match.catalog_file_id))
    .scalar_subquery()
)
FACET_VALUES = 50  # The most common values of a facet that are counted.
BATCH = 1000
# ASCII, so that look-alike tags can't hide, and never a spreadsheet
# formula.
TAG = r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63}$"


class MatchFilter(BaseModel):
    """Keeps the matches with each facet value given."""

    size: Optional[str] = None
    type: Optional[str] = None
    rule: Optional[str] = None
    tag: Optional[str] = None


class TagRequest(MatchFilter):
    """Tag (or untag) the matches `ids` names, or all those the filter
    keeps."""

    name: str = Field(pattern=TAG)
    ids: Optional[List[int]] = None
    remove: bool = False


def by_id(query: Any, job_id: Any, after: int) -> Any:
    """`query` over the matches of one search with a higher id than `after`,
    in that order: a range of ix_match_job_id, the only index that has it.
    For the first few of one job_id, Postgres may read all matches by id,
    those of every earlier search too."""
    of, id = col(Match.job_id), col(Match.id)
    later = tuple_(of, id) > tuple_(job_id, literal(after))
    return query.where(later, of <= job_id).order_by(of, id)


def narrowed(
    query: Any,
    job: Job,
    keep: MatchFilter,
    sizes: bool = False,
    after: Optional[int] = None,
) -> Any:
    """`query` over the job's matches the filter keeps, joined with their
    catalog files when it reads them (`sizes`). With `after`, those with a
    higher id, by id."""
    query = query.select_from(Match)
    if after is None:
        query = query.where(col(Match.job_id) == job.internal_id)
    else:
        query = by_id(query, job.internal_id, after)
    if sizes or keep.size:
        query = query.outerjoin(
            CatalogFile, col(CatalogFile.id) == col(Match.catalog_file_id)
        )
    if keep.size:
        query = query.where(SIZE == keep.size)
    if keep.type:
        query = query.where(TYPE == keep.type)
    if keep.rule:
        query = query.where(literal(keep.rule) == func.any(col(Match.matches)))
    if keep.tag:
        tagged = aliased(FileTag)  # Apart from a FileTag the query reads.
        query = query.where(
            exists().where(
                col(tagged.catalog_file_id) == col(Match.catalog_file_id),
                col(tagged.tag) == keep.tag,
            )
        )
    return query


def _top(session: Any, query: Any) -> Dict[str, int]:
    count = func.count()
    rows = session.execute(
        query.add_columns(count)
        .group_by(literal_column("1"))
        .order_by(count.desc(), literal_column("1"))
        .limit(FACET_VALUES)
    )
    return dict(rows.all())


def facets(session: Any, job: Job, keep: MatchFilter) -> Dict[str, Any]:
    """How many of the matches the filter keeps have each value."""
    sizes = dict.fromkeys(SIZES, 0)
    types: Dict[str, int] = {}
    # Grouping by size too can make Postgres sort the entire result.
    counts = [func.count().filter(SIZE == size) for size in SIZES]
    rows = session.execute(
        narrowed(select(TYPE, *counts), job, keep, True).group_by(
            literal_column("1")
        )
    )
    for kind, *bins in rows:
        types[kind] = sum(bins)
        for size, count in zip(SIZES, bins, strict=True):
            sizes[size] += count
    rule = func.unnest(col(Match.matches)).label("rule")
    rules = narrowed(select(rule), job, keep).subquery()
    tags = narrowed(select(col(FileTag.tag)), job, keep).join(
        FileTag, col(FileTag.catalog_file_id) == col(Match.catalog_file_id)
    )
    return {
        "total": sum(sizes.values()),
        "size": {s: n for s, n in sizes.items() if n},
        "type": dict(sorted(types.items(), key=lambda t: -t[1])),
        "rule": _top(session, select(rules.c.rule)),
        "tag": _top(session, tags),
    }


def set_tag(session: Any, job: Job, request: TagRequest, owner: str) -> int:
    """Tag the files of the matches the request names, as `owner`, or
    take `owner`'s tag off them: how many changed. Matches with no
    catalog file (those a live search adds) are left alone."""
    files = narrowed(select(col(Match.catalog_file_id)), job, request).where(
        col(Match.catalog_file_id).is_not(None)
    )
    if request.ids is not None:
        files = files.where(col(Match.id).in_(request.ids))
    # Rows are locked in catalog order, so two of these never deadlock.
    if request.remove:
        mine = (col(FileTag.tag) == request.name, col(FileTag.owner) == owner)
        locked = (
            select(col(FileTag.catalog_file_id))
            .where(*mine, col(FileTag.catalog_file_id).in_(files))
            .order_by(col(FileTag.catalog_file_id))
            .with_for_update()
        )
        change: Any = delete(FileTag).where(
            *mine, col(FileTag.catalog_file_id).in_(locked)
        )
    else:
        change = (
            insert(FileTag)
            .from_select(
                ["catalog_file_id", "tag", "owner"],
                files.add_columns(
                    literal(request.name), literal(owner)
                ).order_by(col(Match.catalog_file_id)),
            )
            .on_conflict_do_nothing()
        )
    changed = session.execute(change).rowcount
    session.commit()
    return changed


def batches(
    connection: Any, job: Job, keep: MatchFilter, plugins: Any
) -> Iterator[List[Dict[str, Any]]]:
    """The matches the filter keeps, a batch at a time from one query (a
    consistent snapshot), but those the filter plugins hide or fail on,
    as for downloads. The connection closes at the end. A client that
    stops reading for a minute loses its transaction, and so its
    snapshot, and the response fails."""
    columns = select(
        col(Match.id),
        col(Match.file),
        col(CatalogFile.source),
        SHA256,
        col(CatalogFile.size),
        TYPE,
        col(Match.matches),
        TAGS,
    )
    query = narrowed(columns, job, keep, True, after=0)
    failed = 0
    with connection, connection.begin():
        connection.exec_driver_sql(
            "SET LOCAL idle_in_transaction_session_timeout = '60s';"
            "SET LOCAL statement_timeout = '300s'"
        )
        found = connection.execution_options(yield_per=BATCH).execute(query)
        for rows in found.partitions():
            batch = []
            for id, file, source, sha256, size, kind, rules, tags in rows:
                try:
                    if plugins.filter(file) is None:
                        continue
                except Exception:
                    failed += 1
                    logging.warning("Not exporting %s", file, exc_info=True)
                    continue
                batch.append(
                    dict(
                        id=id,
                        sha256=sha256,
                        file=display_path(file),
                        # The name a stored sample was added under.
                        name=os.path.basename(display_path(source or file)),
                        size=size,
                        file_type=kind,
                        rules=rules or [],
                        tags=tags or [],
                    )
                )
            plugins.cleanup()
            yield batch
    if failed:
        logging.warning("%s matches of %s not exported", failed, job.id)


FIELDS = ("id", "sha256", "file", "size", "file_type", "rules", "tags")
Batches = Iterable[List[Dict[str, Any]]]


def _joined(
    start: str, batches: Batches, item: Callable[[Dict], str], end: str
) -> Iterator[str]:
    """`start`, then the items, a string a batch, comma separated, then
    `end`; `start` may hold the first item."""
    yield start
    comma = "" if start.endswith("[") else ","
    for batch in batches:
        if batch:
            yield comma + ",\n".join(item(row) for row in batch)
            comma = ","
    yield end


def _csv_line(values: Iterable[Any]) -> str:
    out = io.StringIO()
    csv.writer(out).writerow(values)
    return out.getvalue()


def _cells(row: Dict[str, Any]) -> List[Any]:
    """Rules and tags are joined with ";", which neither can hold. A cell
    that a spreadsheet would take for a formula starts with a quote."""
    row = dict(row, rules=";".join(row["rules"]), tags=";".join(row["tags"]))
    return [
        "'" + v if isinstance(v, str) and v[:1] and v[0] in "=+-@\t\r" else v
        for v in (row[f] for f in FIELDS)
    ]


def as_csv(job: Job, batches: Batches) -> Iterator[str]:
    yield _csv_line(FIELDS)
    for batch in batches:
        yield "".join(_csv_line(_cells(row)) for row in batch)


def as_jsonl(job: Job, batches: Batches) -> Iterator[str]:
    for batch in batches:
        yield "".join(json.dumps(row) + "\n" for row in batch)


def _stamp(seconds: int) -> str:
    when = datetime.fromtimestamp(seconds, timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%S.000Z")


# The namespace of STIX 2.1 deterministic ids of cyber observables.
STIX_SCO = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")


def _uuid(*parts: object) -> uuid.UUID:
    """The same each time a job is exported, so that imports update; in
    the version 4 form STIX asks of objects that aren't observables."""
    named = uuid.uuid5(STIX_SCO, json.dumps(["mquery", *parts]))
    return uuid.UUID(bytes=named.bytes, version=4)


def as_stix(job: Job, batches: Batches) -> Iterator[str]:
    """A STIX 2.1 bundle: an indicator with the rule, and a file
    observable related to it for each match."""
    when = _stamp(job.submitted)
    common = {"spec_version": "2.1", "created": when, "modified": when}
    indicator = dict(
        type="indicator",
        id=f"indicator--{_uuid('indicator', job.id)}",
        **common,
        name=job.rule_name,
        description=f"Matches of mquery search {job.id}",
        pattern=job.raw_yara,
        pattern_type="yara",
        valid_from=when,
    )

    def item(row: Dict[str, Any]) -> str:
        named = {"hashes": {"SHA-256": row["sha256"]}, "name": row["name"]}
        key = json.dumps(named, sort_keys=True, separators=(",", ":"))
        # Files with the same name and bytes share it.
        file_id = f"file--{uuid.uuid5(STIX_SCO, key)}"
        size = {} if row["size"] is None else {"size": row["size"]}
        sco = dict(
            type="file", spec_version="2.1", id=file_id, **named, **size
        )
        relation = dict(
            type="relationship",
            id=f"relationship--{_uuid(job.id, row['sha256'], row['file'])}",
            **common,
            relationship_type="related-to",
            source_ref=indicator["id"],
            target_ref=file_id,
        )
        return f"{json.dumps(sco)},\n{json.dumps(relation)}"

    bundle = f"bundle--{_uuid('bundle', job.id)}"
    start = f'{{"type": "bundle", "id": "{bundle}", "objects": ['
    return _joined(start + json.dumps(indicator), batches, item, "]}\n")


def as_misp(job: Job, batches: Batches) -> Iterator[str]:
    """A MISP event: the rule as a yara attribute, and a file object for
    each match."""
    rule = {"category": "Payload installation", "value": job.raw_yara}
    event = {
        "info": f"mquery: {job.rule_name}",
        "date": _stamp(job.submitted)[:10],
        "threat_level_id": "4",
        "analysis": "2",
        "distribution": "0",
        "uuid": str(_uuid("event", job.id)),
        "Attribute": [dict(rule, type="yara", to_ids=False)],
        "Object": [],
    }

    def item(row: Dict[str, Any]) -> str:
        values = [
            ("sha256", "Payload delivery", row["sha256"]),
            ("filename", "Payload delivery", row["name"]),
        ]
        if row["size"] is not None:
            values.append(("size-in-bytes", "Other", str(row["size"])))
        attributes = [
            dict(object_relation=k, type=k, category=c, value=v, to_ids=False)
            for k, c, v in values
        ]
        return json.dumps(
            {
                "name": "file",
                "meta-category": "file",
                "template_uuid": "688c46fb-5edb-40a3-8273-1af7923e2215",
                "uuid": str(
                    _uuid("object", job.id, row["sha256"], row["file"])
                ),
                "Attribute": attributes,
            }
        )

    start = json.dumps({"Event": event})[:-3]
    return _joined(start, batches, item, "]}}\n")


FORMATS = {
    "csv": (as_csv, "text/csv"),
    "jsonl": (as_jsonl, "application/x-ndjson"),
    "stix": (as_stix, "application/stix+json"),
    "misp": (as_misp, "application/json"),
}
