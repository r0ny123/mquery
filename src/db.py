from pathlib import Path
from collections import defaultdict, deque
from contextlib import contextmanager
from bisect import bisect_left, bisect_right
from functools import cached_property, lru_cache
from itertools import accumulate, repeat, zip_longest
from typing import (
    Any,
    Callable,
    Iterable,
    Deque,
    Dict,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)
from time import monotonic, monotonic_ns, sleep, time, time_ns
import hashlib
import json
import logging
import os
import secrets
import string
from enum import Enum, auto
from sqlalchemy import (
    ARRAY,
    BigInteger,
    Integer,
    String,
    bindparam,
    case,
    cast,
    column,
    event,
    func,
    insert,
    literal,
    literal_column,
    not_,
    or_,
    text,
    update,
)
from sqlalchemy import select as sa_select
from sqlalchemy.dialects.postgresql import BYTEA, aggregate_order_by
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Engine, Row
from sqlalchemy.exc import InvalidatePoolError, NoResultFound
from sqlalchemy.orm import defer, object_session
from sqlmodel import (
    Session,
    create_engine,
    select,
    and_,
    col,
    delete,
)

from .models.agentgroup import AgentGroup
from .models.configentry import ConfigEntry
from .models.generation import CatalogFile, IndexGeneration
from .models.job import Job, JobStatus
from .models.jobagent import JobAgent
from .models.jobdataset import (
    CANCELLED,
    CLAIMED,
    DONE,
    FAILED,
    QUEUED,
    SELECT_PART,
    STAGED,
    WAITING,
    JobDelivery,
    JobDataset,
)
from .models.huntrange import HuntMatch, HuntRange
from .models.match import Match, NewMatch, match_rows
from .models.yarax import (
    YaraxFilePath,
    YaraxFileRecord,
    YaraxJob,
    YaraxRuleset,
)
from . import workbench
from .schema import (
    HuntAccounting,
    HuntCost,
    JobDetail,
    JobResult,
    MatchesSchema,
    ConfigSchema,
)
from .config import app_config, database_connect_args, strict_bool
from .lib import filerecord, indexbackend, learned, samples, yarax
from .lib.indexbackend import PinnedScope, SegmentSpec
from .lib.paths import (
    decode_path,
    display_path,
    encode_path,
    encodable,
    fs_path,
)
from .lib.prepared import BY_INDEX, Prepared, at_once
from . import costestimate, huntcertificate, jobqueue, lanes, reuse, webhooks

# "Magic" plugin name, used for configuration of mquery itself
MQUERY_PLUGIN_NAME = "Mquery"
CONFIG_VALUE = Prepared(
    "config_value",
    "SELECT value FROM configentry WHERE plugin = :plugin AND key = :key",
)
# The reference of the searches of rule quality checks (see quality.py),
# left out of job lists.
QUALITY_CHECK = "mquery:quality-check"


# See docs/internals/auth-and-roles.md for the permission model.
# Enum values are meaningless and may change. Make sure to not store them
# anywhere (for storing/transfer use role names instead).
class UserRole(Enum):
    # "role groups", used to grant a collection of "action roles"
    nobody = auto()  # no permissions granted
    user = auto()  # can run yara queries and read the state
    admin = auto()  # can manage the system (and do everything else)

    # "action roles", used to give permission to a specific thing
    can_manage_all_queries = auto()
    can_manage_queries = auto()
    can_list_all_queries = auto()
    can_list_queries = auto()
    can_view_queries = auto()
    can_download_files = auto()
    can_view_queues = auto()
    can_manage_queues = auto()


# Type alias for Job ids
JobId = str


def job_matches_query(
    job: Job,
    offset: int = 0,
    limit: Optional[int] = None,
    after: Optional[int] = None,
    keep: Optional[workbench.MatchFilter] = None,
    last: Optional[int] = None,
):
    keep = keep or workbench.MatchFilter()
    query = workbench.narrowed(select(Match), job, keep, after=after or 0)
    if last is not None:
        query = query.where(col(Match.id) <= last)
    if offset:
        query = query.offset(offset)
    if limit:
        query = query.limit(limit)
        if 0 < limit < offset:
            # Skip ids in the index before fetching the page's payloads.
            page = query.with_only_columns(col(Match.id)).subquery()
            return (
                select(Match)
                .join(page, col(Match.id) == page.c.id)
                .order_by(col(Match.id))
            )
    return query


def unfinished():
    """A search that is running, or waiting for its next attempt."""
    return or_(
        col(Job.status) == JobStatus.processing,
        and_(
            Job.status == JobStatus.incomplete,
            col(Job.retry_at).is_not(None),
        ),
    )


# How a file a filter plugin left out shows among a batch's exceptions.
FILTERED = "filtered"
MAX_SEARCH_ATTEMPTS = 3
SEARCH_RETRY_DELAY = 5
BATCH_SIZE = 100
# Batches of one dataset in the queue at a time. The rest wait behind
# them, so a search submitted later gets workers before an earlier,
# bigger one has drained.
BATCH_WINDOW = 128
# Most candidates a submission lists itself, for no worker to select: a
# select by a worker costs 0.1 s of queueing. Fewer batches than
# BATCH_WINDOW, so all of them are queued.
ADMIT_FILES = 100 * BATCH_SIZE
# A streamed select refills when a part divisible by STREAM_REFILL
# finishes. Any STREAM_REFILL consecutive parts include one.
STREAM_REFILL = 4
# The batches of a full scan, and of other searches with this many files or
# more, take up to STREAM_BATCH_FILES small files, so that leases and
# acknowledgements cost less than the scan.
STREAM_LONG_FILES = 6400
STREAM_BATCH_FILES = 400
STREAM_BATCH_BYTES = 16 << 20
# Once some are scanned, a batch of a full scan takes the files and bytes
# that this many nanoseconds are enough for, if that is more: small files in
# the page cache are read at 20,000 a second and more, those on a cold disk
# at 100. STREAM_MOST_FILES of a known verdict take a worker that long, much
# of it outside the scan.
STREAM_BATCH_NS = 100 * 10**6
STREAM_MOST_FILES = 1 << 13
# A shared sweep's batch holds up to this many bytes or files, whichever
# comes first, so a pass has few steps. Towards the end of the pass they
# get smaller, down to SWEEP_MIN_FILES, so the workers finish together
# (see sweep_batch_files).
SWEEP_BATCH_BYTES = 1 << 30
SWEEP_BATCH_FILES = 4096
SWEEP_MIN_FILES = 16
# Workers a sweep is sized for until a daemon has reported its own.
SWEEP_WORKERS = 16
# A select of fewer batches than its group has live workers is cut into
# up to one batch for each, of about equal bytes, so they scan it
# together. Each holds at least this many bytes: smaller ones save less
# scan time than the extra batch's lease and rule compile cost.
SPREAD_MIN_BYTES = 8 << 20
# A step is leased this many times in one attempt of a search. A step
# whose worker keeps getting lost (a file that kills it, say) ends the
# attempt instead of going round for ever.
MAX_STEP_LEASES = 3
# The end of a following job's catalog stream.
LAST_ID = indexbackend.LAST_ID
# A leased step must be done within its timeout plus this many seconds,
# whatever its heartbeat says.
CLAIM_MARGIN = 60


class SearchTopologyError(RuntimeError):
    pass


class PermanentSearchError(RuntimeError):
    pass


def sweep_batch_files(left: int, workers: int, batches: int) -> List[int]:
    """File counts of up to `batches` next batches of a shared sweep with
    `left` files to go: each takes a share of what is left for each of
    `workers`, so the first are large and the last small."""
    sizes: List[int] = []
    while len(sizes) < batches and (left > 0 or not sizes):
        share = -(-left // (2 * workers))
        sizes.append(min(SWEEP_BATCH_FILES, max(SWEEP_MIN_FILES, share)))
        left -= sizes[-1]
    return sizes


def stream_batch_files(
    left: int, workers: int, batches: int, files: float
) -> List[int]:
    """File counts of the next `batches` batches of a full scan with `left`
    files to go, of which STREAM_BATCH_NS are enough for `files` (0: not
    known yet). Towards the end they get smaller, so the workers finish
    together."""
    measured = min(STREAM_MOST_FILES, int(files))
    most = max(STREAM_BATCH_FILES, measured)
    least = max(BATCH_SIZE, measured // 4)
    sizes: List[int] = []
    for _ in range(batches):
        sizes.append(min(most, max(least, left // workers)))
        left -= sizes[-1]
    return sizes


def _split(
    bytes: Sequence[Optional[int]],
    sizes: Iterable[int],
    limit: Optional[int],
    minimum: int = 1,
) -> List[Tuple[int, int]]:
    """Files of so many `bytes` each, cut into batches of `sizes` files:
    where each starts and ends. It is cut short once it holds `minimum`
    files and `limit` bytes."""
    before = [0, *accumulate(size or 0 for size in bytes)]
    spans, start = [], 0
    for size in sizes:
        end = min(len(bytes), start + size)
        if limit is not None:
            full = bisect_left(before, before[start] + limit)
            end = min(end, max(full, start + minimum))
        if end <= start:
            break
        spans.append((start, end))
        start = end
    return spans


def _select_spans(
    sizes: Sequence[Optional[int]], end: int
) -> List[Tuple[int, int]]:
    """Cut a select's candidates the same way in a submission and in a
    worker. Only grow batches when all the file sizes are known."""
    if (
        end >= STREAM_LONG_FILES
        and not app_config.mquery.yara_limit
        and None not in sizes
    ):
        return _split(
            sizes, repeat(STREAM_BATCH_FILES), STREAM_BATCH_BYTES, BATCH_SIZE
        )
    return [
        (i, min(i + BATCH_SIZE, len(sizes)))
        for i in range(0, len(sizes), BATCH_SIZE)
    ]


def id_array(ids: Sequence[int]) -> str:
    """`ids` as the text of a Postgres array, which it reads much faster
    than an ARRAY of as many constants."""
    return _array(ids)


def _array(items: Iterable[Any]) -> str:
    """The text of a Postgres array of `items` that need no quotes."""
    values = ("NULL" if item is None else str(item) for item in items)
    return f"{{{','.join(values)}}}"


def any_id(ids: Sequence[int]) -> Any:
    return func.any(cast(literal(id_array(ids), String), ARRAY(BigInteger)))


def path_array(paths: Iterable[Optional[str]]) -> str:
    """`paths` as the text of a Postgres array of bytea, like id_array."""
    items = (
        "NULL" if path is None else f'"\\\\x{encode_path(path).hex()}"'
        for path in paths
    )
    return f"{{{','.join(items)}}}"


def any_path(paths: Iterable[str]) -> Any:
    return func.any(cast(literal(path_array(paths), String), ARRAY(BYTEA)))


# The ids are handed out in the order of the arrays.
_ADD_FILES = text(
    """
    INSERT INTO catalogfile
        (agent_group, path, source, size, raw_stamp, added_ns)
    SELECT :group, path, source, size, stamp, :added
    FROM unnest(
        CAST(:paths AS bytea[]), CAST(:sources AS bytea[]),
        CAST(:sizes AS bigint[]), CAST(:stamps AS text[])
    ) WITH ORDINALITY AS f (path, source, size, stamp, place)
    ORDER BY place
    RETURNING id
    """
)


# Of a batch's files: the sources of stored samples and the stamps of raw
# files, by name, and the names of those over yarax.SMALL_FILE.
Known = Tuple[Dict[str, str], Dict[str, str], List[str]]


def sources_and_stamps(
    rows: Iterable[
        Tuple[int, str, Optional[str], Optional[str], Optional[int]]
    ],
    tail_watermark: Optional[int],
) -> Known:
    """What catalog `rows` (id, path, source, raw_stamp, size), in id order,
    say of their files (see Database.sources_and_stamps)."""
    sources: Dict[str, str] = {}
    stamps: Dict[str, Optional[str]] = {}
    large: List[str] = []
    for id, path, source, stamp, size in rows:
        if size is None or size > yarax.SMALL_FILE:
            large.append(path)
        if source:
            sources[path] = source
        elif tail_watermark is None or id <= tail_watermark:
            stamps[path] = stamp
    return sources, {p: s for p, s in stamps.items() if s}, large


def lease_seconds() -> int:
    return app_config.queue.lease


# Seconds a daemon's report of its live workers holds.
WORKER_TTL = 20


def seconds(ns: Optional[int]) -> Optional[float]:
    return None if ns is None else ns / 1e9


# Ids for the matches of a batch, all in a row: workers add to a search at
# the same time, and take turns here. A turn ends with the savepoint, but
# the ids stay taken: a sequence is never rolled back.
TAKE_IDS = text(
    """
    SAVEPOINT turn;
    SELECT ARRAY(
        SELECT nextval('match_id_seq') FROM generate_series(1, :count)
    )
    FROM (SELECT pg_advisory_xact_lock(:job, -1) OFFSET 0) AS turn
    """
)
END_TURN = text("ROLLBACK TO SAVEPOINT turn; RELEASE SAVEPOINT turn")

# Add matches, each file once per search. One with a range is copied from
# there.
ADD_MATCHES = Prepared(
    "add_matches",
    """
    INSERT INTO match
        (id, job_id, file, meta, matches, context, catalog_file_id)
    SELECT m.id, :job, coalesce(h.path, decode(m.file_b64, 'base64')),
        coalesce(h.meta, m.meta), coalesce(h.rules, m.matches),
        coalesce(h.context, m.context), m.file_id
    FROM ROWS FROM (
        json_to_recordset(CAST(:matches AS json)) AS (
            file_b64 text, meta json, matches text[], context json,
            range_id bigint
        ),
        unnest(CAST(:files AS bigint[])),
        unnest(CAST(:ids AS bigint[]))
    ) AS m (file_b64, meta, matches, context, range_id, file_id, id)
    LEFT JOIN LATERAL (
        SELECT c.path, k.meta, k.rules, k.context
        FROM huntmatch k JOIN catalogfile c ON c.id = k.catalog_file_id
        WHERE m.range_id IS NOT NULL
            AND k.range_id = m.range_id AND k.catalog_file_id = m.file_id
        OFFSET 0  -- One by one.
    ) AS h ON true
    ON CONFLICT DO NOTHING
    """,
    first=BY_INDEX,
)


def _opening() -> Any:
    """SQL: open the range of a search (see Database._open_range)."""
    group: Any = bindparam("group", type_=String)
    tail: Any = bindparam("tail", type_=BigInteger)
    floor: Any = bindparam("floor", type_=BigInteger)
    salt: Any = bindparam("salt", type_=Integer)
    plan = col(Job.reuse_key), col(YaraxJob.engine_build_hash)
    translator = col(YaraxJob.translator_key)
    below = sa_select(col(HuntRange.id)).where(
        col(HuntRange.job_id) == Job.internal_id,
        col(HuntRange.agent_group) == group,
        col(HuntRange.last_id) == floor,
        col(HuntRange.closed),
        col(HuntRange.plan_hash) == plan[0],
        col(HuntRange.engine_build_hash) == plan[1],
        col(HuntRange.translator_key).is_not_distinct_from(translator),
        col(HuntRange.index_salt) == salt,
    )
    row = dict(
        plan_hash=plan[0],
        engine_build_hash=plan[1],
        agent_group=group,
        last_id=tail,
        catalog_rows=text(f"({indexbackend.COVERED_ROWS})").bindparams(
            group, tail
        ),
        pinned_ns=Job.pinned_ns,
        job_id=Job.internal_id,
        translator_key=translator,
        index_salt=salt,
        closed=literal(False),
    )
    return insert(HuntRange.__table__).from_select(  # type: ignore
        list(row),
        sa_select(*row.values())  # type: ignore
        .join(YaraxJob, col(YaraxJob.job_id) == Job.internal_id)
        .where(col(Job.internal_id) == bindparam("job"))
        .where(plan[0].is_not(None), plan[1].is_not(None))
        .where(~indexbackend.revoked((*plan, translator, salt), group))
        .where((floor == 0) | below.exists()),
    )


OPEN_RANGE = Prepared("open_range", _opening())


# Store the certificates of done searches, and give the ranges that they may
# close a row for each match: those opened by `works`, the searches or the
# shared sweep that ran them. A range is dropped instead when a match has no
# catalog id or a file has no plain verdict, or when a closed one answers for
# all its files already, as for a search sent again: a copy of its matches
# would only cost every later search time. A pass of a search kept live needs
# its own (see _opening), but gets none if the first run was such a repeat.
# The others stay open (see CLOSE_RANGES): nothing reads the rows of an open
# range. The candidate IDs of the batches go, as the certificate keeps their
# digest.
CERTIFY = Prepared(
    "certify",
    f"""
    WITH certified AS (
        UPDATE job SET certificate = CAST(c.certificate AS json)
        FROM unnest(CAST(:jobs AS int[]), CAST(:certificates AS text[]))
            AS c (id, certificate)
        WHERE job.internal_id = c.id
    ), forgotten AS (
        UPDATE jobdelivery SET candidate_ids = NULL
        WHERE job_id = ANY(CAST(:works AS int[]))
            AND candidate_ids IS NOT NULL
    ), judged AS (
        SELECT r.id, r.job_id, r.agent_group, r.last_id,
            coalesce(b.reuse_floor, 0) AS floor,
            -- Then all matches are of its files.
            (SELECT count(*) = 1 FROM jobagent
             WHERE job_id = r.job_id) AS alone,
            d.plain AND NOT EXISTS (
                SELECT 1 FROM match
                WHERE job_id = r.job_id AND catalog_file_id IS NULL
            ) AND (coalesce(b.reuse_floor, 0) > 0 OR NOT EXISTS (
                SELECT 1 FROM huntrange o
                WHERE o.plan_hash = r.plan_hash
                    AND o.engine_build_hash = r.engine_build_hash
                    AND o.translator_key IS NOT DISTINCT FROM r.translator_key
                    AND o.index_salt = r.index_salt
                    AND o.agent_group = r.agent_group AND o.closed AND o.raw
                    AND o.last_id >= r.last_id AND o.pinned_ns <= r.pinned_ns
            )) AS whole,
            -- The rows below the floor of a pass of a search kept live are
            -- in an earlier range (see _open_range), seen as that says.
            d.exact AND (coalesce(b.reuse_floor, 0) = 0 OR coalesce((
                SELECT raw FROM huntrange
                WHERE job_id = r.job_id AND agent_group = r.agent_group
                    AND last_id = b.reuse_floor AND closed LIMIT 1
            ), false)) AS raw
        FROM huntrange r
        LEFT JOIN LATERAL (
            SELECT reuse_floor FROM jobagent
            JOIN agentgroup a ON a.id = agent_id
            WHERE job_id = r.job_id AND a.name = r.agent_group LIMIT 1
        ) AS b ON true
        CROSS JOIN LATERAL (
            SELECT coalesce(bool_and(
                    candidate_ids IS NOT NULL
                    AND coalesce(CAST(exceptions AS text), 'null')
                        IN ('null', '[]')
                ), true) AS plain,
                coalesce(bool_and(coalesce(exact, false)), true) AS exact
            FROM jobdelivery JOIN agentgroup a ON a.id = agent_id
            WHERE job_id = r.job_id AND a.name = r.agent_group
                AND part <> {SELECT_PART}
        ) AS d
        WHERE r.job_id = ANY(CAST(:works AS int[])) AND NOT r.closed
    ), filled AS (
        INSERT INTO huntmatch (range_id, catalog_file_id, rules, context, meta)
        SELECT r.id, m.catalog_file_id, m.matches, m.context, m.meta
        FROM judged r JOIN match m
            ON m.job_id = r.job_id AND m.catalog_file_id > r.floor
            AND m.catalog_file_id <= r.last_id
        WHERE r.whole AND (r.alone OR r.agent_group = (
            SELECT agent_group FROM catalogfile WHERE id = m.catalog_file_id
        ))
    ), dropped AS (
        DELETE FROM huntrange
        WHERE id IN (SELECT id FROM judged WHERE NOT whole)
    )
    SELECT id, raw FROM judged WHERE whole ORDER BY id
    """,
)
# Close the `ranges`, whose match rows are written, in the order ranges
# close in. A range is dropped instead, with its rows, when the catalog rows
# of the range are not the ones the search covered: the catalog lock orders
# the count after every registration in flight, and keeps others out until
# the commit. The closing order is held, exclusively, until the commit too:
# every range numbered at most its committed maximum is committed, which is
# what a search's first select reads (see indexbackend.begin_select). A
# range whose ledger a canary miss revoked is dropped as well.
CLOSE_RANGES = Prepared(
    "close_ranges",
    f"""
    WITH asked AS (
        SELECT r.*, o.exact, o.n
        FROM unnest(CAST(:ranges AS bigint[]), CAST(:raws AS boolean[]))
            WITH ORDINALITY AS o (id, exact, n)
        JOIN huntrange r USING (id)
    ), counted AS (
        SELECT u.agent_group, u.last_id, t.files
        FROM (SELECT DISTINCT agent_group, last_id FROM asked) AS u
        CROSS JOIN LATERAL ({
        indexbackend.ROWS_UP_TO.format(group="u.agent_group", last="u.last_id")
    }) AS t
    ), closing AS (
        SELECT r.id, r.exact, row_number() OVER (ORDER BY r.n) AS place
        FROM asked r JOIN counted c USING (agent_group, last_id)
        WHERE r.catalog_rows = c.files AND NOT EXISTS (
            SELECT 1 FROM huntrevocation v
            WHERE v.plan_hash = r.plan_hash
                AND v.engine_build_hash = r.engine_build_hash
                AND v.translator_key IS NOT DISTINCT FROM r.translator_key
                AND v.index_salt = r.index_salt
                AND v.agent_group = r.agent_group
        )
    ), dropped AS (
        DELETE FROM huntrange WHERE id IN (
            SELECT id FROM asked EXCEPT SELECT id FROM closing
        )
    )
    UPDATE huntrange r SET closed = true, raw = c.exact,
        closed_seq = c.place + {indexbackend.LAST_PLACE}
    FROM closing c WHERE r.id = c.id
    """,
    first=f"SELECT pg_advisory_xact_lock_shared({indexbackend.CATALOG_LOCK});"
    f" SELECT pg_advisory_xact_lock({indexbackend.CLOSE_LOCK});",
)

# Workers add matches to a search at the same time, so ids do not show in
# order. A worker says here, for as long as its matches do not show, after
# which id its own come (see Database._settled). The search stays meanwhile.
# Nothing is found for one that lost its lease: what it adds would not stay,
# and could be in the way of the next attempt.
ADDING = Prepared(
    "adding",
    """
    SELECT internal_id, pg_advisory_xact_lock_shared(
        internal_id, (SELECT CAST(last_value AS int) FROM match_id_seq)
    )
    FROM job WHERE id = :job AND EXISTS (
        SELECT 1 FROM jobdelivery WHERE token = :token AND state = 'claimed'
    ) FOR KEY SHARE
    """,
)
SETTLED = text(
    """
    SELECT least(last_value, (
        SELECT min(CAST(objid AS bigint)) FROM pg_locks
        WHERE locktype = 'advisory' AND classid = :job AND objsubid = 2
            AND CAST(objid AS bigint) <= last_value
            AND database = (
                SELECT oid FROM pg_database WHERE datname = current_database()
            )
    ))
    FROM match_id_seq
    """
)


def manifest_digest(files: Iterable[str]) -> str:
    """The digest of a batch's file names, or of its catalog ids when
    those name its files."""
    return hashlib.sha256(encode_path("\n".join(files))).hexdigest()


# SQL: the time claims are measured by, in seconds (see Database._clock), and
# the one that scopes a search, in nanoseconds (see Database._scope_clock).
CLOCK = "CAST(EXTRACT(EPOCH FROM clock_timestamp()) AS BIGINT)"
SCOPE_CLOCK = (
    "CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000000000 AS BIGINT)"
)
# Where a new search begins, from one snapshot once no retirement and no close
# is on its way: the time, what its plan is made of (see reuse.plan_hash), the
# last place in the closing order, and for each of the `groups`, all if none
# are given, its scope. With the ids that the rows of the search get.
START = Prepared(
    "start",
    f"""
    WITH search AS (
        SELECT {SCOPE_CLOCK} AS pinned_ns, {indexbackend.LAST_PLACE} AS place,
            nextval('job_internal_id_seq') AS job, r.engine_build_hash,
            r.compiled_sha256, r.imports, r.options, r.sweep_cost,
            ({reuse.PLUGIN_CONFIG}) AS plugin_config
        FROM (SELECT 1) AS one LEFT JOIN yaraxruleset r ON r.id = :ruleset
    )
    SELECT search.*, a.id, a.name, a.plugins_spec, pin.*, g.raw_rechecked_ns,
        ({
        indexbackend.RETIRED.format(
            group="a.name", last="pin.tail", pin="search.pinned_ns"
        )
    }) AS retired,
        nextval('jobagent_id_seq') AS binding,
        nextval('jobdataset_id_seq') AS dataset
    FROM search CROSS JOIN agentgroup a
    CROSS JOIN LATERAL ({
        indexbackend.PINNED.format(group="a.name", retain="true")
    }) AS pin
    LEFT JOIN indexgeneration g ON g.id = pin.generation_id
    WHERE coalesce(a.name = ANY(CAST(:groups AS text[])), true)
    ORDER BY a.name
    """,
    # The commit waits for the disk (see Database._synchronous). Retirements
    # wait for the commit, closes don't.
    first="SET LOCAL synchronous_commit = on;"
    f" SELECT pg_advisory_xact_lock_shared({indexbackend.RETIRE_LOCK});"
    " SAVEPOINT pin;"
    f" SELECT pg_advisory_xact_lock_shared({indexbackend.CLOSE_LOCK});"
    " ROLLBACK TO SAVEPOINT pin;",
)


def _columns(row: Any) -> Dict[str, Any]:
    return {c.key: getattr(row, c.key) for c in row.__table__.columns}


def _adding(model: Any, **given: str) -> str:
    """SQL: add the rows that the parameter with the name of the table has,
    as a JSON list, but for the columns `given` in SQL."""
    table = model.__table__
    names = table.columns.keys()
    values = ", ".join(given.get(name, name) for name in names)
    rows = f"CAST(NULL AS {table}), CAST(:{table} AS json)"
    return (
        f"INSERT INTO {table} ({', '.join(names)})"
        f" SELECT {values} FROM json_populate_recordset({rows})"
    )


# Gives the id of the ruleset, or of the one that another submission of the
# same rule has added at the same moment.
ADD_RULESET = f"""
    {_adding(YaraxRuleset, id="nextval('yaraxruleset_id_seq')")}
    ON CONFLICT ON CONSTRAINT uq_yaraxruleset_build
        DO UPDATE SET options = excluded.options
    RETURNING id
    """
_NEW = "coalesce(ruleset_id, (SELECT id FROM new))"
# The rows of a new search, but for its ranges.
ADD_SEARCH = Prepared(
    "add_search",
    f"""
    WITH new AS ({ADD_RULESET}), a AS ({_adding(Job)}),
        b AS ({_adding(YaraxJob, ruleset_id=_NEW)}),
        c AS ({_adding(JobAgent)}), d AS ({_adding(JobDataset)})
    {_adding(JobDelivery, id="nextval('jobdelivery_id_seq')")}
    """,
)
# Lease the first queued step that nobody else is taking right now: rows
# locked by another worker are skipped, so workers that ask at the same time
# get different ones. In index order: watch_searches lifts a sweep step that
# waited to the batch lane, so the sweep is not starved. The token names the
# step and its lease, so no two leases ever share one. Nothing is leased if
# livehunt ever had a rule and is not `followed` yet (see Database.lease).
_STEP = (
    "id",
    "dataset_id",
    "agent_id",
    "part",
    "lane",
    "count",
    "token",
    "timeout",
    "files",
    "candidate_ids",
    "manifest_sha256",
    "start_offset",
)
_leased = (
    text(
        f"""
        WITH pick AS (
            SELECT t.id, {CLOCK} AS now FROM jobdelivery t
            WHERE t.agent_id = (SELECT id FROM agentgroup WHERE name = :group)
                AND t.state = 'queued' AND t.lane <= :last_lane
                AND EXISTS (
                    SELECT 1 FROM job j
                    WHERE j.internal_id = t.job_id AND j.status = 'processing'
                )
                AND (:followed OR NOT EXISTS (SELECT 1 FROM livehuntversion))
            ORDER BY t.lane, t.queued_at, t.id LIMIT 1
            FOR UPDATE OF t SKIP LOCKED
        )
        UPDATE jobdelivery t SET
            state = 'claimed',
            attempts = t.attempts + 1,
            token = 'mquery-' || t.id || '-' || (t.attempts + 1)
                || '-' || :nonce,
            deadline = now + :margin + CASE WHEN t.part < 0
                THEN t.timeout ELSE 2 * (:file + t.timeout) END,
            lease_until = LEAST(now + t.timeout + :margin, now + :lease)
        FROM pick WHERE t.id = pick.id
        RETURNING t.{", t.".join(_STEP)}
        """
    )
    .columns(*map(column, _STEP))
    .cte("step")
)
# With its search, its scope in the step's group, and the last catalog id
# that an earlier search has verdicts of raw files up to.
_lease = (
    select(  # type: ignore
        Job,
        *(_leased.c[name] for name in _STEP),
        col(JobDataset.dataset_id).label("dataset"),
        JobDataset.stream_floor,
        JobAgent.generation_id,
        JobAgent.tail_watermark,
        JobAgent.blind,
        YaraxJob.engine_build_hash,
        YaraxJob.translator_key,
        reuse.reach(
            (
                Job.reuse_key,
                YaraxJob.engine_build_hash,
                YaraxJob.translator_key,
                Job.reuse_seq,
            ),
            Job.pinned_ns,
        ).label("reach"),
    )
    .select_from(_leased)
    .join(JobDataset, col(JobDataset.id) == _leased.c.dataset_id)
    .join(JobAgent, col(JobAgent.id) == JobDataset.job_agent_id)
    .join(Job, col(Job.internal_id) == JobAgent.job_id)
    .outerjoin(YaraxJob, col(YaraxJob.job_id) == Job.internal_id)
)
# A lease need not wait for the disk (see Database._synchronous).
LEASE = Prepared(
    "lease",
    _lease.execution_options(populate_existing=True),
    first="SET LOCAL synchronous_commit = off;",
)
HUNTED = text("SELECT EXISTS (SELECT 1 FROM livehuntversion)")
# The files of a batch, in id order, as the batch lists them, each column as
# one value: a row a file took longer to read than all else of a lease. Path
# and source, if any, have a NUL behind them, which no path holds. Catalog
# rows are never deleted, and a store migration waits for queued batches.
_BATCH = """
    SELECT string_agg(path || nul || coalesce(source, '') || nul, ''),
        string_agg(coalesce(raw_stamp, ''), ' '),
        CASE WHEN NOT bool_and(source IS NULL AND id <= :tail
            AND coalesce(raw_stamp, '') <> ''
            AND size IS NOT NULL AND size <= :small)
            THEN array_agg(size) END
    FROM (
        SELECT * FROM catalogfile WHERE {wanted} ORDER BY id
    ) AS c, decode('00', 'hex') AS nul
"""
BATCH = Prepared(
    "batch",
    _BATCH.format(
        wanted="""id = ANY(CAST((
            SELECT candidate_ids FROM jobdelivery WHERE id = :step
        ) AS bigint[]))"""
    ),
)
BATCH_RANGE = Prepared(
    "batch_range", _BATCH.format(wanted="id BETWEEN :first AND :last")
)
# The next window of a stream. Keep the actual ordered ids, gaps and all,
# in Postgres for the manifest and the queue. One missing size caps every
# ordinary batch in this window, even those before it.
_LISTING = text(
    """
    SELECT CAST(count(*) AS int) AS n, array_agg(id ORDER BY id) AS ids,
        array_agg(size ORDER BY id) AS sizes, max(size) AS largest,
        bool_or(size IS NULL) AS unknown
    FROM files
    """
).columns(n=Integer)
# Each cut starts where the previous one ended. If the batch could reach
# the byte limit, bisect its sizes for the first prefix that does (or take
# the whole batch). Going right discounts the bytes of the left half.
_QUEUE = text(
    """
    WITH RECURSIVE cuts(i, lo, hi) AS (
        VALUES (0, 0, 0)
        UNION ALL
        SELECT i + 1, hi, hi + CASE
            WHEN cap > :minimum AND largest * CAST(cap AS numeric) >= :bytes
            THEN greatest(:minimum, (
                WITH RECURSIVE seek(a, b, need) AS (
                    SELECT 1, cap, CAST(:bytes AS numeric)
                    UNION ALL
                    SELECT CASE WHEN total < need THEN mid + 1 ELSE a END,
                        CASE WHEN total < need THEN b ELSE mid END,
                        CASE WHEN total < need THEN need - total ELSE need END
                    FROM seek, LATERAL (SELECT (a + b) / 2 AS mid) AS half,
                    LATERAL (
                        SELECT coalesce(sum(x), 0) AS total
                        FROM unnest(sizes[hi + a : hi + mid]) x
                    ) AS bytes WHERE a < b
                )
                SELECT a FROM seek WHERE a = b
            ))
            ELSE cap END
        FROM cuts, listing, LATERAL (
            SELECT least(n - hi, CASE WHEN unknown AND :minimum > 1
                THEN :minimum ELSE (CAST(:widths AS int[]))[i + 1] END) AS cap
        ) AS batch
        WHERE hi < n AND i < cardinality(CAST(:widths AS int[]))
            AND (:follow OR n <= :remaining)
    )
    INSERT INTO jobdelivery
        (dataset_id, job_id, agent_id, part, lane, count, timeout, state,
         queued_at, attempts, start_offset, end_offset, manifest_sha256,
         candidate_ids, filtered, matched)
    SELECT :dataset, :job, :agent, CAST(:part AS bigint) + (i - 1),
        CASE WHEN :follow AND hi - lo = :small THEN :batch ELSE :lane END,
        hi - lo, :timeout, 'queued', :queued, 0,
        CAST(:pos AS bigint) + lo, CAST(:pos AS bigint) + hi,
        encode(sha256(convert_to(array_to_string(names, chr(10)), 'UTF8')), 'hex'),
        names, 0, 0
    FROM cuts, listing, LATERAL (SELECT ids[lo + 1 : hi] AS names) AS slice
    WHERE i > 0 ORDER BY i
    RETURNING count
    """
).columns(count=BigInteger)
_REFILL = text(
    """
    SELECT n, coalesce(taken, 0) AS taken, ids[coalesce(taken, n)] AS last
    FROM listing, (SELECT CAST(sum(count) AS int) AS taken FROM queued) AS used
    """
).columns(n=Integer, taken=Integer, last=BigInteger)
# What save_digests kept of the files of a batch.
HASHED = Prepared(
    "hashed",
    "SELECT path, stamp, sha256 FROM yaraxfilepath"
    " WHERE path = ANY(CAST(:paths AS varchar[]))",
)


class Claim(NamedTuple):
    """A step this worker now holds, and what it needs to run it."""

    job: Job
    token: str
    dataset_pk: int
    dataset_id: str
    part: int
    count: int
    timeout: int
    files: Optional[List[str]] = None
    manifest_sha256: Optional[str] = None
    generation_id: Optional[int] = None
    tail_watermark: Optional[int] = None
    livehunt_version: Optional[int] = None
    ids: Optional[List[int]] = None
    known: Optional[Known] = None  # When the lease read it.
    lane: int = 0
    # What the search reuses, and the last catalog id that is of use for.
    ledger: indexbackend.Ledger = None
    reach: Optional[int] = None


class Held(NamedTuple):
    """A step under its lease, both it and its search locked, and the time
    (see Database._clock)."""

    job: Job
    step: JobDelivery
    dataset: JobDataset
    now: int


_DEFERRED_JOB_FIELDS: Tuple[Any, ...] = (
    Job.raw_yara,
    Job.ursadb_query,
    Job.certificate,
    Job.estimate,
)
_DEFERRED_JOB_COLUMNS = tuple(defer(field) for field in _DEFERRED_JOB_FIELDS)
_hold = (
    select(  # type: ignore
        Job, JobDelivery, JobDataset, literal_column(CLOCK).label("now")
    )
    .join(JobDelivery, col(JobDelivery.job_id) == Job.internal_id)
    .join(JobDataset, col(JobDataset.id) == JobDelivery.dataset_id)
    .where(Job.id == bindparam("job"), text("job.status = 'processing'"))
    .where(JobDelivery.token == bindparam("token"))
    .where(JobDelivery.state == CLAIMED)
    .options(
        *_DEFERRED_JOB_COLUMNS,
        # Long lists, which few callers look at.
        defer(JobDelivery.files),  # type: ignore
        defer(JobDelivery.candidate_ids),  # type: ignore
    )
)
# The search is locked first, so the step is read as the lock's last holder
# left it (a lease it took back). A heartbeat extends a lease without that
# lock: the step's own is waited for too, rather than judge the lease by a
# stale row or an earlier time.
HOLD = Prepared(
    "hold",
    _hold,
    first="SET LOCAL synchronous_commit = on;"
    " SELECT 1 FROM job WHERE id = :job FOR NO KEY UPDATE;"
    " SELECT 1 FROM jobdelivery WHERE token = :token"
    " AND state = 'claimed' FOR UPDATE;",
)


# Whether a search is kept live.
_LIVE = literal_column(
    "EXISTS (SELECT 1 FROM jobagent"
    " WHERE job_id = job.internal_id AND start_id IS NOT NULL)"
).label("live")
# How many files the batches hold that workers have right now, by search.
_BUSY = "CAST(sum(count) AS bigint) FROM jobdelivery WHERE state = 'claimed'"
DETAIL = Prepared(
    "detail",
    select(
        Job,
        _LIVE,
        literal_column(
            "CASE WHEN job.status = 'processing' THEN"
            f" (SELECT {_BUSY} AND job_id = job.internal_id) END"
        ).label("busy"),
    ).where(Job.id == bindparam("id")),
)
# A poll for results often precedes the first match. Look for visible
# rows here rather than trusting a job counter on an old or live search.
PAGE_JOB = Prepared(
    "page_job",
    select(
        Job,
        literal_column(
            "EXISTS (SELECT FROM jobagent WHERE job_id = job.internal_id"
            " AND start_id <> 0)"
        ).label("live"),
        workbench.by_id(sa_select(col(Match.id)), col(Job.internal_id), 0)
        .limit(1)
        .scalar_subquery()
        .label("first_match"),
    ).where(Job.id == bindparam("id")),
)
IN_PROGRESS = Prepared(
    "in_progress",
    f"""
    SELECT job_id, {_BUSY} AND job_id = ANY(CAST(:jobs AS int[]))
    GROUP BY job_id
    """,
)
# Done searches to certify, each with its rule and whether it is kept live.
# Long columns load on demand. What runs in this transaction depends little
# on its parameters: one plan does.
ENDED = Prepared(
    "ended",
    select(
        Job,
        YaraxJob,
        _LIVE,
    )
    .outerjoin(YaraxJob, col(YaraxJob.job_id) == Job.internal_id)
    .where(
        col(Job.internal_id)
        == func.any(cast(bindparam("jobs", type_=String), ARRAY(Integer)))
    )
    .where(text("job.status = 'done'"), text("job.certificate IS NULL"))
    .options(*_DEFERRED_JOB_COLUMNS, defer(YaraxJob.translation))
    .with_for_update(of=Job),
    first=f"SET LOCAL plan_cache_mode = force_generic_plan; {BY_INDEX}",
)

# Seconds between two rounds of certificates for a burst of searches.
CERTIFY_PAUSE = 0.2

# A search that may be over, as its batches left it, with the rest that its
# end depends on: its datasets, those not drained yet, and how many of them
# are of the group `binding`, whether a step is not done, and the time.
_undrained = or_(
    col(JobDataset.expected).is_(None),
    col(JobDataset.covered) != col(JobDataset.expected),
)
_counted = (
    sa_select(
        func.count().label("datasets"),
        func.count().filter(_undrained).label("undrained"),
        func.count()
        .filter(
            _undrained, col(JobDataset.job_agent_id) == bindparam("binding")
        )
        .label("of_group"),
    )
    .select_from(JobDataset)
    .join(JobAgent)
    .where(col(JobAgent.job_id) == bindparam("job"))
    .subquery("counted")
)
ENDING = Prepared(
    "ending",
    select(  # type: ignore
        Job,
        *_counted.c,
        sa_select(col(JobDelivery.id))
        .where(col(JobDelivery.job_id) == bindparam("job"))
        .where(col(JobDelivery.state) != DONE)
        .exists()
        .label("unfinished"),
        literal_column(SCOPE_CLOCK).label("now"),
    )
    .join(_counted, literal(True))
    .where(col(Job.internal_id) == bindparam("job"))
    .options(*_DEFERRED_JOB_COLUMNS)
    .execution_options(populate_existing=True),
)


class UserModelConfig:
    def __init__(self, db_instance):
        self.db = db_instance

    @staticmethod
    @lru_cache(maxsize=64)
    def _parse_roles(value: str) -> tuple[UserRole, ...]:
        try:
            return tuple(
                UserRole[role]
                for role in map(str.strip, value.split(","))
                if role
            )
        except KeyError as exc:
            raise ValueError(
                f"auth_default_roles contains unknown role {exc}"
            ) from exc

    @staticmethod
    def _parse_bool(key: str, value: str) -> bool:
        try:
            return strict_bool(value)
        except ValueError as exc:
            raise ValueError(f"{key}: {exc}") from exc

    @classmethod
    def validate_value(cls, key: str, value: str) -> None:
        if key == "auth_default_roles":
            cls._parse_roles(value)
        elif key in ("auth_enabled", "query_allow_slow"):
            cls._parse_bool(key, value)

    def validate(self) -> None:
        roles = self.db.get_mquery_config_key("auth_default_roles")
        if roles is not None:
            self._parse_roles(roles)
        if self.auth_enabled and roles is None:
            logging.warning(
                "auth_default_roles is unset; signed-in users get permissions "
                "only from their OpenID roles"
            )
        self._get_bool("query_allow_slow")

    @property
    def auth_default_roles(self) -> List[UserRole]:
        roles = self.db.get_mquery_config_key("auth_default_roles")
        if roles is None:
            return [UserRole.nobody if self.auth_enabled else UserRole.admin]
        return list(self._parse_roles(roles))

    def _get_bool(self, key: str) -> bool:
        return self._parse_bool(key, self.db.get_mquery_config_key(key) or "")

    @property
    def openid_client_id(self) -> str | None:
        return self.db.get_mquery_config_key("openid_client_id")

    @property
    def query_allow_slow(self) -> bool:
        return self._get_bool("query_allow_slow")

    @property
    def auth_enabled(self) -> bool:
        return self._get_bool("auth_enabled")

    @property
    def openid_url(self) -> str | None:
        return self.db.get_mquery_config_key("openid_url")

    @property
    def openid_secret(self) -> str | None:
        return self.db.get_mquery_config_key("openid_secret")


def _make_read_only(path: str | Path) -> None:
    """Segments are written by atomic rename and never modified after,
    and workers mmap them: keep them read-only."""
    raw = fs_path(os.fspath(path))
    try:
        mode = os.stat(raw).st_mode
        if mode & 0o222:
            os.chmod(raw, mode & ~0o222)
    except OSError as exc:
        raise indexbackend.BackendError(
            f"Cannot make segment {str(path)!r} read-only: {exc}"
        ) from exc


def _first_difference(ids: Any, known: Any) -> Optional[int]:
    """The first id where two sorted id sequences differ, or None."""
    for held, want in zip_longest(ids, known):
        if held != want:
            return min(i for i in (held, want) if i is not None)
    return None


def _tune(connection, _) -> None:
    """Settings that suit mquery, unless the user, database or connection
    has its own. No JIT: over a large catalog, Postgres took seconds to
    compile queries that then run for milliseconds. LZ4 for long values, if
    this server can: its default took longer to compress the id lists of a
    full scan than to find the files."""
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT set_config(name,"
            " CASE name WHEN 'jit' THEN 'off' ELSE 'lz4' END, false)"
            " FROM pg_settings"
            " WHERE source IN ('default', 'configuration file')"
            " AND (name = 'jit' OR name = 'default_toast_compression'"
            " AND 'lz4' = ANY(enumvals))"
        )
    connection.commit()


# Seconds a pooled connection is trusted to be alive without a ping.
PING_IDLE = 0.25


def _note_use(connection: Any, record: Any) -> None:
    record.info["used"] = monotonic()


class Database:
    def __init__(self) -> None:
        self.engine = create_engine(
            app_config.database.url,
            connect_args=database_connect_args(),
            # All are kept: a new one plans every statement again. The last
            # used goes out first, the others are for a burst.
            pool_size=15,
            max_overflow=0,
            pool_use_lifo=True,
        )
        event.listen(self.engine, "connect", _tune)
        event.listen(self.engine, "checkin", _note_use)
        event.listen(self.engine, "checkout", self._ping_idle)
        self._ended: Deque[int] = deque()
        self._certified = 0.0

    def _ping_idle(self, connection: Any, record: Any, _: Any) -> None:
        """A Postgres restart leaves dead pooled connections, which would
        fail one request each. Those that were just used need no ping."""
        now = monotonic()
        if now - record.info.get("used", now) >= PING_IDLE:
            try:
                self.engine.dialect.do_ping(connection)
            except Exception as exc:
                raise InvalidatePoolError() from exc  # Connects anew.

    @cached_property
    def exports(self) -> Engine:
        """Exports' own two connections, apart from the app's: a third
        export meanwhile gets TimeoutError."""
        return create_engine(
            self.engine.url,
            connect_args=database_connect_args(),
            pool_size=2,
            max_overflow=0,
            pool_timeout=0,
            pool_pre_ping=True,
        )

    @property
    def config(self):
        return UserModelConfig(self)

    @contextmanager
    def session(self):
        with Session(self.engine) as session:
            yield session
        # Certificates of the searches this session finished, after its commit.
        if finished := session.info.get("certify"):
            self._certify(finished)
        # A pass that failed for good may have missed a generation
        # published while it ran, as a done one may (see _certify).
        if failed := session.info.get("catch_up"):
            self._catch_up(failed)

    def _certify(self, job_ids: Iterable[int]) -> bool:
        """Store the certificates of finished searches, a sweep's members
        together, in one short transaction of their own, and close the
        searches' ranges. It is not part of finishing: on a failure, which
        this returns, the certificate stays NULL."""
        idle: Set[int] = set()
        try:
            with Session(self.engine, expire_on_commit=False) as session:
                ended = ENDED(session, jobs=list(job_ids)).all()
                works: Dict[
                    int, Tuple[Job, huntcertificate.ScopeEvidence]
                ] = {}
                certificates = []
                for job, _, _ in ended:
                    work_id = job.sweep_id or job.internal_id
                    if work_id not in works:
                        work = session.get_one(Job, work_id)
                        scope = huntcertificate.scope_evidence(session, work)
                        works[work_id] = work, scope
                    certificate = huntcertificate.build(
                        session, job, *works[work_id]
                    )
                    certificates.append(json.dumps(certificate))
                ranges = CERTIFY(
                    session,
                    jobs=[job.internal_id for job, _, _ in ended],
                    certificates=certificates,
                    works=list(works),
                ).all()
                if ranges:
                    # Last, and short: it holds the closing order.
                    ids, raws = map(list, zip(*ranges, strict=True))
                    CLOSE_RANGES(session, ranges=ids, raws=raws)
                session.commit()
                idle = {job.internal_id for job, _, live in ended if not live}
                return True
        except Exception:
            logging.exception("could not store a hunt certificate")
            return False
        finally:
            # A generation published during a pass: the next one.
            if passing := set(job_ids) - idle:
                self._catch_up(passing)

    def _certify_ended(self, pause: float = CERTIFY_PAUSE) -> None:
        """Certify the searches that submissions finished, all that wait.
        A burst waits for the `pause` between two rounds: a round for many
        takes little longer than for one."""
        if not self._ended:
            return
        sleep(max(0.0, self._certified + pause - monotonic()))
        waiting = [self._ended.popleft() for _ in range(len(self._ended))]
        if not self._certify(waiting) and len(waiting) > 1:
            for job_id in waiting:  # Only one that fails goes without.
                self._certify([job_id])
        self._certified = monotonic()

    @staticmethod
    def _unnamed_match(session: Session, job: Job) -> bool:
        """Whether a match of the search has no catalog id."""
        return bool(
            session.exec(
                select(Match.id)
                .where(Match.job_id == job.internal_id)
                .where(col(Match.catalog_file_id).is_(None))
                .limit(1)
            ).first()
        )

    @staticmethod
    def _drop_ranges(session: Session, job: Job) -> None:
        """The search's ranges will not close."""
        session.execute(
            delete(HuntRange)
            .where(col(HuntRange.job_id) == job.internal_id)
            .where(~col(HuntRange.closed))
        )

    def cancel_job(self, job_id: JobId) -> None:
        """Cancel an active search or a pending retry. Its steps are
        cancelled with it, so no worker takes them any more, and one
        that holds a step can no longer record it."""
        with self.session() as session:
            job = self._job_for_update(session, job_id)
            if job is not None and job.finished is None:
                job.status = JobStatus.cancelled
                job.finished = int(time())
                job.retry_at = None
                job.error = None
                self._post_pass(job)
                self._end_steps(session, job, CANCELLED)
                if not job.livehunt:  # Not kept live any more.
                    session.execute(
                        update(JobAgent)
                        .where(col(JobAgent.job_id) == job.internal_id)
                        .values(start_id=None)
                    )
                if job.shared_sweep:
                    self._close_sweep(session, job, job.finished)
                session.commit()

    def __get_job(self, session: Session, job: JobId) -> Job:
        """Internal helper to get a job from the database."""
        return session.exec(select(Job).where(Job.id == job)).one()

    def _with_progress(self, session: Session, jobs: List[Job]) -> None:
        """Fill in files_in_progress: the candidates in the batches that
        workers hold right now. It is worked out when a job is read, not
        kept up to date on every change."""
        running = [
            job.internal_id
            for job in jobs
            if job.status == JobStatus.processing
        ]
        held: Dict[int, int] = {}
        if running:
            held = dict(IN_PROGRESS(session, jobs=running).tuples().all())
        # A search in a shared sweep shows the sweep's progress.
        sweeps = {
            job.sweep_id
            for job in jobs
            if job.sweep_id and job.status == JobStatus.processing
        }
        progress = {}
        if sweeps:
            progress = {
                row[0]: row[1:]
                for row in session.execute(
                    select(  # type: ignore
                        Job.internal_id,
                        Job.total_files,
                        Job.files_processed,
                        Job.files_filtered,
                    ).where(col(Job.internal_id).in_(sweeps))
                ).all()
            }
        for job in jobs:
            session.expunge(job)
            job.files_in_progress = held.get(job.internal_id, 0)  # type: ignore
            if job.sweep_id in progress and job.status == JobStatus.processing:
                (
                    job.total_files,
                    job.files_processed,
                    job.files_filtered,
                ) = progress[job.sweep_id]

    def get_job(self, job: JobId) -> Job:
        """Retrieves a job from the database."""
        with self.session() as session:
            found = self.__get_job(session, job)
            self._with_progress(session, [found])
            return found

    def _job_fields(self, query: Prepared, job_id: JobId) -> Dict[str, Any]:
        row = query.read(self.engine, id=job_id)
        if row is None:
            raise NoResultFound()
        row["status"] = JobStatus(row["status"])
        row["live"] = row["live"] and not row["livehunt"]
        return row

    def get_job_detail(self, job_id: JobId) -> JobDetail:
        """A job with what its current attempt has cost so far: running
        totals the acknowledgements keep. A search in a shared sweep gets
        the sweep's work, and the timeouts of its own scans."""
        row = self._job_fields(DETAIL, job_id)
        row["files_in_progress"] = row.pop("busy") or 0
        job = Job.model_construct(**row)
        with self.session() as session:
            work = session.get(Job, job.sweep_id) if job.sweep_id else job
            assert work is not None
            if job.sweep_id and job.status == JobStatus.processing:
                row.update(
                    total_files=work.total_files,
                    files_processed=work.files_processed,
                    files_filtered=work.files_filtered,
                )
            return JobDetail(
                **row,
                new_matches=self._new_matches(session, job),
                accounting=HuntAccounting(
                    candidates=work.total_files,
                    files_scanned=work.files_processed,
                    bytes_scanned=work.bytes_scanned,
                    bytes_read=work.bytes_read,
                    index_bytes=work.index_bytes,
                    timeouts=job.sweep_timeouts
                    if job.sweep_id
                    else job.scan_timeouts,
                    scan_cpu_seconds=work.scan_cpu_ns / 1e9,
                    index_lookup_seconds=work.lookup_ns / 1e9,
                    scan_seconds=work.scan_ns / 1e9,
                    translate_seconds=seconds(job.translate_ns),
                    admission_seconds=seconds(job.admission_ns),
                ),
                cost=self._cost(job, work),
            )

    @staticmethod
    def _cost(job: Job, work: Job) -> Optional[HuntCost]:
        predicted = job.estimate or {}
        if "workers" not in predicted:
            return None
        return HuntCost(
            lane=predicted["lane"],
            predicted_bytes=predicted["bytes"],
            predicted_cpu_seconds=predicted["cpu_seconds"],
            predicted_seconds=predicted["seconds"],
            bytes=work.bytes_scanned,
            cpu_seconds=work.scan_cpu_ns / 1e9,
            seconds=seconds(job.wall_ns),
        )

    def report_workers(self, instance: str, group: str, workers: int) -> None:
        """Renew this daemon's count of live workers for WORKER_TTL
        seconds, on the database clock, and forget expired ones."""
        with self.session() as session:
            session.execute(
                text(
                    """
                    WITH clock AS (SELECT extract(epoch FROM
                        statement_timestamp())::bigint AS now
                    ), expired AS (
                        DELETE FROM workerpresence
                        WHERE expires <= (SELECT now FROM clock) AND id <> :id
                    )
                    INSERT INTO workerpresence (id, agent_id, workers, expires)
                    SELECT :id, g.id, :workers, clock.now + :ttl
                    FROM agentgroup g, clock WHERE g.name = :group
                    ON CONFLICT (id) DO UPDATE SET agent_id = excluded.agent_id,
                        workers = excluded.workers, expires = excluded.expires
                    """
                ),
                dict(
                    id=instance, group=group, workers=workers, ttl=WORKER_TTL
                ),
            )
            session.commit()

    @staticmethod
    def _listed(username_filter: Optional[str]) -> List[Any]:
        """Conditions of the jobs that lists show."""
        where = [
            not_(col(Job.shared_sweep)),
            not_(col(Job.livehunt)),
            col(Job.reference) != QUALITY_CHECK,
        ]
        if username_filter:
            where.append(col(Job.rule_author) == username_filter)
        return where

    def get_valid_jobs(self, username_filter: Optional[str]) -> List[Job]:
        """Retrieves valid (accessible) jobs from the database."""
        with self.session() as session:
            query = (
                select(Job)
                .where(*self._listed(username_filter))
                .order_by(col(Job.submitted).desc())
            )
            jobs = list(session.exec(query).all())
            self._with_progress(session, jobs)
            return jobs

    def get_jobs_page(
        self,
        username_filter: Optional[str],
        limit: int,
        offset: int,
        only: Dict[str, Optional[str]],
    ) -> Tuple[List[Job], int, Dict[str, List[str]]]:
        """Some of the valid jobs, newest first: those whose columns have
        the values of `only`, if set. Also how many of those there are, and
        the values those columns have among all valid jobs."""
        listed = self._listed(username_filter)
        columns = {name: cast(getattr(Job, name), String) for name in only}
        filters = [
            columns[name] == value
            for name, value in only.items()
            if value is not None
        ]
        with self.session() as session:
            jobs = list(
                session.exec(
                    select(Job)
                    .where(*listed, *filters)
                    .order_by(
                        col(Job.submitted).desc(), col(Job.internal_id).desc()
                    )
                    .offset(offset)
                    .limit(limit)
                ).all()
            )
            self._with_progress(session, jobs)
            # Only the count uses the filters. Choices cover every visible job.
            choices = [
                func.array_agg(aggregate_order_by(column.distinct(), column))
                for column in columns.values()
            ]
            total, *arrays = session.execute(
                sa_select(func.count().filter(*filters), *choices)
                .select_from(Job)
                .where(*listed)
            ).one()
            values = {
                name: items or []
                for name, items in zip(columns, arrays, strict=True)
            }
            return jobs, total, values

    def remove_query(self, job: JobId) -> None:
        """Delete the job, linked match and job agent from the database."""
        with self.session() as session:
            delete_query = delete(Job).where(col(Job.id) == job)
            session.execute(delete_query)
            session.commit()

    def get_match_file(
        self,
        job: JobId,
        match_id: Optional[int] = None,
        file_path: Optional[str] = None,
    ) -> Optional[str]:
        """Return the stored path for a match belonging to `job`."""
        with self.session() as session:
            job_object = self.__get_job(session, job)
            statement = select(Match.file).where(
                Match.job_id == job_object.internal_id
            )
            if match_id is not None:
                statement = statement.where(Match.id == match_id)
            elif file_path is not None:
                statement = statement.where(Match.file == file_path).limit(1)
            else:
                return None
            return session.exec(statement).first()

    def _clock(self, session: Session) -> int:
        """The time claims are measured by: the database's own clock, so
        that workers and watchdogs on different hosts agree on it."""
        return session.execute(text(f"SELECT {CLOCK}")).scalar_one()

    @staticmethod
    def _scope_clock(session: Session) -> int:
        """The database's clock in nanoseconds, for the times that scope a
        search: its pin and the retirements it is compared with are
        written by different hosts."""
        return session.execute(text(f"SELECT {SCOPE_CLOCK}")).scalar_one()

    def now(self) -> int:
        with self.session() as session:
            return self._clock(session)

    def _job_for_update(
        self, session: Session, job_id: JobId
    ) -> Optional[Job]:
        """Lock the job row. Every change of a search's state happens
        under this lock and is on disk before its commit returns. Rows that
        refer to the job can still be added: its matches are."""
        self._synchronous(session)
        return session.exec(
            select(Job)
            .where(Job.id == job_id)
            .options(*_DEFERRED_JOB_COLUMNS)
            .with_for_update(key_share=True)
        ).one_or_none()

    def _synchronous(self, session: Session, on: bool = True) -> None:
        """Results wait for the disk. A lease or a heartbeat need not: if
        the database loses one in a crash, the step is simply queued (or
        due) again, and the worker's result is refused by the fence."""
        value = "on" if on else "off"
        session.execute(text(f"SET LOCAL synchronous_commit = {value}"))

    def _notify(self, session: Session) -> None:
        """Wake idle workers once this transaction commits."""
        session.execute(text(f"NOTIFY {jobqueue.CHANNEL}"))

    def wake_indexers(self) -> None:
        """Have idle indexers look for new catalog files now."""
        with self.session() as session:
            session.execute(text(f"NOTIFY {jobqueue.FILES_ADDED}"))
            session.commit()

    def add_ruleset(self, ruleset: YaraxRuleset) -> int:
        rows = dict(yaraxruleset=json.dumps([_columns(ruleset)]))
        with self.session() as session:
            id = session.execute(text(ADD_RULESET), rows).scalar_one()
            session.commit()
            return id

    def _datasets(self, job: Job):
        return (
            select(JobDataset)
            .join(JobAgent)
            .where(JobAgent.job_id == job.internal_id)
        )

    def _deliveries(self, job: Job):
        return select(JobDelivery).where(JobDelivery.job_id == job.internal_id)

    def _finalize(
        self,
        session: Session,
        job: Job,
        drained: Optional[JobDataset] = None,
    ) -> None:
        """Count the dataset `drained` as covered, and its group once all of
        the group's datasets are, and end the search if nothing is left.
        Call under the job lock.

        A search in the sweep lane is never finished here, whatever it
        has scanned so far: only the end of its shared sweep finishes it
        (see _close_sweep). What it has until then is a preview."""
        binding = None if drained is None else drained.job_agent_id
        _, datasets, undrained, of_group, unfinished, clock_ns = ENDING(
            session, job=job.internal_id, binding=binding
        ).one()
        if drained is not None:
            job.datasets_left -= 1
            if not of_group:
                job.agents_left -= 1
        if job.lane == lanes.SWEEP and not job.shared_sweep:
            return
        if (
            job.status != JobStatus.processing
            or job.datasets_left
            or job.error
            or job.files_processed + job.files_filtered != job.total_files
        ):
            return
        if undrained or unfinished or datasets != job.total_datasets:
            return
        # A shared sweep's files without a verdict count for its members
        # (see _close_sweep).
        if job.files_errored and not job.shared_sweep:
            self._end_incomplete(
                job,
                f"{job.files_errored} files have no verdict from YARA-X, "
                f"for one {self._no_verdict(session, job)}"[:1000],
                int(time()),
            )
        else:
            job.status = JobStatus.done
            job.finished = int(time())
            self._took(job, clock_ns)
            self._post_pass(job)
            if job.shared_sweep:
                self._close_sweep(session, job, job.finished)
            elif job.index_backend == indexbackend.URSADB:
                session.info.setdefault("certify", set()).add(job.internal_id)

    def _no_verdict(self, session: Session, job: Job) -> str:
        """A file of the search without a verdict, and why."""
        for exceptions in session.exec(
            select(JobDelivery.exceptions)
            .where(JobDelivery.job_id == job.internal_id)
            .where(col(JobDelivery.exceptions).is_not(None))
        ):
            for name, reason, *_ in exceptions or []:
                if reason != FILTERED:
                    return f"{display_path(name)} ({reason})"
        return "file"

    def _update_open_steps(self, session: Session, job: Job, **values) -> None:
        """Change every unfinished step of the search."""
        session.execute(
            update(JobDelivery)
            .where(col(JobDelivery.job_id) == job.internal_id)
            .where(
                col(JobDelivery.state).in_([STAGED, WAITING, QUEUED, CLAIMED])
            )
            .values(**values)
            .execution_options(synchronize_session=False)
        )

    def _end_steps(self, session: Session, job: Job, state: str) -> None:
        """Take every unfinished step of the search out of the queue and
        out of its workers' hands."""
        self._update_open_steps(
            session, job, state=state, lease_until=None, deadline=None
        )

    def _agent_of(self, session: Session, job_agent_id: int) -> int:
        return session.exec(
            select(JobAgent.agent_id).where(JobAgent.id == job_agent_id)
        ).one()

    def _reserve(
        self,
        session: Session,
        job: Job,
        dataset: JobDataset,
        part: int,
        count: int,
        now: int,
    ) -> JobDelivery:
        """Put a step in the queue."""
        assert dataset.id is not None and job.internal_id is not None
        step = JobDelivery(
            dataset_id=dataset.id,
            job_id=job.internal_id,
            agent_id=self._agent_of(session, dataset.job_agent_id),
            part=part,
            lane=lanes.PRIORITY[job.lane],
            count=count,
            timeout=app_config.queue.job_timeout,
            queued_at=now,
        )
        session.add(step)
        self._notify(session)
        return step

    def _reserve_next_select(
        self, session: Session, job: Job, job_agent_id: int, now: int
    ) -> Optional[JobDelivery]:
        """The select of the group's next dataset that has none yet.
        Selects of a group run one after the other, so the index gets one
        query of a search at a time per group."""
        session.flush()
        selected = select(JobDelivery.dataset_id).where(
            JobDelivery.part == SELECT_PART
        )
        dataset = session.exec(
            self._datasets(job)
            .where(JobDataset.job_agent_id == job_agent_id)
            .where(col(JobDataset.id).not_in(selected))
            .order_by(col(JobDataset.id))
            .limit(1)
        ).first()
        if dataset is None:
            return None
        return self._reserve(session, job, dataset, SELECT_PART, 0, now)

    def lease(
        self, group: str, last_lane: int = lanes.LAST_LANE
    ) -> Optional[Claim]:
        """Take the first queued step of a running search for this worker
        group, from the first lane that has one, or None when there is
        none. Workers that ask at the same time get different steps.

        The step gets a fresh token, a lease that the worker's heartbeat
        has to keep extending, and a deadline. Nothing may be asked of
        the index before this returns a claim.

        `last_lane` is the lowest lane (highest number) to take: a worker
        kept for interactive steps passes 0."""
        with self.session() as session:
            from . import livehunt

            params = dict(
                group=group,
                margin=CLAIM_MARGIN,
                # Two files' time, as deadline_keeper has it.
                file=app_config.yarax.hard_timeout,
                lease=lease_seconds(),
                nonce=secrets.token_hex(4),
                last_lane=last_lane,
                salt=reuse.INDEX_SALT,
                followed=False,
            )
            step = LEASE(session, **params).first()
            if step is None and session.execute(HUNTED).scalar():
                # Queue the next catalog ids of the group's livehunt, under
                # its job lock as for an acknowledgement.
                if following := livehunt.ensure(session, group):
                    dataset, binding = following
                    job = session.exec(
                        select(Job)
                        .where(Job.internal_id == binding.job_id)
                        .with_for_update()
                    ).one()
                    session.refresh(dataset)
                    if job.status == JobStatus.processing:
                        timeout = app_config.queue.job_timeout
                        now = self._clock(session)
                        self._stream(session, job, dataset, 1, timeout, now)
                params["followed"] = True
                step = LEASE(session, **params).first()
            if step is None:
                session.commit()  # what the livehunt queued
                return None
            job, tail = step.Job, step.tail_watermark
            files, known, ledger = step.files, None, None
            if job.reuse_key and step.engine_build_hash and not step.blind:
                plan = step.engine_build_hash, step.translator_key
                ledger = job.reuse_key, *plan, job.reuse_seq or 0
            if files is None and step.part != SELECT_PART:
                # A range scan instead of a probe per file. Check every
                # id: a group, retirement or earlier verdict can leave gaps.
                ids = step.candidate_ids
                meta = dict(
                    small=yarax.SMALL_FILE,
                    tail=LAST_ID if tail is None else tail,
                )
                if ids and ids == list(range(ids[0], ids[0] + len(ids))):
                    batch = BATCH_RANGE(
                        session, first=ids[0], last=ids[-1], **meta
                    )
                else:
                    batch = BATCH(session, step=step.id, **meta)
                packed, raw, sizes = batch.one()
                names = decode_path(bytes(packed or b"")).split("\0")
                files = names[:-1:2]
                stamps: Sequence[str] = (raw or "").split(" ")
                if packed and sizes is None:  # Stamped small raw files only.
                    known = {}, dict(zip(files, stamps, strict=True)), []
                else:
                    # The scan refuses a batch that has lost a file.
                    columns = (
                        ids or [],
                        files,
                        names[1::2],
                        stamps,
                        sizes or [],
                    )
                    known = sources_and_stamps(
                        zip(*columns, strict=False), tail
                    )
            claim = Claim(
                job=job,
                token=step.token,
                dataset_pk=step.dataset_id,
                dataset_id=step.dataset,
                part=step.part,
                count=step._mapping["count"],
                files=files,
                manifest_sha256=step.manifest_sha256,
                timeout=step.timeout,
                generation_id=step.generation_id,
                tail_watermark=tail,
                ids=step.candidate_ids,
                known=known,
                lane=step.lane,
                ledger=ledger,
                reach=ledger and step.reach,
            )
            if job.livehunt:
                version = livehunt.version_of(session, job)
                claim = claim._replace(livehunt_version=version)
                session.execute(
                    update(JobDelivery)
                    .where(col(JobDelivery.id) == step.id)
                    .values(livehunt_version=version)
                    .execution_options(synchronize_session=False)
                )
            elif step.stream_floor is None and step.start_offset is not None:
                self._join_next(session, job, step)
            # Keep what was loaded: the commit would expire it.
            session.expunge(job)
            session.commit()
            return claim

    def _join_next(self, session: Session, job: Job, step: Row) -> None:
        """Join the queued batches of a select that follow a leased one,
        so that the next worker gets as many files as STREAM_BATCH_NS are
        enough for at the search's pace so far: a full scan's batches are
        cut so in the first place (see _stream). No job lock is held."""
        pace = STREAM_BATCH_NS / max(job.scan_ns, 1)
        files = job.files_processed * pace
        left = job.total_files - job.files_processed - job.files_filtered
        if (
            min(files, left // 2) < 2 * BATCH_SIZE
            or app_config.mquery.yara_limit
        ):
            return
        workers = self._live_workers(session, step.agent_id)
        [size] = stream_batch_files(left, workers, 1, files)
        most = int(min(files, size))
        limit = SWEEP_BATCH_BYTES
        if job.bytes_scanned:  # None are, if earlier verdicts answer.
            limit = max(STREAM_BATCH_BYTES, int(job.bytes_scanned * pace))
            limit = min(SWEEP_BATCH_BYTES, limit)
        bytes = func.coalesce(CatalogFile.size, SWEEP_BATCH_BYTES)
        queued = session.execute(
            select(  # type: ignore
                JobDelivery.id,
                JobDelivery.start_offset,
                JobDelivery.end_offset,
                JobDelivery.candidate_ids,
                select(func.sum(bytes))
                .where(
                    col(CatalogFile.id) == func.any(JobDelivery.candidate_ids)
                )
                .scalar_subquery(),
            )
            .where(JobDelivery.dataset_id == step.dataset_id)
            .where(JobDelivery.state == QUEUED)
            .where(JobDelivery.attempts == 0)
            .where(col(JobDelivery.files).is_(None))  # An old release's.
            .where(JobDelivery.part > step.part)
            .order_by(col(JobDelivery.part))
            .limit(most // BATCH_SIZE)
            .with_for_update(of=JobDelivery, skip_locked=True)
        ).all()
        if queued:
            self._notify(session)  # Who finds them locked has no work.
        rows: List[int] = []
        ids: List[int] = []
        held, end = 0, None
        for row, start, stop, some, size in queued:
            held += size
            if rows and (
                start != end or len(ids) + len(some) > most or held > limit
            ):
                break
            rows.append(row)
            ids += some
            end = stop
        if len(rows) < 2 or end is None:
            return
        session.execute(
            delete(JobDelivery)
            .where(col(JobDelivery.id).in_(rows[1:]))
            .execution_options(synchronize_session=False)
        )
        session.execute(
            update(JobDelivery)
            .where(col(JobDelivery.id) == rows[0])
            .values(
                count=len(ids),
                end_offset=end,
                candidate_ids=ids,
                manifest_sha256=manifest_digest(map(str, ids)),
            )
            .execution_options(synchronize_session=False)
        )

    def heartbeat(self, token: str) -> bool:
        """Extend the lease of a step this worker holds, never past its
        deadline. False when the lease is gone: it ran out, the step was
        recorded, or the search is over."""
        with self.session() as session:
            self._synchronous(session, on=False)
            now = self._clock(session)
            extended = now + lease_seconds()
            running = select(Job.internal_id).where(
                Job.status == JobStatus.processing
            )
            beat = session.execute(
                update(JobDelivery)
                .where(col(JobDelivery.token) == token)
                .where(col(JobDelivery.state) == CLAIMED)
                .where(col(JobDelivery.lease_until) > now)
                .where(col(JobDelivery.job_id).in_(running))
                .values(
                    lease_until=case(
                        (
                            col(JobDelivery.deadline) < extended,
                            JobDelivery.deadline,
                        ),
                        else_=extended,
                    )
                )
                .execution_options(synchronize_session=False)
            )
            session.commit()
            return beat.rowcount == 1

    def renew_deadline(self, token: str, seconds: float) -> None:
        """Move the deadline of a step this worker holds to `seconds`
        from now. Like a heartbeat, it need not wait for the disk."""
        with self.session() as session:
            self._synchronous(session, on=False)
            now = self._clock(session)
            session.execute(
                update(JobDelivery)
                .where(col(JobDelivery.token) == token)
                .where(col(JobDelivery.state) == CLAIMED)
                .values(deadline=now + seconds + CLAIM_MARGIN)
                .execution_options(synchronize_session=False)
            )
            session.commit()

    def deadline_keeper(
        self, token: str, timeout: float, renew: Callable[[float], None]
    ) -> Callable[[float], None]:
        """For a step that gives each file the time it can take: a
        function that gives the next file `budget` seconds, on the step's
        timer (`renew`) and on its deadline, which starts `timeout` from
        now. The deadline moves two budgets ahead, so it is written once
        a budget, not for every file."""
        deadline = monotonic() + timeout

        def next_file(budget: float) -> None:
            nonlocal deadline
            renew(budget)
            if monotonic() + budget > deadline:
                self.renew_deadline(token, 2 * budget)
                deadline = monotonic() + 2 * budget

        return next_file

    def _expire(
        self, session: Session, job: Job, step: JobDelivery, now: int
    ) -> None:
        """A lease ran out: its worker is gone or too slow. The step goes
        back to the queue, where any worker can take it, unless it has
        lost its worker too often already. Call under the job lock."""
        step.lease_until = step.deadline = None
        if step.attempts >= MAX_STEP_LEASES and job.livehunt:
            from . import livehunt

            # A lease taken by an older worker has no version recorded.
            version = step.livehunt_version or livehunt.version_of(
                session, job
            )
            ids = step.candidate_ids or []
            errors = [(int(c), yarax.ERROR, "lease_lost") for c in ids]
            livehunt.settle(session, step, version, errors, now)
            return
        if step.attempts >= MAX_STEP_LEASES:
            step.state = FAILED
            step.error = f"Lease ran out {step.attempts} times"
            self._mark_incomplete(
                session,
                job,
                f"A search step lost its worker {step.attempts} times",
                now,
            )
            return
        step.state = QUEUED
        step.livehunt_version = None
        self._notify(session)

    def _claimed(
        self,
        session: Session,
        job_id: JobId,
        token: str,
        on_time: bool = False,
    ) -> Optional[Held]:
        """The step of a lease that still stands, for as long as the
        search and it stay locked. The commit waits for the disk (see
        _synchronous).

        With `on_time`, a lease that ran out does not stand, and the step
        goes back to the queue right here. Whether a late result counts
        must not depend on when the reaper last looked."""
        row = HOLD(session, job=job_id, token=token).one_or_none()
        if row is None:
            return None
        held = Held(*row)
        job, step, _, now = held
        if on_time and (step.lease_until is None or step.lease_until <= now):
            self._take_back(session, job)
            self._expire(session, job, step, now)
            session.commit()
            return None
        return held

    def holds_select(
        self, session: Session, job_id: JobId, token: str
    ) -> bool:
        """Whether the select `token` still holds its lease. The search
        and the step stay locked until the caller commits, so what it
        writes in between is written by the lease holder."""
        return self._claimed(session, job_id, token, on_time=True) is not None

    def _claimed_select(
        self, session: Session, job_id: JobId, token: str, candidates: int
    ) -> Optional[Held]:
        """Check the lease and the limit against the candidates found so far."""
        held = self._claimed(session, job_id, token, on_time=True)
        if held is None:
            return None
        job, step, dataset, _ = held
        if step.part != SELECT_PART or dataset.expected is not None:
            raise RuntimeError("Not a pending dataset select")
        if job.files_limit and job.total_files + candidates > job.files_limit:
            raise PermanentSearchError(
                f"Too many candidates after prefiltering (limit: {job.files_limit}). "
                "Try a more precise query."
            )
        return held

    def _drop_stale_batches(
        self, session: Session, dataset: JobDataset, token: str
    ) -> None:
        session.execute(
            delete(JobDelivery)
            .where(col(JobDelivery.dataset_id) == dataset.id)
            .where(col(JobDelivery.state) == STAGED)
            .where(not_(col(JobDelivery.token).like(token + ":%")))
            .execution_options(synchronize_session=False)
        )

    def stage_batches(
        self,
        job_id: JobId,
        token: str,
        part: int,
        start: int,
        files: Sequence[Tuple[int, Optional[int]]],
    ) -> int:
        """Write candidates (catalog id and size) a select has read from its
        iterator, from position `start` on, as batch rows from `part` on, and
        give their number: none when the select lost its lease. They are not
        work yet: the select makes them so when it has read them all. Rows a
        lost earlier lease of the select wrote are dropped with the first
        chunk.

        Each chunk renews the select's deadline: a long candidate list is
        read in many steps of the timeout each, as long as every chunk
        comes in time."""
        if not files:
            raise RuntimeError("Invalid batch range")
        end = start + len(files)
        batches = _select_spans([size for _, size in files], end)
        with self.session() as session:
            held = self._claimed_select(session, job_id, token, end)
            if held is None:
                return 0
            _, step, dataset, now = held
            if start == 0:
                self._drop_stale_batches(session, dataset, token)
            step.deadline = now + step.timeout + CLAIM_MARGIN
            step.lease_until = min(step.deadline, now + lease_seconds())
            rows: List[Dict[str, Any]] = []
            for first, last in batches:
                ids = [id for id, _ in files[first:last]]
                row = self._staged_row(held, token, part, start, ids)
                rows.append(row)
                part, start = part + 1, row["end_offset"]
            session.execute(insert(JobDelivery.__table__), rows)  # type: ignore
            session.commit()
        return len(rows)

    @staticmethod
    def _staged_row(
        held: Held, token: str, part: int, start: int, ids: List[int]
    ) -> Dict[str, Any]:
        """A batch row of a select, staged at position `start`. Its ids
        name the files (see lease)."""
        job, step, dataset, now = held
        return dict(
            dataset_id=dataset.id,
            job_id=job.internal_id,
            agent_id=step.agent_id,
            part=part,
            # The job's lane: the select may have aged.
            lane=lanes.PRIORITY[job.lane],
            count=len(ids),
            token=f"{token}:{part}",
            timeout=step.timeout,
            state=STAGED,
            queued_at=now,
            attempts=0,
            start_offset=start,
            end_offset=start + len(ids),
            manifest_sha256=manifest_digest(map(str, ids)),
            candidate_ids=ids,
            filtered=0,
            matched=0,
        )

    def _spread(
        self,
        session: Session,
        held: Held,
        token: str,
        mine: Any,
        expected: int,
    ) -> None:
        """Cut the staged batches of a small select again, as _spans has
        it. They are no work yet, so their parts and offsets can still
        change."""
        workers = self._may_spread(session, held, expected)
        if not workers:
            return
        staged = session.exec(
            select(JobDelivery.candidate_ids)
            .where(mine)
            .order_by(col(JobDelivery.part))
        ).all()
        ids = [id for found in staged for id in found or []]
        rows = session.exec(
            select(CatalogFile.id, CatalogFile.size).where(
                col(CatalogFile.id).in_(ids)
            )
        ).all()
        sizes = dict(rows)
        spans = self._spans([sizes.get(id) or 0 for id in ids], workers)
        if spans is None:
            return
        session.exec(
            delete(JobDelivery)
            .where(mine)
            .execution_options(synchronize_session=False)
        )
        rows = [
            self._staged_row(held, token, part, start, ids[start:end])
            for part, (start, end) in enumerate(spans)
        ]
        session.execute(insert(JobDelivery.__table__), rows)  # type: ignore

    def _may_spread(self, session: Session, held: Held, expected: int) -> int:
        """The workers a select of `expected` files spreads over, or 0
        when it has a batch for each of them anyway."""
        job, step, *_ = held
        if expected <= 1 or job.shared_sweep or job.livehunt:
            return 0
        # Busy workers count too: a burst of small searches each spreads.
        workers = self._live_workers(session, step.agent_id, unknown=0)
        if job.lane != lanes.INTERACTIVE:
            # Reserved workers count per daemon: taken from the group's
            # total, as in costestimate.workers.
            workers -= lanes.reserved_workers(workers)
        return workers if -(-expected // BATCH_SIZE) < workers else 0

    @staticmethod
    def _spans(
        weights: List[int], workers: int
    ) -> Optional[List[Tuple[int, int]]]:
        """Cut a select of fewer batches than the `workers` that may take
        them, by the bytes of its files (`weights`): into at most one for
        each worker, each of at least SPREAD_MIN_BYTES of catalog bytes and
        at most BATCH_SIZE files, in the same file order. None where that
        can't be done: the plain batches stay."""
        total, expected = sum(weights), len(weights)
        cuts = min(workers, total // SPREAD_MIN_BYTES, expected)
        if cuts <= -(-expected // BATCH_SIZE):
            return None
        # A batch ends once it holds its share of the bytes.
        starts, held = [0], 0
        for index, weight in enumerate(weights):
            if index - starts[-1] == BATCH_SIZE or held * cuts >= total:
                starts.append(index)
                held = 0
            held += weight
        if len(starts) > 1 and held < SPREAD_MIN_BYTES:
            starts.pop()  # A short tail goes with the batch before it.
        spans = list(zip(starts, starts[1:] + [expected], strict=True))
        if (
            len(spans) > cuts
            or starts == list(range(0, expected, BATCH_SIZE))
            or any(
                end - start > BATCH_SIZE
                or sum(weights[start:end]) < SPREAD_MIN_BYTES
                for start, end in spans
            )
        ):
            return None
        return spans

    def record_select(
        self,
        job_id: JobId,
        token: str,
        expected: int,
        lookup_ns: int = 0,
        index_bytes: int = 0,
        reused: int = 0,
        matched: Sequence[int] = (),
    ) -> bool:
        """The select has read its iterator to the end and staged every
        candidate, reading `index_bytes` of index and leaving out `reused`
        files the ledger answers, `matched` of them matches: take those
        over, queue its first BATCH_WINDOW batches (the rest wait behind
        them), and the group's next select."""
        with self.session() as session:
            held = self._claimed_select(session, job_id, token, expected)
            if held is None:
                return False
            job, _, dataset, now = held
            self._drop_stale_batches(session, dataset, token)
            self._reuse_matches(
                session,
                job,
                indexbackend.search_ledger(session, job, dataset.job_agent_id),
                col(CatalogFile.id).in_(matched),
            )
            session.expire(job, ["files_matched"])
            mine = and_(
                JobDelivery.dataset_id == dataset.id,
                JobDelivery.state == STAGED,
                col(JobDelivery.token).like(token + ":%"),
            )
            staged, last_part, staged_files, last_end = session.execute(
                select(  # type: ignore
                    func.count(),
                    func.coalesce(func.max(JobDelivery.part), -1),
                    func.coalesce(func.sum(JobDelivery.count), 0),
                    func.coalesce(func.max(JobDelivery.end_offset), 0),
                ).where(mine)
            ).one()
            if (staged, staged_files, last_end) != (
                last_part + 1,
                expected,
                expected,
            ):
                raise RuntimeError("Staged batches do not cover the select")
            self._spread(session, held, token, mine, expected)
            session.execute(
                update(JobDelivery)
                .where(mine)
                .values(
                    state=case(
                        (col(JobDelivery.part) < BATCH_WINDOW, QUEUED),
                        else_=WAITING,
                    ),
                    queued_at=now,
                )
                .execution_options(synchronize_session=False)
            )
            job.candidates_reused += reused
            self._select_done(session, held, expected, lookup_ns, index_bytes)
            session.commit()
        return True

    def _first_steps(
        self,
        session: Session,
        held: Held,
        found: Optional[indexbackend.Selected],
        ledger: indexbackend.Ledger,
        group: str,
    ) -> List[Dict[str, Any]]:
        """The first select of a new search in a group, to queue. One that
        the submission has done is as record_select leaves it: a step that
        says it is done and the batches of the files `found`. Their counts
        are in the job and the dataset already."""
        job, step, dataset, _ = held
        select_step = self._staged_row(held, "", SELECT_PART, 0, [])
        select_step |= dict(
            state=QUEUED if found is None else DONE,
            token=None,
            start_offset=None,
            end_offset=None,
            manifest_sha256=None,
            candidate_ids=None,
        )
        rows = [select_step]
        if found is not None and found.ids:
            expected, spans = len(found.ids), None
            total = sum(size or 0 for size in found.sizes)
            big = total >= 2 * SPREAD_MIN_BYTES
            # Raw ranges of the ledger have the verdicts of files up to this.
            reach = (big or expected > BATCH_SIZE) and reuse.raw_reach(
                session, job, ledger, group
            )
            if (reach or 0) < found.ids[-1]:
                if big:
                    workers = self._may_spread(session, held, expected)
                    if workers:
                        spans = self._spans(
                            [size or 0 for size in found.sizes], workers
                        )
            elif expected > BATCH_SIZE:
                # Few of these are scanned, unless they changed.
                workers = self._live_workers(session, step.agent_id)
                batches = -(-expected // BATCH_SIZE)
                ends = accumulate(
                    stream_batch_files(
                        expected, workers, batches, SWEEP_BATCH_FILES
                    )
                )
                starts = [0, *(end for end in ends if end < expected)]
                spans = list(zip(starts, [*starts[1:], expected], strict=True))
            spans = spans or _select_spans(found.sizes, expected)
            token = f"admitted-{dataset.id}"
            for part, (start, end) in enumerate(spans):
                ids = found.ids[start:end]
                row = self._staged_row(held, token, part, start, ids)
                rows.append(row | {"state": QUEUED})
        return rows

    def open_stream(
        self,
        job_id: JobId,
        token: str,
        expected: int,
        lookup_ns: int = 0,
        reused: int = 0,
    ) -> bool:
        """The select of every file of the pinned scope, `expected` of
        them besides `reused` ones the ledger answers: queue its first
        BATCH_WINDOW batches, read from the catalog in id order. Each
        batch done reads the next one (see _stream), so no list of every
        file is ever built, and its first batch is queued as soon as the
        files are counted."""
        with self.session() as session:
            held = self._claimed_select(session, job_id, token, expected)
            if held is None:
                return False
            job, step, dataset, now = held
            self._drop_stale_batches(session, dataset, token)
            binding = session.get_one(JobAgent, dataset.job_agent_id)
            job.candidates_reused += reused
            dataset.expected = expected
            dataset.stream_next = binding.reuse_floor or 0
            dataset.stream_floor = 0
            if self._stream(
                session, job, dataset, BATCH_WINDOW, step.timeout, now
            ):
                self._select_done(session, held, expected, lookup_ns)
            session.commit()
        return True

    def _select_done(
        self,
        session: Session,
        held: Held,
        expected: int,
        lookup_ns: int,
        index_bytes: int = 0,
    ) -> None:
        """A select is done and its first batches queued: count its
        candidates and the index it read, and queue the group's next
        select."""
        job, step, dataset, now = held
        job.total_files += expected
        job.last_progress = now
        dataset.expected = expected
        job.lookup_ns += lookup_ns
        job.index_bytes += index_bytes
        step.state = DONE
        step.lease_until = step.deadline = None
        if expected:
            self._notify(session)
        self._reserve_next_select(session, job, dataset.job_agent_id, now)
        if not expected:
            self._finalize(session, job, dataset)

    def _stream(
        self,
        session: Session,
        job: Job,
        dataset: JobDataset,
        batches: int,
        timeout: int,
        now: int,
        pace: Sequence[float] = (0, 0),
    ) -> bool:
        """Queue up to `batches` more batches of a select of every file,
        the next catalog files of its scope after `stream_next`, by the
        (agent_group, id) index. `pace`: the files and the bytes scanned
        so far in STREAM_BATCH_NS, if any. Ids are read here, a window
        ahead of the scan, never for the whole scope. When the scope is read
        through, the batches must hold exactly the files the select
        counted: a catalog that changed under the search ends it
        incomplete, and this gives False. A following job's stream has
        no end: it queues what the catalog has now, and only the live
        edge is interactive. Call under the job lock."""
        binding = session.get(JobAgent, dataset.job_agent_id)
        follow = bool(binding and binding.follow)
        if binding is None or (binding.tail_watermark is None and not follow):
            raise RuntimeError("A streamed select needs its pinned tail")
        end = LAST_ID if follow else binding.tail_watermark or 0
        expected = dataset.expected or 0
        group = session.get_one(AgentGroup, binding.agent_id).name
        part, position = 0, 0
        if follow:  # Its parts are the first ids of its batches.
            part = (dataset.stream_next or 0) + 1
        elif last := session.exec(
            select(JobDelivery.part, JobDelivery.end_offset)
            .where(JobDelivery.dataset_id == dataset.id)
            .where(JobDelivery.part >= 0)
            .order_by(col(JobDelivery.part).desc())
            .limit(1)
        ).first():
            part, position = last[0] + 1, last[1]
            if position is None:  # A slow batch was shared (see _share).
                position = session.exec(
                    select(func.sum(JobDelivery.count))
                    .where(JobDelivery.dataset_id == dataset.id)
                    .where(JobDelivery.part >= 0)
                ).one()
                position = int(position)
        sizes, limit, minimum = [BATCH_SIZE] * batches, None, 1
        ledger = indexbackend.search_ledger(session, job, dataset.job_agent_id)
        ahead = reuse.raw_reach(session, job, ledger, group)
        if ahead and ahead > (dataset.stream_next or 0):
            # Few files of these are scanned, unless they changed.
            pace = max(pace[0], SWEEP_BATCH_FILES), SWEEP_BATCH_BYTES
        if not job.candidates_reused:
            ledger = None  # It answers none of these files.
        if job.shared_sweep:
            workers = self._live_workers(session, binding.agent_id)
            sizes = sweep_batch_files(
                expected - position, workers, min(batches, 2 * workers)
            )
            limit = SWEEP_BATCH_BYTES
        elif not follow and not app_config.mquery.yara_limit:
            workers = self._live_workers(session, binding.agent_id)
            # Start one batch per worker until the first one tells us the
            # pace. Always include a part that triggers the next refill.
            window = max(workers, STREAM_REFILL)
            if pace[0]:
                window += STREAM_REFILL
            sizes = stream_batch_files(
                expected - position, workers, min(batches, window), pace[0]
            )
            limit = max(STREAM_BATCH_BYTES, int(pace[1]))
            limit = min(SWEEP_BATCH_BYTES, limit)
            minimum = BATCH_SIZE  # What a batch of large files holds.
        cursor, wanted = dataset.stream_next or 0, sum(sizes)
        files = (
            select(CatalogFile.id, CatalogFile.size)
            .where(CatalogFile.agent_group == group)
            .where(col(CatalogFile.id) > cursor)
            .where(col(CatalogFile.id) <= end)
            .where(indexbackend.to_scan(job.pinned_ns, ledger))
            .order_by(col(CatalogFile.id))
            .limit(wanted)
            .cte("files")
        )
        listed, taken, last_id = session.execute(
            _REFILL.add_cte(
                files, _LISTING.cte("listing"), _QUEUE.cte("queued")
            ),
            dict(
                widths=sizes,
                minimum=minimum,
                bytes=limit,
                remaining=expected - position,
                follow=follow,
                dataset=dataset.id,
                job=job.internal_id,
                agent=binding.agent_id,
                part=part,
                pos=position,
                lane=lanes.PRIORITY[job.lane],
                small=BATCH_SIZE,
                batch=lanes.PRIORITY[lanes.BATCH],
                timeout=timeout,
                # A search submitted within the second goes first.
                queued=now if follow else now + 1,
            ),
        ).one()
        start, over = cursor, not follow and position + listed > expected
        if 0 < taken < listed or (listed and (follow or listed == wanted)):
            cursor = last_id
        elif not follow:
            cursor = end
        position += taken
        if taken and not follow:  # A following worker takes its own batch.
            self._notify(session)
        self._reuse_matches(
            session,
            job,
            ledger,
            and_(
                CatalogFile.agent_group == group,
                col(CatalogFile.id).between(start + 1, cursor),
                ~indexbackend.retired_at(job.pinned_ns),
            ),
        )
        session.expire(job, ["files_matched"])
        # Read through: the select is no different now from one that
        # staged every batch.
        dataset.stream_next = cursor if cursor < end else None
        if over or (cursor >= end and position != expected):
            self._mark_incomplete(
                session,
                job,
                f"The catalog changed under the search: it counted "
                f"{expected} files, then read {'more' if over else position}",
                now,
            )
            return False
        return True

    @staticmethod
    def _reuse_matches(
        session: Session, job: Job, ledger: indexbackend.Ledger, which: Any
    ) -> None:
        """Take over the matches the `ledger` has for the catalog files
        `which` selects, which a select leaves out, each file once. Call
        under the job lock, or before the search can be seen."""
        if ledger is None:
            return
        table: Any = Match.__table__  # type: ignore
        kept = {
            table.c.job_id: literal(job.internal_id),
            table.c.file: CatalogFile.path,
            table.c.meta: HuntMatch.meta,
            table.c.matches: HuntMatch.rules,
            table.c.context: HuntMatch.context,
            table.c.catalog_file_id: CatalogFile.id,
        }
        found = (
            sa_select(*kept.values())  # type: ignore
            .select_from(CatalogFile)
            .join(HuntRange, indexbackend.answering(ledger))
            .join(
                HuntMatch,
                and_(
                    col(HuntMatch.range_id) == HuntRange.id,
                    col(HuntMatch.catalog_file_id) == CatalogFile.id,
                ),
            )
            .where(which)
            .distinct(col(CatalogFile.id))
            .order_by(col(CatalogFile.id))
        )
        added = (
            pg_insert(table)
            .from_select(list(kept), found)
            .on_conflict_do_nothing()
            .returning(table.c.id)
            .cte("added")
        )
        count = sa_select(func.count()).select_from(added).scalar_subquery()
        jobs: Any = Job.__table__  # type: ignore
        session.connection().execute(
            update(jobs)
            .where(jobs.c.internal_id == job.internal_id, count > 0)
            .values(files_matched=jobs.c.files_matched + count)
        )

    @staticmethod
    def _add_matches(
        session: Session, job: Optional[int], matches: Sequence[NewMatch]
    ) -> int:
        """Add `matches` to a search, each file once, and give how many of
        them are new. Call under the job lock, or see _add_first."""
        if not matches:
            return 0
        ids = session.execute(TAKE_IDS, dict(job=job, count=len(matches)))
        ids = ids.scalar_one()
        session.execute(END_TURN)
        added: Any = ADD_MATCHES(
            session,
            job=job,
            matches=match_rows(matches),
            files=_array(match.catalog_file_id for match in matches),
            ids=_array(ids),
        )
        return added.rowcount

    def _add_first(
        self,
        session: Session,
        job_id: JobId,
        token: str,
        matches: Sequence[NewMatch],
    ) -> Optional[int]:
        """Add a batch's matches before its search is locked: that takes
        longer than the rest, and workers do it side by side. None when
        its lease is gone."""
        if not matches:
            return 0
        job = ADDING(session, job=job_id, token=token).scalar()
        return self._add_matches(session, job, matches) if job else None

    @staticmethod
    def _take_back(session: Session, job: Job) -> None:
        """Drop the matches that this transaction added."""
        session.execute(
            delete(Match)
            .where(col(Match.job_id) == job.internal_id)
            .where(text("match.xmin = CAST(pg_current_xact_id() AS xid)"))
            .execution_options(synchronize_session=False)
        )

    @staticmethod
    def _settled(session: Session, job: Job) -> int:
        """The id up to which no more matches of a search will show, for
        who reads on after it. A done one may just have started again."""
        return session.execute(SETTLED, dict(job=job.internal_id)).scalar_one()

    @staticmethod
    def _live_workers(
        session: Session, agent_id: int, unknown: int = SWEEP_WORKERS
    ) -> int:
        """Workers of the group's live daemons, or `unknown` before any
        has reported."""
        live = session.execute(
            text(
                "SELECT coalesce(sum(workers), 0) FROM workerpresence "
                "WHERE agent_id = :agent "
                "AND expires > extract(epoch FROM statement_timestamp())"
            ),
            dict(agent=agent_id),
        ).scalar_one()
        return int(live) or unknown

    # A batch result, once its job is locked, its lease checked and its
    # matches added: the step, the batches behind the window that take its
    # place (it stands for all parts up to the next, see _join_next), the
    # dataset's coverage and the job's counters. The names leave the row:
    # the batch is never run again.
    ACKNOWLEDGE = Prepared(
        "acknowledge",
        """
        WITH done AS (
            UPDATE jobdelivery
            SET state = 'done', lease_until = NULL, deadline = NULL,
                files = NULL, filtered = :filtered, matched = :matched,
                exceptions = CAST(:exceptions AS json), exact = :exact,
                outcome_counts = CAST(:outcome_counts AS json),
                scanned_bytes = :bytes, scan_cpu_ns = :scan_cpu_ns
            WHERE id = :step
        ), promoted AS (
            UPDATE jobdelivery SET state = 'queued', queued_at = :now
            WHERE id IN (
                SELECT id FROM jobdelivery
                WHERE dataset_id = :dataset AND state = 'waiting'
                    AND NOT :shared
                ORDER BY part LIMIT (
                    SELECT min(part) - :part FROM jobdelivery
                    WHERE dataset_id = :dataset AND part > :part
                )
            )
        ), dataset AS (
            UPDATE jobdataset SET covered = covered + :count
            WHERE id = :dataset
            RETURNING covered = expected AS drained
        ), counters AS (
            UPDATE job SET
                files_processed = files_processed + :scanned,
                files_filtered = files_filtered + :filtered,
                files_errored = files_errored + :errored,
                files_matched = files_matched + :matched,
                bytes_scanned = bytes_scanned + :bytes,
                bytes_read = bytes_read + :read_bytes,
                scan_timeouts = scan_timeouts + :timeouts,
                scan_cpu_ns = scan_cpu_ns + :scan_cpu_ns,
                scan_ns = scan_ns + :scan_ns,
                last_progress = :now
            WHERE internal_id = :job
            RETURNING files_processed + files_filtered = total_files
                AS complete,
                byte_budget > 0 AND bytes_scanned > byte_budget AS over,
                files_processed * CAST(:batch_ns AS float8)
                    / GREATEST(scan_ns, 1) AS files,
                bytes_scanned * CAST(:batch_ns AS float8)
                    / GREATEST(scan_ns, 1) AS bytes
        )
        SELECT dataset.drained, counters.complete, counters.over,
            counters.files, counters.bytes
        FROM dataset, counters
        """,
    )

    def acknowledge_batch(
        self,
        job_id: JobId,
        token: str,
        matches: Sequence[NewMatch],
        filtered: int,
        exceptions: Optional[List[Any]] = None,
        scanned_bytes: int = 0,
        fan_out: Optional[Dict[int, Tuple[List[NewMatch], int, int]]] = None,
        errored: int = 0,
        timeouts: int = 0,
        scan_cpu_ns: int = 0,
        scan_ns: int = 0,
        read_bytes: int = 0,
        outcome_counts: Optional[dict[str, dict[str, int]]] = None,
        vouched: bool | Callable[[Session], bool] = True,
        settle: Optional[Callable[[Session, JobDelivery, int], None]] = None,
        exact: bool = False,
        rest: Sequence[int] = (),
    ) -> bool:
        """Record the outcome of the batch this lease holds: its matches,
        its counts and the files that were not plainly scanned, all or
        nothing, for the lease's holder only. The token names the batch,
        and with it the files it covers.

        A batch of a shared sweep has no matches of its own. `fan_out`
        has the outcome for each member search instead (by its internal
        id): its matches, how many files got no verdict for it, and how
        many of those its own scan timed out on.

        `errored` of the scanned files got no verdict: the search goes on,
        and ends incomplete. A worker that did not scan with the search's
        plan (see reuse.vouches) is not `vouched` for: the search closes
        no range. `exact`: see JobDelivery. `settle` records the rest of
        a livehunt batch, in the same transaction. `rest`: the ids of the
        files a slow batch has not reached, which go back to the queue."""
        with self.session() as session:
            if callable(vouched):
                vouched = vouched(session)  # Before the job is locked.
            added = self._add_first(session, job_id, token, matches)
            held = self._claimed(session, job_id, token, on_time=True)
            if added is None or held is None:
                return False
            job, step, dataset, now = held
            if step.part == SELECT_PART:
                raise RuntimeError("Not a batch step")
            # A piece of a batch: that one brought up the next already.
            shared = step.start_offset is None
            if rest:
                self._share(session, held, rest)
            if not 0 <= filtered <= step.count:
                raise RuntimeError("Invalid count of filtered files")
            scanned = step.count - filtered
            if not vouched:
                self._drop_ranges(session, job)
            if fan_out is not None:
                self._fan_out(session, job, fan_out, now)
                session.flush()
            elif job.shared_sweep:
                raise RuntimeError("A sweep batch needs outcomes per member")
            slow = step.lane == lanes.LAST_LANE != lanes.PRIORITY[job.lane]
            yara_limit = app_config.mquery.yara_limit
            match_limit = app_config.mquery.match_limit
            reason = None
            if (
                yara_limit
                and not (job.shared_sweep or job.livehunt)
                and job.files_processed + scanned > yara_limit
            ):
                reason = f"Configured YARA scan limit of {yara_limit} exceeded"
            if match_limit and job.files_matched + len(matches) > match_limit:
                matches = matches[: max(match_limit - job.files_matched, 0)]
                reason = reason or (
                    f"Search stopped at its limit of {match_limit} matches"
                )
            if reason is not None:
                # The search ends at a limit, but what this batch found
                # (up to the match limit) stays found.
                self._take_back(session, job)
                self._stop_at_limit(session, job, step, matches, reason, now)
                session.commit()
                return True
            if settle is not None:
                # A standing job has no window, coverage or end to keep.
                job.files_processed += scanned
                job.files_filtered += filtered
                job.last_progress = now
                settle(session, step, now)
                session.commit()
                return True
            drained, complete, over, *pace = self.ACKNOWLEDGE(
                session,
                job=job.internal_id,
                step=step.id,
                dataset=dataset.id,
                part=step.part,
                shared=shared,
                count=step.count,
                now=now,
                filtered=filtered,
                scanned=scanned,
                matched=added,
                exceptions=json.dumps(exceptions) if exceptions else None,
                exact=exact,
                outcome_counts=json.dumps(outcome_counts)
                if outcome_counts is not None
                else None,
                bytes=scanned_bytes,
                read_bytes=read_bytes,
                errored=errored,
                timeouts=timeouts,
                scan_cpu_ns=scan_cpu_ns,
                scan_ns=scan_ns,
                batch_ns=STREAM_BATCH_NS,
            ).one()
            # A streamed select gets one more batch for each done in a
            # sweep, whose batches are big. Other batches come in groups.
            # Even a small window must reach the next refill trigger.
            interval = min(STREAM_REFILL, BATCH_WINDOW)
            if job.shared_sweep:
                refill = 1
            elif not shared and (
                step.part % interval == 0 or dataset.covered == 0
            ):
                refill = interval
                # Part zero can be both the first sample back and a
                # regular refill. Leave work to scan during the next
                # refill unless a larger window or a split did so.
                if (
                    step.part == 0
                    and dataset.covered == 0
                    and step.count <= STREAM_BATCH_FILES
                    and not rest
                ):
                    refill = min(BATCH_WINDOW, 2 * interval)
            else:
                refill = 0
            if (
                dataset.stream_next is not None
                and refill
                and not self._stream(
                    session, job, dataset, refill, step.timeout, now, pace
                )
            ):
                session.commit()
                return True
            if refill and slow:
                self._update_open_steps(session, job, lane=lanes.LAST_LANE)
            if drained or complete or over:
                # The rare end of a dataset or of the search, or a search
                # that ran past its lane's budget.
                self._finalize(session, job, dataset if drained else None)
                if over and not complete:
                    # A search that just scanned its last file is done,
                    # whatever that file cost.
                    self._demote(session, job, now)
                    if slow:
                        self._update_open_steps(
                            session, job, lane=lanes.LAST_LANE
                        )
            session.commit()
        return True

    def crowded(self, job_id: JobId, token: str, last_lane: int) -> bool:
        """For a batch on a file that takes long: put its search behind
        all others, and say whether one that waits, and is not slow
        itself, should have its worker.
        The oldest such batch of the group stays, so that they all come
        to an end. `last_lane`: as for lease."""
        with self.session() as session:
            held = self._claimed(session, job_id, token)
            if held is None:
                return False
            job, step, _, now = held
            self._put_last(session, job, step)
            waits = session.execute(
                text(
                    """
                    SELECT EXISTS (
                        SELECT 1 FROM jobdelivery t
                        JOIN job j ON j.internal_id = t.job_id
                        WHERE t.agent_id = :agent AND t.state = 'queued'
                        AND t.lane <= :lane AND t.job_id <> :job
                        AND t.queued_at < :now AND j.status = 'processing'
                        AND NOT EXISTS (  -- Of a slow one, lifted.
                            SELECT 1 FROM jobdelivery o
                            WHERE o.job_id = t.job_id AND o.lane = :last
                        )
                    ) AND EXISTS (
                        SELECT 1 FROM jobdelivery WHERE state = 'claimed'
                        AND agent_id = :agent AND lane = :last AND id < :step
                    )
                    """
                ),
                dict(
                    agent=step.agent_id,
                    job=job.internal_id,
                    step=step.id,
                    lane=min(last_lane, lanes.LAST_LANE - 1),
                    last=lanes.LAST_LANE,
                    # Not in this second: an idle worker takes it at once.
                    now=now,
                ),
            ).scalar_one()
            session.commit()
            return waits

    def _put_last(self, session: Session, job: Job, step: JobDelivery) -> None:
        """Queue the steps of a slow search behind those of all others,
        where workers kept for interactive ones leave them. Call under
        the job lock."""
        if step.lane != lanes.LAST_LANE:
            step.lane = lanes.LAST_LANE
            session.flush()
            self._update_open_steps(session, job, lane=lanes.LAST_LANE)

    def give_back(self, job_id: JobId, token: str) -> None:
        """Queue a batch again as it was (see crowded)."""
        with self.session() as session:
            held = self._claimed(session, job_id, token, on_time=True)
            if held is None:
                return
            step = held.step
            step.state, step.queued_at = QUEUED, held.now
            step.lease_until = step.deadline = None
            step.attempts -= 1  # No worker was lost.
            self._notify(session)
            session.commit()

    def _share(
        self, session: Session, held: Held, rest: Sequence[int]
    ) -> None:
        """Take the files `rest` out of a batch and queue them as new
        ones, one for each worker. Call under the job lock."""
        job, step, dataset, _ = held
        self._put_last(session, job, step)
        ids, left = step.candidate_ids or [], set(rest)
        done = [id for id in ids if id not in left]
        if not done or len(done) + len(left) != len(ids):
            raise RuntimeError("Not the files of this batch")
        last = session.exec(
            select(func.max(JobDelivery.part)).where(
                JobDelivery.dataset_id == dataset.id
            )
        ).one()
        workers = max(1, self._live_workers(session, step.agent_id))
        size = -(-len(rest) // workers)
        rows = []
        for start in range(0, len(rest), size):
            part = last + 1 + len(rows)
            some = list(rest[start : start + size])
            # Before the search's later batches, so that few are open.
            row = self._staged_row(held, "", part, 0, some)
            row |= dict(state=QUEUED, token=None, lane=step.lane)
            row |= dict(queued_at=step.queued_at)
            # Not in the order of the iterator any more.
            rows.append(row | dict(start_offset=None, end_offset=None))
        session.execute(insert(JobDelivery.__table__), rows)  # type: ignore
        step.count, step.candidate_ids = len(done), done
        step.start_offset = step.end_offset = None
        step.manifest_sha256 = manifest_digest(map(str, done))
        session.flush()
        self._notify(session)

    def _stop_at_limit(
        self,
        session: Session,
        job: Job,
        step: JobDelivery,
        matches: Sequence[NewMatch],
        reason: str,
        now: int,
    ) -> None:
        """Store a batch's matches and end its search for good at one of
        its limits, as a failed step. Call under the job lock."""
        job.files_matched += self._add_matches(
            session, job.internal_id, matches
        )
        step.state = FAILED
        step.error = reason
        step.lease_until = step.deadline = None
        self._mark_incomplete(session, job, reason, now, retryable=False)

    def _mark_incomplete(
        self,
        session: Session,
        job: Job,
        reason: str,
        now: int,
        retryable: bool = True,
        scan_error: bool = False,
    ) -> None:
        session.flush()
        job.status = JobStatus.incomplete
        job.error = reason
        job.files_errored += int(scan_error)
        if retryable and job.attempt_no < MAX_SEARCH_ATTEMPTS:
            job.retry_at = now + job.attempt_no * SEARCH_RETRY_DELAY
        else:
            job.retry_at = None
            job.finished = now
            self._post_pass(job)
        self._end_steps(session, job, CANCELLED)
        if job.shared_sweep and job.finished is not None:
            self._close_sweep(session, job, now)

    def _demote(self, session: Session, job: Job, now: int) -> None:
        """The search scanned more than its lane allows: move it to the
        next lane rather than let it finish here. Into the batch lane its
        queued steps simply follow it. Into the sweep lane its steps end
        and it waits for the next shared sweep, which scans it again from
        the start; what it found so far is a preview. Call under the job
        lock."""
        lane = lanes.NEXT_LANE.get(job.lane)
        if lane is None or job.shared_sweep:
            return
        spent = (
            f"Scanned {job.bytes_scanned} bytes, more than the "
            f"{job.lane} lane's budget of {job.byte_budget}"
        )
        estimate = job.estimate or {}
        if lane == lanes.SWEEP and (
            not estimate.get("sweepable") or self._kept_live(session, job)
        ):
            # The sweep reads every file, past the search's file limit.
            job.byte_budget = 0
            job.lane_reason = f"{spent}. It stays, as the sweep cannot take it"
            return
        logging.info(
            "Search %s: %s, moved to the %s lane", job.id, spent, lane
        )
        job.lane = lane
        job.lane_reason = spent
        if lane == lanes.SWEEP:
            # The sweep scans it from the start, without reusing.
            job.candidates_reused = 0
            self._drop_ranges(session, job)
            job.byte_budget = 0
            job.sweep_id = None
            job.last_progress = now
            self._end_steps(session, job, CANCELLED)
            return
        job.byte_budget = lanes.budget(lane, estimate.get("corpus_bytes"))
        self._update_open_steps(session, job, lane=lanes.PRIORITY[lane])

    def _members(self, session: Session, sweep: Job) -> List[Job]:
        """The running member searches of a shared sweep, locked."""
        return list(
            session.exec(
                select(Job)
                .where(Job.sweep_id == sweep.internal_id)
                .where(Job.status == JobStatus.processing)
                .order_by(col(Job.internal_id))
                .with_for_update()
            ).all()
        )

    def _reset_member(
        self, session: Session, sweep: Job, member: Job, now: int
    ) -> None:
        """A sweep (or a new attempt of one) starts: the member search
        starts over with it, with nothing kept from before."""
        session.execute(
            delete(Match)
            .where(col(Match.job_id) == member.internal_id)
            .execution_options(synchronize_session=False)
        )
        member.sweep_id = sweep.internal_id
        member.files_matched = member.files_errored = 0
        member.files_retired = sweep.files_retired
        member.sweep_timeouts = 0
        member.error = None
        member.last_progress = now

    def _fan_out(
        self,
        session: Session,
        sweep: Job,
        outcomes: Dict[int, Tuple[List[NewMatch], int, int]],
        now: int,
    ) -> None:
        """Record what a sweep batch found for each of its members. A
        member that reaches one of its limits, or timed out too often,
        ends here on its own, as it would in the other lanes."""
        if not sweep.shared_sweep:
            raise RuntimeError("Not a shared sweep")
        match_limit = app_config.mquery.match_limit
        for member in self._members(session, sweep):
            outcome = outcomes.get(member.internal_id)
            if outcome is None:
                raise RuntimeError(f"No outcome for search {member.id}")
            matches, errored, timeouts = outcome
            member.sweep_timeouts += timeouts
            reason = None
            if member.sweep_timeouts >= lanes.SWEEP_TIMEOUTS:
                reason = (
                    f"Timed out on {member.sweep_timeouts} files in the "
                    "shared sweep, so it was taken out of the sweep"
                )
            if (
                match_limit
                and member.files_matched + len(matches) > match_limit
            ):
                # Keep what fits under the limit.
                matches = matches[: max(match_limit - member.files_matched, 0)]
                reason = reason or (
                    f"Search stopped at its limit of {match_limit} matches"
                )
            # What the batch found counts even for a search that ends here.
            if matches:
                member.files_matched += self._add_matches(
                    session, member.internal_id, matches
                )
            if errored:
                member.files_errored += errored
            if matches or errored:
                member.last_progress = now
            if reason is not None:
                self._end_incomplete(member, reason, now)

    @staticmethod
    def _took(job: Job, now_ns: int) -> None:
        """Keep how long the search took, next to its prediction."""
        if job.pinned_ns is not None:
            job.wall_ns = now_ns - job.pinned_ns

    def _end_incomplete(self, job: Job, reason: str, now: int) -> None:
        """End the search for good, incomplete."""
        job.status = JobStatus.incomplete
        job.error = reason
        job.retry_at = None
        job.finished = now
        self._post_pass(job)

    @staticmethod
    def _post_pass(job: Job) -> None:
        """At the end of a pass of a search kept live, however it ended:
        the webhook POSTs of what it found and dropped."""
        session = object_session(job)
        if job.diff_gone is not None and session is not None:
            webhooks.enqueue_pass(session, job, job.diff_gone)  # type: ignore
        if job.status == JobStatus.incomplete and session is not None:
            session.info.setdefault("catch_up", set()).add(job.internal_id)

    def _close_sweep(self, session: Session, sweep: Job, now: int) -> None:
        """The sweep is over: its members are too. A member is done only
        if the sweep is and every file has a verdict for it. A member of
        a sweep that was cancelled or failed waits for the next one, the
        latter for as many sweeps as a search has attempts."""
        for member in self._members(session, sweep):
            member.total_files = sweep.total_files
            member.files_processed = sweep.files_processed
            member.files_filtered = sweep.files_filtered
            member.datasets_left = sweep.datasets_left
            member.agents_left = sweep.agents_left
            member.last_progress = now
            if sweep.status != JobStatus.done:
                failed = sweep.status != JobStatus.cancelled
                if failed and member.attempt_no >= MAX_SEARCH_ATTEMPTS:
                    self._end_incomplete(
                        member,
                        f"The shared sweep did not finish: {sweep.error}",
                        now,
                    )
                    continue
                member.attempt_no += failed
                member.sweep_id = None
            # Shared errors should already be in each member's count.
            # Use the larger count so a missing report can't mark it done.
            elif errored := max(member.files_errored, sweep.files_errored):
                member.files_errored = errored
                self._end_incomplete(
                    member,
                    f"{errored} files have no verdict from the "
                    "shared sweep (a timeout, or a file that could not be "
                    "read)",
                    now,
                )
            else:
                member.status = JobStatus.done
                member.finished = now
                self._took(member, self._scope_clock(session))
                session.info.setdefault("certify", set()).add(
                    member.internal_id
                )

    # Held while a watchdog decides on and starts a sweep, so that two
    # watchdogs never start two.
    SWEEP_LOCK = 0x6D717377  # "mqsw"

    def _start_sweep(self, now: int) -> None:
        """Start a shared sweep for the searches waiting for one, unless
        one is running (or due to be retried). It starts once the waiting
        searches would together read as much as the whole index, or the
        first of them has waited lanes.sweep_interval (see
        lanes.sweep_members)."""
        with self.engine.connect() as lock:
            if not lock.execute(
                text("SELECT pg_try_advisory_lock(:key)"),
                dict(key=self.SWEEP_LOCK),
            ).scalar():
                return
            # The lock is per session; don't sit idle in a transaction.
            lock.commit()
            try:
                self._start_sweep_locked(now)
            finally:
                lock.execute(
                    text("SELECT pg_advisory_unlock(:key)"),
                    dict(key=self.SWEEP_LOCK),
                )

    def _sweep_busy(self, session: Session) -> bool:
        """A shared sweep is running, or due to be retried."""
        return (
            session.exec(
                select(Job.internal_id)
                .where(Job.shared_sweep)
                .where(unfinished())
                .limit(1)
            ).first()
            is not None
        )

    @staticmethod
    def _waiting_for_sweep():
        """The searches waiting for a shared sweep, oldest first, each
        with the ruleset it was admitted with (if any)."""
        return (
            select(Job, YaraxRuleset)
            .outerjoin(YaraxJob, col(YaraxJob.job_id) == Job.internal_id)
            .outerjoin(
                YaraxRuleset, col(YaraxRuleset.id) == YaraxJob.ruleset_id
            )
            .where(Job.lane == lanes.SWEEP)
            .where(not_(col(Job.shared_sweep)))
            .where(Job.status == JobStatus.processing)
            .where(col(Job.sweep_id).is_(None))
            .order_by(col(Job.internal_id))
        )

    def _start_sweep_locked(self, now: int) -> None:
        with self.session() as session:
            if self._sweep_busy(session):
                return
            waiting = session.exec(self._waiting_for_sweep()).all()
            if not waiting:
                return
            members, slow = lanes.sweep_members(waiting, now)
            if not members:
                return
            member_ids = [job.id for job in members]
            plugins = sorted(
                {name for job in members for name in job.required_plugins}
            )
            if slow:
                for job in members:
                    job.lane_reason = lanes.SLOW_REASON
                session.commit()
        try:
            self.create_search_task(
                "shared sweep",
                "mquery",
                "",
                0,
                "",
                self.get_active_agents(),
                lanes.EVERY_FILE,
                plugins,
                lane=lanes.SWEEP,
                lane_reason=f"Shared sweep for {len(member_ids)} searches",
                sweep_members=member_ids,
            )
        except SearchTopologyError:
            logging.exception("Cannot start a shared sweep now")

    # The fingerprint of the files this process last timed rules on.
    sweep_sample: Optional[str] = None

    def measure_sweeps(self) -> None:
        """Time the rules of the searches waiting for a shared sweep on
        the files of lanes.sweep_samples, one ruleset at a time, and keep
        the cost with the ruleset for lanes.sweep_members. A ruleset is
        timed again once those files change. Nothing is locked meanwhile."""
        paths, config = lanes.sweep_samples(), app_config.yarax
        while paths:
            known = col(YaraxRuleset.sweep_sample)
            with self.session() as session:
                found = session.exec(
                    self._waiting_for_sweep()
                    .where(col(YaraxRuleset.id).is_not(None))
                    .where(
                        func.coalesce(known, "-") != (self.sweep_sample or "")
                    )
                    .limit(1)
                ).first()
            if found is None:
                return
            job, ruleset = found
            try:
                stored = self.stored_sources(paths)
                sample = [(p, stored.get(p, p), p in stored) for p in paths]
                fingerprint, ruleset.sweep_cost = yarax.measure_isolated(
                    job.raw_yara,
                    sample,
                    yarax.Options.from_key(ruleset.options),
                    config.compile_timeout + config.scan_timeout,
                    config.compile_memory,
                    config.max_file_size,
                )
            except Exception:
                # Untimed rules join the shared sweep: never stall on them.
                logging.exception("Cannot time the rules of %s", job.id)
                fingerprint, ruleset.sweep_cost = None, None
            if fingerprint is not None:
                self.sweep_sample = fingerprint
            ruleset.sweep_sample = self.sweep_sample or ""
            with self.session() as session:
                session.add(ruleset)
                session.commit()

    def fail_attempt(
        self,
        job_id: JobId,
        token: str,
        reason: str,
        *,
        retryable: bool = True,
        scan_error: bool = False,
    ) -> None:
        """A leased step failed, so its attempt cannot finish. Only the
        lease's holder can say so: a stray worker fails nothing."""
        with self.session() as session:
            held = self._claimed(session, job_id, token)
            if held is None:
                return
            job, step, _, now = held
            if job.livehunt:
                # A standing search never fails: the step is tried again.
                self._expire(session, job, step, now)
                session.commit()
                return
            step.state = FAILED
            step.error = reason
            step.lease_until = step.deadline = None
            session.flush()
            self._mark_incomplete(
                session, job, reason, now, retryable, scan_error
            )
            session.commit()

    def _pins(self, job: Job) -> Dict[int, List[str]]:
        """The datasets the search was pinned to, group by group. A retry
        searches the same ones: the foreign key keeps each pinned
        generation's row, and its segment files are kept as long as a
        search pins it."""
        with self.session() as session:
            pins: Dict[int, List[str]] = {}
            for binding_id, dataset_id in session.exec(
                select(JobDataset.job_agent_id, JobDataset.dataset_id)
                .join(JobAgent)
                .where(JobAgent.job_id == job.internal_id)
                .order_by(col(JobDataset.id))
            ).all():
                pins.setdefault(binding_id, []).append(dataset_id)
            for binding_id in session.exec(
                select(JobAgent.id).where(JobAgent.job_id == job.internal_id)
            ).all():
                assert binding_id is not None
                pins.setdefault(binding_id, [])
        return pins

    def _restart(
        self,
        session: Session,
        job: Job,
        now: int,
        pins: Dict[int, List[str]],
        catch_up: bool = False,
    ) -> None:
        """Begin the next attempt on the same datasets, with nothing kept
        from the previous one; or, to `catch_up` (a search kept live), with
        its matches and its floor."""
        bindings = session.exec(
            select(JobAgent).where(JobAgent.job_id == job.internal_id)
        ).all()
        if {binding.id for binding in bindings} != set(pins):
            return  # The groups changed under us. Next round.
        session.execute(
            delete(JobDelivery)
            .where(col(JobDelivery.job_id) == job.internal_id)
            .execution_options(synchronize_session=False)
        )
        session.execute(
            delete(JobDataset)
            .where(col(JobDataset.job_agent_id).in_(list(pins)))
            .execution_options(synchronize_session=False)
        )
        if not catch_up:
            job.diff_mark = job.diff_gone = job.diff_sent = None
            session.execute(
                delete(Match)
                .where(col(Match.job_id) == job.internal_id)
                .execution_options(synchronize_session=False)
            )
            job.files_matched = 0
            session.execute(
                update(JobAgent)
                .where(col(JobAgent.id).in_(list(pins)))
                .values(reuse_floor=None)
            )
        for binding in [] if not catch_up else bindings:
            # What an earlier attempt from this floor found goes: the pass
            # finds it again, or not.
            stale = (
                delete(Match)
                .where(col(Match.job_id) == job.internal_id)
                .where(
                    col(Match.catalog_file_id).in_(
                        sa_select(col(CatalogFile.id))
                        .join(
                            AgentGroup,
                            col(AgentGroup.name) == CatalogFile.agent_group,
                        )
                        .where(col(AgentGroup.id) == binding.agent_id)
                        .where(
                            col(CatalogFile.id) > (binding.reuse_floor or 0)
                        )
                    )
                )
            )
            gone = session.execute(stale.returning(col(Match.id))).all()
            job.files_matched -= len(gone)
        for binding_id, dataset_ids in pins.items():
            for dataset_id in dataset_ids:
                session.add(
                    JobDataset(job_agent_id=binding_id, dataset_id=dataset_id)
                )
        total = sum(len(ids) for ids in pins.values())
        job.attempt_no += 1
        job.status = JobStatus.processing
        job.last_progress = now
        job.retry_at = job.finished = job.error = None
        job.reuse_seq = None  # It selects anew, and may read a later miss.
        job.files_processed = job.files_filtered = 0
        job.files_errored = job.total_files = 0
        job.bytes_scanned = job.bytes_read = job.scan_timeouts = 0
        job.index_bytes = job.scan_cpu_ns = job.candidates_reused = 0
        job.scan_ns = job.lookup_ns = 0
        job.datasets_left = job.total_datasets = total
        job.agents_left = sum(bool(ids) for ids in pins.values())
        session.flush()
        if job.shared_sweep:
            for member in self._members(session, job):
                self._reset_member(session, job, member, now)
        for binding_id in sorted(pins):
            self._reserve_next_select(session, job, binding_id, now)
        self._finalize(session, job)

    def _give_up(self, job_id: JobId, now: int, reason: str) -> None:
        """End a search that waits for a retry for good."""
        with self.session() as session:
            job = self._job_for_update(session, job_id)
            if job is not None and job.status == JobStatus.incomplete:
                self._end_incomplete(job, reason, now)
                if job.shared_sweep:
                    self._close_sweep(session, job, now)
                session.commit()

    def _retry(self, job_id: JobId, now: int) -> None:
        with self.session() as session:
            job = session.exec(select(Job).where(Job.id == job_id)).one()
        if not job.livehunt and job.index_backend != indexbackend.URSADB:
            self._give_up(
                job_id,
                now,
                "The search was pinned on the removed ursadb v6 index, "
                "submit it again",
            )
            return
        pins = self._pins(job)
        with self.session() as session:
            job = self._job_for_update(session, job_id)
            if (
                job is None
                or job.status != JobStatus.incomplete
                or job.retry_at is None
                or job.retry_at > now
            ):
                return
            self._restart(
                session, job, now, pins, self._kept_live(session, job)
            )
            session.commit()

    LIFT = text(
        """
        UPDATE jobdelivery SET lane = :to WHERE state = 'queued' AND id IN (
            SELECT t.id FROM jobdelivery t
            JOIN job j ON j.internal_id = t.job_id
            WHERE t.state = 'queued' AND t.lane = :last
            AND t.queued_at <= :now AND j.shared_sweep
            UNION ALL
            SELECT min(t.id) FROM jobdelivery t
            JOIN job j ON j.internal_id = t.job_id
            WHERE t.state = 'queued' AND t.lane = :last
            AND t.queued_at <= :now AND NOT j.shared_sweep
            GROUP BY t.job_id, t.agent_id HAVING NOT EXISTS (
                SELECT 1 FROM jobdelivery o WHERE o.job_id = t.job_id
                AND o.agent_id = t.agent_id
                AND o.state IN ('queued', 'claimed') AND o.lane < :last
            )
        )
        """
    )

    def watch_searches(self, now: int) -> None:
        """Keep searches moving, whatever happened to a worker.

        A lease that ran out lost its worker (or the worker is stuck): the
        step goes back to the queue, and the worker can no longer record
        it. A step that keeps losing its worker ends the attempt. A search
        no worker has touched for queue.wait is given up for this
        attempt, and a due retry is started here, on the datasets it was
        pinned to. A search waiting for a shared sweep has lanes.
        sweep_interval more, and none while a sweep runs. A sweep that can
        start does so first, so a search that waited through another
        sweep is not given up as soon as it ends.

        A sweep step that waited lanes.LANE_AGE moves up to the batch
        lane, so steady batch work can't starve the sweep. It goes no
        higher: interactive steps always go first. Of a slow search (see
        crowded) one step of a group at a time does.
        """
        try:
            self._start_sweep(now)
        except Exception:
            logging.exception("Cannot start a shared sweep")
        with self.session() as session:
            retries = session.exec(
                select(Job.id)
                .where(
                    Job.status == JobStatus.incomplete,
                    col(Job.retry_at) <= now,
                )
                .order_by(col(Job.retry_at), col(Job.internal_id))
            ).all()
            expired = session.exec(
                select(Job.id, JobDelivery.token)
                .select_from(JobDelivery)
                .join(Job, col(Job.internal_id) == JobDelivery.job_id)
                .where(JobDelivery.state == CLAIMED)
                .where(col(JobDelivery.lease_until) <= now)
                .where(Job.status == JobStatus.processing)
            ).all()
            session.execute(
                self.LIFT,
                dict(
                    now=now - lanes.LANE_AGE,
                    last=lanes.LAST_LANE,
                    to=lanes.PRIORITY[lanes.BATCH],
                ),
            )
            session.commit()
            queue_wait = app_config.queue.wait
            interval = app_config.lanes.sweep_interval
            idle = []
            if queue_wait > 0:
                # A member of a sweep is not idle: its sweep has the steps.
                watched = [col(Job.lane) != lanes.SWEEP, col(Job.shared_sweep)]
                if not self._sweep_busy(session):
                    watched.append(
                        and_(
                            col(Job.sweep_id).is_(None),
                            col(Job.last_progress)
                            <= now - queue_wait - interval,
                        )
                    )
                idle = session.exec(
                    select(Job.id).where(
                        Job.status == JobStatus.processing,
                        not_(col(Job.livehunt)),
                        col(Job.last_progress) <= now - queue_wait,
                        or_(*watched),
                    )
                ).all()

        for job_id, token in expired:
            with self.session() as session:
                held = self._claimed(session, job_id, token)
                if held is None:
                    continue  # It was recorded, or the attempt is over.
                job, step, *_ = held
                if step.lease_until is None or step.lease_until > now:
                    continue  # Its heartbeat came in meanwhile.
                logging.warning("Lease of search step %s ran out", token)
                self._expire(session, job, step, now)
                session.commit()

        for job_id in idle:
            with self.session() as session:
                job = self._job_for_update(session, job_id)
                waits = (
                    job is not None
                    and job.lane == lanes.SWEEP
                    and not job.shared_sweep
                )
                if (
                    job is None
                    or job.status != JobStatus.processing
                    or job.last_progress is None
                    or job.last_progress > now - queue_wait - interval * waits
                    or (waits and job.sweep_id is not None)
                    or session.exec(
                        self._deliveries(job)
                        .where(JobDelivery.state == CLAIMED)
                        .limit(1)
                    ).first()
                    is not None
                ):
                    continue
                if waits:
                    self._end_incomplete(
                        job,
                        "No shared sweep took the search for "
                        f"{now - job.last_progress} s",
                        now,
                    )
                else:
                    self._mark_incomplete(
                        session,
                        job,
                        f"No worker took the search for {queue_wait} s",
                        now,
                    )
                session.commit()

        for job_id in retries:
            self._retry(job_id, now)

    def create_search_task(
        self,
        rule_name: str,
        rule_author: str,
        raw_yara: str,
        files_limit: int,
        reference: str,
        groups: Optional[Iterable[str]],
        ursadb_query: str,
        required_plugins: List[str],
        yarax_ruleset: Union[int, YaraxRuleset, None] = None,
        yarax_translator: Optional[Dict[str, Any]] = None,
        lane: Optional[str] = lanes.BATCH,
        lane_reason: Optional[str] = None,
        byte_budget: int = 0,
        estimate: Optional[Dict[str, Any]] = None,
        sweep_members: Optional[List[JobId]] = None,
        reuse_results: bool = True,
        started_ns: Optional[int] = None,
        translate_ns: Optional[int] = None,
        later: Optional[Callable[..., Any]] = None,
    ) -> JobId:
        """Pin submission-time coverage of the worker `groups`, or of all,
        and queue the first selects, in one transaction, which stores a new
        `yarax_ruleset` too.

        With `later`, which takes a call to make once the caller has
        answered, the submission can list up to ADMIT_FILES candidates or
        start a full scan. Workers get batches to scan, and a search with none is
        done when this returns (its certificate is made `later`).

        A search for the sweep lane pins nothing and queues nothing: it
        waits for a shared sweep. With `sweep_members` this creates that
        shared sweep, which pins and selects every file, and takes those
        searches in.

        A search leaves out the stored samples that a closed range of its
        plan answers (see reuse.py), unless `reuse_results` is False. Its
        own ranges close when it is done.

        Job ids double as the only handle to a job's results, so they come
        from the OS CSPRNG, not the seeded `random` module.
        """
        shared_sweep = sweep_members is not None

        with self.session() as session:
            names = None if groups is None else list(groups)
            new = isinstance(yarax_ruleset, YaraxRuleset)
            known = None if new else yarax_ruleset
            wanted = dict(ruleset=known, groups=names)
            try:
                rows = indexbackend.pinned(
                    session, lambda: START(session, **wanted)
                )
            except Exception as exc:
                raise SearchTopologyError(
                    f"Cannot pin the worker groups: {exc}"
                ) from exc
            if not rows:
                raise SearchTopologyError("No worker groups are registered")
            pinned_at = monotonic_ns()
            start, agents = rows[0], {row.name: row for row in rows}
            pinned_ns, internal_id = start.pinned_ns, start.job
            ruleset: Any = yarax_ruleset if new else start
            build, plan_hash = ruleset.engine_build_hash, None
            if build is not None:
                plan_hash = reuse.plan_hash(
                    session,
                    ruleset.compiled_sha256,
                    ruleset.imports,
                    ruleset.options,
                    rule_author,
                    files_limit=files_limit,
                    required_plugins=required_plugins,
                    plugin_config=start.plugin_config,
                )
            ledger = None
            if reuse_results and plan_hash and build:
                ledger = (
                    plan_hash,
                    build,
                    (yarax_translator or {}).get("translator_key"),
                )
            pinned = {row.name: indexbackend.scope(row) for row in rows}
            translation = (yarax_translator or {}).get("translation")
            learns = learned.names(translation) if reuse_results else None
            ir = indexbackend.narrowed(
                session,
                pinned,
                indexbackend.query_ir(
                    ursadb_query, translation, learns, pinned_ns
                ),
            )
            if lane is None:
                lane, lane_reason, byte_budget, estimate = lanes.route(
                    agents,
                    ursadb_query,
                    files_limit,
                    ursadb=lanes.UrsadbScope(
                        session,
                        pinned,
                        ir,
                        ledger,
                        pinned_ns,
                    ),
                )
                if estimate is not None and "candidate_bytes" in estimate:
                    estimate.update(
                        costestimate.predict(
                            session,
                            estimate,
                            lane,
                            lanes.rule_count(raw_yara),
                            ruleset.sweep_cost,
                            costestimate.workers(self, session, agents, lane),
                        )
                    )
            waits = lane == lanes.SWEEP and not shared_sweep
            if waits:
                pinned = {group: PinnedScope([]) for group in agents}

            job = "".join(
                secrets.choice(string.ascii_uppercase + string.digits)
                for _ in range(12)
            )
            now = pinned_ns // 10**9
            total = sum(len(scope.datasets) for scope in pinned.values())
            if not waits and not total:
                raise SearchTopologyError(
                    "The worker groups have no ursadb index"
                )
            reuse_seq = None
            found: Dict[str, indexbackend.Selected] = {}
            if (
                later
                and lane != lanes.SWEEP
                and self._narrowed(agents)
                # A worker advances the watermarks before a full scan.
                and not (learns and ir == indexbackend.ALL)
            ):
                if ledger is not None:
                    # As begin_select reads it.
                    reuse_seq = start.place
                    ledger = (*ledger, reuse_seq)
                for group, scope in pinned.items():
                    selected = indexbackend.select_small(
                        session,
                        group,
                        scope,
                        ir,
                        pinned_ns,
                        ledger,
                        ADMIT_FILES,
                    )
                    if selected is not None:
                        found[group] = selected
                if files_limit and files_limit < sum(
                    selected.expected for selected in found.values()
                ):
                    found = {}  # A worker's select ends it at the limit.
            left = {
                group
                for group, scope in pinned.items()
                if scope.datasets
                and not (group in found and not found[group].expected)
            }
            # Nothing to scan: the search is over before it is queued.
            over = total and not left
            # An object that no session knows, made in a tenth of the time.
            obj = Job.model_construct(
                id=job,
                internal_id=internal_id,
                status=JobStatus.done if over else JobStatus.processing,
                finished=now if over else None,
                wall_ns=monotonic_ns() - pinned_at if over else None,
                attempt_no=1,
                last_progress=now,
                ursadb_query=ursadb_query,
                required_plugins=required_plugins,
                rule_name=rule_name,
                rule_author=rule_author,
                raw_yara=raw_yara,
                submitted=now,
                translate_ns=translate_ns,
                admission_ns=None
                if started_ns is None
                else monotonic_ns() - started_ns - (translate_ns or 0),
                pinned_ns=pinned_ns,
                files_limit=files_limit,
                reference=reference,
                files_in_progress=0,
                files_processed=0,
                files_matched=0,
                files_errored=0,
                files_retired=0
                if waits
                else sum(a.retired for a in agents.values()),
                total_files=sum(s.expected for s in found.values()),
                candidates_reused=sum(s.reused for s in found.values()),
                index_bytes=sum(s.index_bytes for s in found.values()),
                lookup_ns=sum(s.lookup_ns for s in found.values()),
                agents_left=len(left),
                datasets_left=sum(len(pinned[g].datasets) for g in left),
                total_datasets=total,
                lane=lane,
                lane_reason=lane_reason,
                byte_budget=byte_budget,
                estimate=estimate,
                shared_sweep=shared_sweep,
                index_backend=indexbackend.URSADB,
                reuse_key=None if waits or ledger is None else plan_hash,
                # A later select reads its own, with later revocations.
                reuse_seq=reuse_seq if found else None,
                learns=learns,
            )
            # Tie the job to the exact YARA-X compile it was admitted with
            # and to the query the translator made for it, in the same commit
            # that creates it.
            admitted = YaraxJob.model_construct(
                job_id=internal_id,
                ruleset_id=known,
                plan_hash=plan_hash,
                engine_build_hash=build,
                **(yarax_translator or {}),
            )
            bindings, datasets, steps, ranges = [], [], [], []
            for group, agent in agents.items():
                scope, selected = pinned[group], found.get(group)
                bindings.append(
                    dict(
                        id=agent.binding,
                        job_id=internal_id,
                        agent_id=agent.id,
                        generation_id=scope.generation_id,
                        tail_watermark=scope.tail_watermark,
                        raw_rechecked_ns=scope.generation_id
                        and agent.raw_rechecked_ns,
                    )
                )
                ranges += self._open_range(session, internal_id, group, scope)
                for dataset in scope.datasets:
                    datasets.append(
                        dict(
                            id=agent.dataset,
                            job_agent_id=agent.binding,
                            dataset_id=dataset,
                            expected=selected.expected if selected else None,
                            stream_floor=0
                            if selected and selected.stream
                            else None,
                            covered=0,
                        )
                    )
                    timeout = app_config.queue.job_timeout
                    step = JobDelivery.model_construct(
                        agent_id=agent.id, timeout=timeout
                    )
                    found_in = JobDataset.model_construct(id=agent.dataset)
                    held = Held(obj, step, found_in, now)
                    steps += self._first_steps(
                        session, held, selected, ledger, group
                    )
            tied = yarax_ruleset is not None or yarax_translator
            queued = any(step["state"] == QUEUED for step in steps)
            added = dict(
                yaraxruleset=[_columns(yarax_ruleset)] if new else [],
                job=[_columns(obj) | {"status": obj.status.name}],
                yaraxjob=[_columns(admitted)] if tied else [],
                jobagent=bindings,
                jobdataset=datasets,
                jobdelivery=steps,
            )
            at_once(
                session,
                ADD_SEARCH.sql(
                    session, **{k: json.dumps(v) for k, v in added.items()}
                ),
                *ranges,
                *[f"NOTIFY {jobqueue.CHANNEL}"] * queued,
            )
            for group, selected in found.items():
                if selected.stream:
                    # The job is still private. Queue the same first window
                    # as open_stream, with the select already counted.
                    obj = session.get_one(Job, internal_id)
                    stream = session.get_one(JobDataset, agents[group].dataset)
                    if not self._stream(
                        session,
                        obj,
                        stream,
                        BATCH_WINDOW,
                        app_config.queue.job_timeout,
                        now,
                    ):
                        break
                if selected.matched:
                    matched = col(CatalogFile.id).in_(selected.matched)
                    self._reuse_matches(session, obj, ledger, matched)
            if sweep_members:
                obj = session.get_one(Job, internal_id)
                for member in session.exec(
                    select(Job)
                    .where(col(Job.id).in_(sweep_members))
                    .where(Job.status == JobStatus.processing)
                    .where(Job.lane == lanes.SWEEP)
                    .where(col(Job.sweep_id).is_(None))
                    .with_for_update()
                ).all():
                    self._reset_member(session, obj, member, now)
                    # Its select moves the watermarks of what they learn.
                    learn = {*(obj.learns or ()), *(member.learns or ())}
                    obj.learns = sorted(learn) or None
            session.commit()
        if over and later:
            self._ended.append(internal_id)
            later(self._certify_ended)
        return job

    @staticmethod
    def _open_range(
        session: Session, job: int, group: str, scope: PinnedScope, floor=0
    ) -> List[str]:
        """The call, for at_once, that opens the range the search closes in
        the group when it is done, if there are files. A pass above a
        `floor` gets one only if the search's range up to the floor is
        closed under the same plan, build and salt: it holds the match rows
        below (see CERTIFY). None once a canary miss revoked the ledger: it
        would not close (see CLOSE_RANGES)."""
        if not scope.tail_watermark:
            return []
        params = dict(
            job=job,
            group=group,
            generation=scope.generation_id,
            tail=scope.tail_watermark,
            floor=floor,
            salt=reuse.INDEX_SALT,
        )
        return [OPEN_RANGE.sql(session, **params)]

    @staticmethod
    def _kept_live(session: Session, job: Job) -> bool:
        return not job.livehunt and any(
            session.exec(
                select(JobAgent.start_id).where(
                    JobAgent.job_id == job.internal_id
                )
            ).all()
        )

    def keep_live(
        self, job_id: JobId, live: bool, webhook: Optional[str] = None
    ) -> None:
        """Keep a done search live, or stop. Live, it takes one more pass
        now and whenever one of its groups publishes an index generation
        (see _catch_up), and is done between passes; the new matches of
        each pass are POSTed to `webhook` (or the default) if given.
        ValueError for a search that cannot be kept live."""
        with self.session() as session:
            job = session.exec(
                select(Job).where(Job.id == job_id).with_for_update()
            ).one()
            if live and (
                job.livehunt
                or job.lane == lanes.SWEEP
                or job.index_backend != indexbackend.URSADB
            ):
                raise ValueError(
                    "Only a search of the index outside the sweep lane "
                    "can be kept live"
                )
            if live and not (
                job.status == JobStatus.done
                or job.status != JobStatus.cancelled
                and self._kept_live(session, job)
            ):
                raise ValueError("Only a done search can be kept live")
            # A pass drops the matches of retired files by catalog id.
            if live and self._unnamed_match(session, job):
                raise ValueError(
                    "A search older than catalog ids cannot be kept live, "
                    "run it again"
                )
            if webhook is not None:
                job.webhook = webhook or None
            mark = update(JobAgent).where(
                col(JobAgent.job_id) == job.internal_id
            )
            session.execute(
                mark.where(col(JobAgent.start_id).is_(None)).values(
                    start_id=func.coalesce(col(JobAgent.tail_watermark), 0) + 1
                )
                if live
                else mark.values(start_id=None)
            )
            internal_id = job.internal_id
            session.commit()
        if live:
            self._catch_up([internal_id], force=True)

    def _catch_up(
        self,
        job_ids: Iterable[int] = (),
        group: Optional[str] = None,
        force: bool = False,
    ) -> None:
        """Start the next pass of each search kept live, of `job_ids` or of
        `group`, whose group published a generation since its pin (or any,
        `force`d). A pass reruns the search over the catalog ids after
        those it covered (JobAgent.reuse_floor), through the index like any
        select, keeping its matches but those of files retired since. A
        pass that ended incomplete runs again from the same floor."""
        query = (
            select(JobAgent.job_id)
            .join(Job, col(Job.internal_id) == JobAgent.job_id)
            .join(AgentGroup, col(AgentGroup.id) == JobAgent.agent_id)
            .where(col(JobAgent.start_id).is_not(None))
            .where(~col(Job.livehunt))
            .where(
                or_(
                    col(Job.status) == JobStatus.done,
                    and_(
                        col(Job.status) == JobStatus.incomplete,
                        col(Job.retry_at).is_(None),
                    ),
                )
            )
            .where(
                AgentGroup.name == group
                if group
                else col(JobAgent.job_id).in_(list(job_ids))
            )
        )
        with self.session() as session:
            found = sorted(set(session.exec(query).all()))
        for internal_id in found:
            try:
                self._next_pass(internal_id, force)
            except Exception:
                logging.exception("could not catch up a search kept live")

    def _next_pass(self, internal_id: int, force: bool) -> None:
        with self.session() as session:
            job = session.exec(
                select(Job)
                .where(Job.internal_id == internal_id)
                .with_for_update()
            ).one()
            # After the row: a certificate holds the row and waits for the
            # catalog lock, whose holder may wait for this one.
            session.execute(
                text("SELECT pg_advisory_xact_lock_shared(:key)"),
                {"key": indexbackend.RETIRE_LOCK},
            )
            bindings = session.exec(
                select(JobAgent, AgentGroup.name)
                .join(AgentGroup)
                .where(JobAgent.job_id == internal_id)
            ).all()
            again = job.status == JobStatus.incomplete and job.retry_at is None
            if not (job.status == JobStatus.done or again) or not all(
                b.start_id for b, _ in bindings
            ):
                return
            if self._unnamed_match(session, job):
                # Kept live by a release before catalog ids (keep_live
                # refuses it now): a pass could not drop its matches of
                # retired files.
                logging.warning(
                    "Search %s is older than catalog ids, no longer live",
                    job.id,
                )
                for binding, _ in bindings:
                    binding.start_id = None
                session.commit()
                return
            scopes = {
                b.id: indexbackend.pin(session, name, retain=True)
                for b, name in bindings
            }
            floors = {
                b.id: (b.reuse_floor or 0) if again else b.start_id - 1
                for b, _ in bindings
            }
            retired = (
                delete(Match)
                .where(col(Match.job_id) == internal_id)
                .where(
                    col(Match.catalog_file_id).in_(
                        select(CatalogFile.id).where(
                            col(CatalogFile.retired_ns).is_not(None)
                        )
                    )
                )
            )
            # Matches of retired files go now, new files or not.
            gone = list(
                session.execute(
                    retired.returning(col(Match.catalog_file_id))
                ).scalars()
            )
            job.files_matched -= len(gone)
            if gone:  # Ranges not closed yet would lack these matches.
                self._drop_ranges(session, job)
            if not any(
                (scopes[b.id].tail_watermark or 0) > floors[b.id]
                and (force or scopes[b.id].generation_id != b.generation_id)
                for b, _ in bindings
            ):
                # No pass follows to report them (POSTs are at least once).
                if gone:
                    webhooks.enqueue_pass(session, job, gone, new=False)
                if job.diff_gone is not None:  # The last pass's diff.
                    job.diff_gone = [*job.diff_gone, *gone]
                session.commit()
                return
            if not again:
                job.diff_mark = session.exec(
                    select(func.max(Match.id)).where(
                        Match.job_id == internal_id
                    )
                ).one()
                job.diff_gone, job.diff_sent = [], []
            job.diff_gone = [*(job.diff_gone or []), *gone]
            pinned_ns = job.pinned_ns = self._scope_clock(session)
            job.reuse_seq = job.certificate = job.sweep_id = None
            job.files_retired = job.attempt_no = 0
            self._drop_ranges(session, job)
            for binding, name in bindings:
                scope = scopes[binding.id]
                binding.reuse_floor = floors[binding.id]
                binding.start_id = (scope.tail_watermark or 0) + 1
                binding.generation_id = scope.generation_id
                binding.tail_watermark = scope.tail_watermark
                binding.raw_rechecked_ns = session.exec(
                    select(IndexGeneration.raw_rechecked_ns).where(
                        IndexGeneration.id == scope.generation_id
                    )
                ).one_or_none()
                binding.blind = binding.canary_attempts = None
                job.files_retired += indexbackend.retired_count(
                    session, name, scope.tail_watermark or 0, pinned_ns
                )
                session.flush()
                opened = self._open_range(
                    session, internal_id, name, scope, floors[binding.id]
                )
                at_once(session, *opened)
            pins = {b.id: scopes[b.id].datasets for b, _ in bindings}
            # Its budget may move it to the batch lane, never to the sweep.
            self._restart(session, job, pinned_ns // 10**9, pins, True)
            session.commit()

    def get_job_matches(
        self,
        job_id: JobId,
        offset: int = 0,
        limit: Optional[int] = None,
        after: Optional[int] = None,
        keep: Optional[workbench.MatchFilter] = None,
    ) -> MatchesSchema:
        """Returns matches of a job, ordered by match id.

        Prefer `after` (id of the last match already seen) over `offset`:
        it is a keyset cursor, so it stays cheap on deep pages and doesn't
        skip or repeat rows when matches are still being added. `offset`
        is still honoured (on top of the stable ordering) for old clients.
        """
        row = self._job_fields(PAGE_JOB, job_id)
        job = Job.model_construct(**row)
        with self.session() as session:
            found = []
            # Let Postgres reject invalid bounds even on an empty page.
            if (
                row["first_match"] is not None
                or (after is not None and after < 0)
                or offset < 0
                or (limit is not None and limit < 0)
            ):
                last = self._settled(session, job)
                query = job_matches_query(
                    job, offset, limit, after, keep, last
                )
                found = session.execute(
                    query.add_columns(workbench.TAGS)
                ).all()
            next_cursor = None
            if limit and len(found) == limit:
                next_cursor = found[-1][0].id
            serialized = []
            for match, tags in found:
                serialized.append(
                    {
                        "id": match.id,
                        "file": display_path(match.file),
                        "meta": match.meta,
                        "matches": match.matches,
                        "job_id": match.job_id,
                        "context": match.context,
                        "catalog_file_id": match.catalog_file_id,
                        "tags": tags or [],
                    }
                )
            return MatchesSchema(
                job=JobResult(
                    **row, new_matches=self._new_matches(session, job)
                ),
                matches=serialized,
                next_cursor=next_cursor,
            )

    @staticmethod
    def _new_matches(session: Session, job: Job) -> Optional[int]:
        """The number of matches new in the last pass of a search kept
        live, or None before its first."""
        if job.diff_gone is None:
            return None
        return session.exec(
            select(func.count(col(Match.id)))
            .where(Match.job_id == job.internal_id)
            .where(col(Match.id) > (job.diff_mark or 0))
        ).one()

    def get_job_diff(
        self, job_id: JobId, limit: int = 100, after: Optional[int] = None
    ) -> Dict[str, Any]:
        """The last pass of a search kept live: its new matches (a page,
        after the match id `after`), the files whose matches went as they
        were retired, and its latest webhook POSTs. ValueError before
        its first pass."""
        with self.session() as session:
            job = self.__get_job(session, job_id)
            if job.diff_gone is None:
                raise ValueError("The search has had no pass since it ran")
            since = max(after or 0, job.diff_mark or 0)
            last = self._settled(session, job)
            query = job_matches_query(job, 0, limit, since, last=last)
            new = session.exec(query).all()
            gone = session.exec(
                select(CatalogFile.path).where(
                    col(CatalogFile.id).in_(job.diff_gone)
                )
            ).all()
            return {
                "status": job.status.value,
                "new_matches": self._new_matches(session, job),
                "new": [
                    {
                        "id": m.id,
                        "file": display_path(m.file),
                        "rules": m.matches,
                    }
                    for m in new
                ],
                "next_cursor": new[-1].id if len(new) == limit else None,
                "gone": [display_path(p) for p in gone],
                "webhooks": webhooks.deliveries(session, [job.id])[job.id],
            }

    def get_job_hashes(self, job_id: JobId) -> Sequence[str]:
        """SHA-256 values in the same order and up to the same stable
        boundary as the match list."""
        with self.session() as session:
            job = self.__get_job(session, job_id)
            query = job_matches_query(
                job, last=self._settled(session, job)
            ).with_only_columns(workbench.SHA256)
            return session.execute(query).scalars().all()

    def get_job_download_targets(self, job_id: JobId) -> List[Tuple[str, str]]:
        """Return (sha256, raw_path) pairs for every match in `job_id`."""
        with self.session() as session:
            job = self.__get_job(session, job_id)
            every = workbench.MatchFilter()
            query = select(workbench.SHA256, Match.file)
            rows = session.exec(workbench.narrowed(query, job, every, after=0))
            targets = []
            for sha256, path in rows:
                if sha256 is None:
                    # ZipFile.write would use the original path as the name.
                    raise KeyError("sha256")
                targets.append((sha256, path))
            return targets

    @staticmethod
    def _narrowed(agents: Dict[str, AgentGroup]) -> bool:
        """Does the index narrow a search for each of these groups? A
        filter that changes bytes makes a worker scan every file."""
        from .plugins import keep_bytes

        return all(keep_bytes(a.plugins_spec) for a in agents.values())

    def register_active_agent(
        self,
        group_id: str,
        plugins_spec: Dict[str, Dict[str, str]],
        active_plugins: List[str],
    ) -> None:
        """Update or create a Agent information row in the database.
        Returns the new or existing agent ID.
        """
        # Currently this is done by workers when starting. In the future,
        # this should be configured by the admin, and workers should just read
        # their configuration from the database.
        with self.session() as session:
            entry = session.exec(
                select(AgentGroup).where(AgentGroup.name == group_id)
            ).one_or_none()
            if not entry:
                entry = AgentGroup(name=group_id)  # type: ignore
            # The column dates from ursadb v6 and is still required.
            entry.ursadb_url = indexbackend.URSADB
            entry.plugins_spec = plugins_spec
            entry.active_plugins = active_plugins
            session.add(entry)
            session.commit()

    def told(self, translation: Any) -> bool:
        """Whether the values told of files make up for a query that is slow
        for want of them: few files may have one, and each of the others
        that can match, whatever the rule, holds a literal."""
        learns = learned.names(translation)
        if not learns or not learned.by_content(translation["facts"]["ir"]):
            return False
        ir = indexbackend.query_ir("", translation, learns)
        with self.session() as session:
            pins = {
                group: indexbackend.pin(session, group)
                for group in self.get_active_agents()
            }
            return indexbackend.narrowed(session, pins, ir) == ir

    def get_active_agents(self) -> Dict[str, AgentGroup]:
        with self.session() as session:
            agents = session.exec(select(AgentGroup)).all()

        return {agent.name: agent for agent in agents}

    def get_core_config(self) -> Dict[str, str]:
        """Gets a list of configuration fields for the mquery core."""
        return {
            # Autentication-related config
            "auth_enabled": "Enable and force authentication for all users ('true' or 'false')",
            "auth_default_roles": "Default roles for authenticated users, or for everyone when auth is disabled (available roles: admin, user, nobody)",
            # OpenID Authentication config
            "openid_url": "OpenID Connect base url",
            "openid_client_id": "OpenID client ID",
            "openid_secret": "Secret used for JWT token verification",
            # Query and performance config
            "query_allow_slow": "Allow users to run queries that will end up scanning the whole malware collection",
        }

    def get_config(self) -> List[ConfigSchema]:
        # { plugin_name: { field: description } }
        config_fields: Dict[str, Dict[str, str]] = defaultdict(dict)
        config_fields[MQUERY_PLUGIN_NAME] = self.get_core_config()
        # Merge all config fields
        for agent_spec in self.get_active_agents().values():
            for plugin, fields in agent_spec.plugins_spec.items():
                config_fields[plugin].update(fields)
        # Transform fields into ConfigSchema
        # { plugin_name: { field: ConfigSchema } }
        plugin_configs = {
            plugin: {
                key: ConfigSchema(
                    plugin=plugin, key=key, value="", description=description
                )
                for key, description in spec.items()
            }
            for plugin, spec in config_fields.items()
        }
        # Get configuration values for each plugin
        for plugin, spec in plugin_configs.items():
            config = self.get_plugin_config(plugin)
            for key, value in config.items():
                if key in plugin_configs[plugin]:
                    plugin_configs[plugin][key].value = value
        # Flatten to the target form
        return [
            plugin_configs[plugin][key]
            for plugin in sorted(plugin_configs.keys())
            for key in sorted(plugin_configs[plugin].keys())
        ]

    def get_plugin_config(self, plugin_name: str) -> Dict[str, str]:
        with self.session() as session:
            entries = session.exec(
                select(ConfigEntry).where(ConfigEntry.plugin == plugin_name)
            ).all()
            return {e.key: e.value for e in entries}

    def get_mquery_config_key(self, key: str) -> Optional[str]:
        row = CONFIG_VALUE.read(
            self.engine, plugin=MQUERY_PLUGIN_NAME, key=key
        )
        return None if row is None else row["value"]

    def set_config_key(self, plugin_name: str, key: str, value: str) -> None:
        if plugin_name == MQUERY_PLUGIN_NAME:
            UserModelConfig.validate_value(key, value)
        with self.session() as session:
            entry = session.exec(
                select(ConfigEntry).where(
                    ConfigEntry.plugin == plugin_name,
                    ConfigEntry.key == key,
                )
            ).one_or_none()
            if not entry:
                entry = ConfigEntry(plugin=plugin_name, key=key)  # type: ignore
            entry.value = value
            session.add(entry)
            session.commit()

    def ping(self) -> None:
        with self.engine.connect() as connection:
            connection.execute(text("SELECT 1"))

    def alembic_upgrade(self) -> None:
        # Only a server start migrates: no other command waits for this.
        from alembic import command
        from alembic.config import Config

        config_file = Path(__file__).parent / "alembic.ini"
        alembic_cfg = Config(str(config_file))
        # alembic.ini's logging setup is for the command line; here it
        # would silence the server's own loggers.
        alembic_cfg.attributes["configure_logger"] = False
        command.upgrade(alembic_cfg, "head")

    def save_file_record(
        self,
        path: str,
        stamp: str,
        sha256: str,
        build: str,
        size: int,
        record: bytes,
    ) -> None:
        with self.session() as session:
            session.execute(
                pg_insert(YaraxFileRecord.__table__)  # type: ignore
                .values(sha256=sha256, build=build, size=size, record=record)
                .on_conflict_do_nothing()
            )
            session.execute(
                pg_insert(YaraxFilePath.__table__)  # type: ignore
                .values(path=path, sha256=sha256, stamp=stamp)
                .on_conflict_do_update(
                    index_elements=["path"],
                    set_={"sha256": sha256, "stamp": stamp},
                )
            )
            session.commit()

    def file_records(self, paths: List[str], build: str) -> Dict[str, Row]:
        """File records from one YARA-X build, keyed by path. Paths that
        are not valid UTF-8 cannot be stored, so they have no record."""
        paths = [p for p in paths if p.isascii() or encodable(p)]
        with self.session() as session:
            rows = session.execute(
                sa_select(  # type: ignore
                    YaraxFilePath.path,
                    YaraxFilePath.stamp,
                    YaraxFileRecord.sha256,
                    YaraxFileRecord.size,
                    YaraxFileRecord.record,
                )
                .join(
                    YaraxFileRecord,
                    YaraxFileRecord.sha256 == YaraxFilePath.sha256,  # type: ignore
                )
                .where(col(YaraxFilePath.path).in_(paths))
                .where(YaraxFileRecord.build == build)
            )
            return {row.path: row for row in rows}

    def generation_files(self) -> Dict[str, int]:
        """The files in the current ursadb generation of each worker group
        that has one, by "group:gen:N"."""
        with self.session() as session:
            rows = session.execute(
                text(
                    "SELECT agent_group, generation, file_count"
                    " FROM indexgeneration WHERE current"
                )
            ).all()
        return {f"{group}:gen:{gen}": int(files) for group, gen, files in rows}

    def register_catalog_files(
        self,
        agent_group: str,
        paths: List[str],
        sources: Optional[Dict[str, str]] = None,
        *,
        stats: Optional[Dict[str, os.stat_result]] = None,
        skip_unchanged: bool = False,
    ) -> List[int]:
        """Add paths to the group's ursadb catalog; `sources`
        maps the paths that are stored samples to the paths they were
        added from, `stats` raw files to their stat if it is known.
        Gives their catalog ids, which commit in the order
        they are handed out. With `skip_unchanged`, leave out raw files
        whose latest registration has the same file stamp. A raw path
        registered again supersedes its older rows in the same commit."""
        sources, stats = sources or {}, stats or {}
        rows: List[Dict[str, Any]] = []
        for path in paths:
            source = sources.get(path)
            size, stamp = None, None
            if source is not None:
                size = samples.scan_size(path, stored=True)
            else:
                try:
                    info = stats.get(path) or os.stat(fs_path(path))
                except OSError:
                    pass  # Still register the path so the scan reports a failure.
                else:
                    size, stamp = info.st_size, filerecord.stamp(info)
            # Plain dicts: a model object costs more than its insert.
            rows.append(
                {
                    "agent_group": agent_group,
                    "path": path,
                    "source": source,
                    "size": size,
                    "raw_stamp": stamp,
                }
            )
        if not rows:
            return []
        with self.session() as session:
            self._synchronous(session)
            session.execute(
                text("SELECT pg_advisory_xact_lock(:key)"),
                {"key": indexbackend.CATALOG_LOCK},
            )
            raw_paths = [row["path"] for row in rows if row["source"] is None]
            latest: Dict[str, Optional[str]] = {}
            live: List[Tuple[int, str]] = []
            if raw_paths:
                for id, path, stamp, retired_ns in session.exec(
                    select(
                        CatalogFile.id,
                        CatalogFile.path,
                        CatalogFile.raw_stamp,
                        CatalogFile.retired_ns,
                    )
                    .where(
                        CatalogFile.agent_group == agent_group,
                        col(CatalogFile.source).is_(None),
                        col(CatalogFile.path) == any_path(raw_paths),
                    )
                    .order_by(col(CatalogFile.id))
                ):
                    latest[path] = stamp if retired_ns is None else None
                    if retired_ns is None and id is not None:
                        live.append((id, path))
            if skip_unchanged:
                rows = [
                    row
                    for row in rows
                    if row["raw_stamp"] is None
                    or row["raw_stamp"] != latest.get(row["path"])
                ]
            if not rows:
                return []
            added = time_ns()
            params = {
                "group": agent_group,
                "added": added,
                "paths": path_array(row["path"] for row in rows),
                "sources": path_array(row["source"] for row in rows),
                # Lists of plain numbers and of digits and colons.
                "sizes": _array(row["size"] for row in rows),
                "stamps": _array(row["raw_stamp"] for row in rows),
            }
            ids = sorted(session.connection().scalars(_ADD_FILES, params))
            indexbackend.keep_count(session, agent_group, max(ids))
            raw = {
                id: row["path"]
                for id, row in zip(ids, rows, strict=True)
                if row["source"] is None
            }
            self._supersede(session, live, raw)
            self._notify(session)
            session.commit()
        return ids

    @staticmethod
    def _supersede(
        session: Session, live: List[Tuple[int, str]], new: Dict[int, str]
    ) -> None:
        """Retire the older ones of the `live` rows and of the raw catalog
        rows `new` (ids and paths, found and added under the catalog lock),
        marked as superseded so they never count as retirements. Under
        the retire lock, with the time read inside it, as a retirement:
        a search pinned before this commit keeps the older row and can't
        see the new one, a search pinned after it has the new row only."""
        newest = {path: id for id, path in sorted(new.items())}
        older = [
            {"old": id, "newer": newest[path]}
            for id, path in [*live, *new.items()]
            if id < newest.get(path, 0)
        ]
        if not older:
            return  # Spare plain adds from waiting on searches being pinned.
        session.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": indexbackend.RETIRE_LOCK},
        )
        session.connection().execute(
            update(CatalogFile)
            .where(
                col(CatalogFile.id) == bindparam("old"),
                col(CatalogFile.retired_ns).is_(None),
            )
            .values(
                retired_ns=Database._scope_clock(session),
                superseded_by=bindparam("newer"),
            ),
            older,
        )

    def retire_catalog_files(self, paths: List[str]) -> int:
        """Retire every registration of a catalog or original sample path."""
        with self.session() as session:
            self._synchronous(session)
            session.execute(
                text("SELECT pg_advisory_xact_lock(:key)"),
                {"key": indexbackend.RETIRE_LOCK},
            )
            rows = session.execute(
                update(CatalogFile)
                .where(col(CatalogFile.retired_ns).is_(None))
                .where(
                    or_(
                        col(CatalogFile.path).in_(paths),
                        col(CatalogFile.source).in_(paths),
                    )
                )
                .values(retired_ns=self._scope_clock(session))
            )
            session.commit()
            return rows.rowcount

    def stored_sources(
        self,
        paths: List[str],
        agent_group: Optional[str] = None,
        *,
        active_only: bool = False,
    ) -> Dict[str, str]:
        """The paths, of `paths`, that are stored samples in the catalog
        (of `agent_group`, or any), with the paths they were added from."""
        query = select(CatalogFile.path, CatalogFile.source).where(
            col(CatalogFile.source).is_not(None),
            col(CatalogFile.path) == any_path(paths),
        )
        if agent_group is not None:
            query = query.where(CatalogFile.agent_group == agent_group)
        if active_only:
            query = query.where(col(CatalogFile.retired_ns).is_(None))
        with self.session() as session:
            return {p: s for p, s in session.exec(query) if s is not None}

    def sources_and_stamps(
        self,
        paths: List[str],
        agent_group: str,
        tail_watermark: Optional[int] = None,
        ids: Optional[List[int]] = None,
    ) -> Known:
        """What a scan of `paths` needs of the group's catalog: the stored
        samples with the paths they were added from (as stored_sources),
        each raw file's latest registered stamp up to `tail_watermark`,
        when it has one, and which files are large. The `ids` of the
        paths, when known, find them faster."""
        with self.session() as session:
            return sources_and_stamps(
                session.execute(
                    sa_select(
                        col(CatalogFile.id),
                        col(CatalogFile.path),
                        col(CatalogFile.source),
                        col(CatalogFile.raw_stamp),
                        col(CatalogFile.size),
                    )
                    .where(col(CatalogFile.agent_group) == agent_group)
                    .where(
                        col(CatalogFile.path).in_(paths)
                        if ids is None
                        else col(CatalogFile.id) == any_id(ids)
                    )
                    .order_by(col(CatalogFile.id))
                ),
                tail_watermark,
            )

    def digests(self, paths: List[str]) -> Dict[str, Tuple[str, str]]:
        """The stamps and hashes save_digests kept of `paths`."""
        with self.session() as session:
            rows = HASHED(session, paths=[p for p in paths if encodable(p)])
            return {path: (stamp, sha256) for path, stamp, sha256 in rows}

    def save_digests(self, digests: Dict[str, Tuple[str, str]]) -> None:
        """Remember the stamp and sha256 of files read as a whole, so that
        the next search they match need not hash them again."""
        rows = [
            dict(path=path, stamp=stamp, sha256=sha256)
            for path, (stamp, sha256) in sorted(digests.items())
            if encodable(path)
        ]
        if not rows:
            return
        with self.session() as session:
            self._synchronous(session, on=False)
            new = pg_insert(YaraxFilePath.__table__)  # type: ignore
            session.execute(
                new.on_conflict_do_update(
                    index_elements=["path"],
                    set_=dict(
                        stamp=new.excluded.stamp, sha256=new.excluded.sha256
                    ),
                ),
                rows,
            )
            session.commit()

    def save_told(
        self, claim: Claim, told: Dict[str, Dict[str, Optional[str]]]
    ) -> None:
        """Keep what the scan of a batch told of its files, by name (see
        lib/learned.py)."""
        ids, files = claim.ids, claim.files or []
        # A raw file can have the path of a stored sample, but not its value.
        if not (told and ids and len(set(files)) == len(files)):
            return
        rows = {
            id: told[name]
            for id, name in zip(ids, files, strict=True)
            if name in told
        }
        with self.session() as session:
            self._synchronous(session, on=False)
            learned.save(session, rows)
            session.commit()

    @staticmethod
    def catalog_mismatch(
        session: Session,
        agent_group: str,
        watermark: int,
        ids: Any,
        after: int = 0,
    ) -> Optional[int]:
        """The first id where sorted `ids` and the group's catalog ids
        above `after` up to `watermark` differ, or None when they are
        equal. Streams the catalog in id order."""
        rows = session.connection().execute(
            text(
                "SELECT id FROM catalogfile"
                " WHERE agent_group = :group"
                " AND id > :after AND id <= :watermark"
                " ORDER BY id"
            ).execution_options(
                stream_results=True, max_row_buffer=indexbackend.ID_CHUNK
            ),
            {"group": agent_group, "after": after, "watermark": watermark},
        )
        try:
            return _first_difference(ids, (row[0] for row in rows))
        finally:
            rows.close()

    def publish_generation(
        self,
        agent_group: str,
        watermark: int,
        base_segments: Sequence[str | Path | SegmentSpec],
        delta_segments: Sequence[str | Path | SegmentSpec] = (),
        expected: Optional[int] = None,
        *,
        not_indexed: Sequence[int] = (),
        built_segment: Optional[Path] = None,
    ) -> IndexGeneration:
        """Make the given segments the group's current generation. Each
        segment is verified here, except for the indexer's fresh
        `built_segment`, which waits for the idle scrub; searches then only
        check its digest and the pages they read.
        The segments and `not_indexed` must cover the group's catalog ids
        up to `watermark` exactly once. Refuses a watermark that goes back or
        past the catalog, since a later catalog id could then fall below
        it. With `expected` (a generation id, or 0 for none), refuses
        unless that generation is still current, and trusts a segment given
        as the same SegmentSpec as in its manifest without verifying it.

        Without `expected` (an import or a recovery), every id is checked
        against the catalog. With it, the expected generation was checked
        when it was published, so only the change is: the new segments
        must hold exactly the ids of the expected generation's segments
        they replace (a compaction) and, with the new `not_indexed` ids,
        cover the catalog ids appended above its watermark. That keeps the
        work under the catalog lock in proportion to the batch. To check a
        whole generation again, publish its segments without `expected`."""
        trusted: Dict[SegmentSpec, int] = {}
        prior: Optional[IndexGeneration] = None
        if expected:
            with self.session() as session:
                prior = session.get(IndexGeneration, expected)
                if prior is not None:
                    specs = indexbackend.parse_manifest(prior.manifest)
                    trusted = {s: 0 for s in specs if s.size is not None}
        manifest: Dict[str, Any] = {"version": indexbackend.MANIFEST_VERSION}
        segments, fresh, held = [], [], 0
        for field, items in (
            ("base_segments", base_segments),
            ("delta_segments", delta_segments),
        ):
            manifest[field] = []
            for item in items:
                if isinstance(item, SegmentSpec) and item in trusted:
                    trusted[item] += 1
                    spec = item
                    segment = indexbackend.open_segment(item)
                else:
                    path = item.path if isinstance(item, SegmentSpec) else item
                    _make_read_only(path)
                    spec, segment = indexbackend.verify_segment(
                        path, built=path == built_segment
                    )
                    fresh.append(segment)
                manifest[field].append(spec._asdict())
                segments.append(segment)
                held += segment.file_count
        # The ids before the expected generation's watermark that the new
        # segments must hold: those of the segments they replace.
        replaced: Optional[List[int]] = None
        if prior is not None and all(n <= 1 for n in trusted.values()):
            gone = [
                spec
                for spec in indexbackend.parse_manifest(prior.manifest)
                if not trusted.get(spec)
            ]
            opened = [indexbackend.open_segment(spec) for spec in gone]
            replaced, complete = indexbackend.call_ursadb(
                "select", lambda m: m.select(opened, '"all"')
            )
            if not complete:
                raise indexbackend.BackendError(
                    f"Cannot read the segments replaced in {agent_group}"
                )
        # Segments are immutable, so select ids before taking the global
        # catalog lock to avoid stalling catalog inserts.
        checked = segments if replaced is None else fresh
        ids, complete = indexbackend.call_ursadb(
            "select", lambda m: m.select(checked, '"all"')
        )
        repeated = sum(s.file_count for s in checked) - len(ids)
        if not complete or repeated:
            raise indexbackend.BackendError(
                f"The segments hold {held} files, {held - repeated} distinct"
            )
        after = 0
        if replaced is not None and prior is not None:
            after = prior.watermark
            split = bisect_right(ids, after)
            first = _first_difference(ids[:split], replaced)
            if first is not None:
                raise indexbackend.BackendError(
                    f"The segments hold {held} files, differing from"
                    f" the segments they replace at id {first}"
                )
            ids = ids[split:]
        with self.session() as session:
            self._synchronous(session)
            session.execute(
                text("SELECT pg_advisory_xact_lock(:key)"),
                {"key": indexbackend.CATALOG_LOCK},
            )
            current = session.exec(
                select(IndexGeneration)
                .where(IndexGeneration.agent_group == agent_group)
                .where(IndexGeneration.current)
            ).one_or_none()
            if expected is not None and expected != (
                current.id if current is not None else 0
            ):
                raise indexbackend.BackendError(
                    f"The current generation of {agent_group} changed"
                )
            last, top = session.execute(
                text(
                    "SELECT (SELECT max(generation) FROM indexgeneration"
                    " WHERE agent_group = :group),"
                    " coalesce(max(id), 0)"
                    " FROM catalogfile WHERE agent_group = :group"
                ),
                {"group": agent_group},
            ).one()
            if current is not None and watermark < current.watermark:
                raise indexbackend.BackendError(
                    f"Watermark {watermark} goes back from {current.watermark}"
                )
            if watermark > top:
                raise indexbackend.BackendError(
                    f"Watermark {watermark} is past the last catalog id {top}"
                )
            covered = sorted([*ids, *not_indexed]) if not_indexed else ids
            first = self.catalog_mismatch(
                session, agent_group, watermark, covered, after
            )
            if first is not None:
                raise indexbackend.BackendError(
                    f"The segments hold {held} files, differing from"
                    f" the group's catalog up to watermark {watermark}"
                    f" at id {first}"
                )
            if current is not None:
                current.current = False
                session.flush()
            gen = IndexGeneration(
                agent_group=agent_group,
                generation=(last or 0) + 1,
                watermark=watermark,
                manifest=manifest,
                file_count=held,
                not_indexed=[
                    *(
                        prior.not_indexed
                        if replaced is not None and prior is not None
                        else []
                    ),
                    *sorted(not_indexed),
                ],
                previous=current.generation if current is not None else None,
                published_ns=time_ns(),
                current=True,
                recheck_cursor=current.recheck_cursor if current else 0,
                raw_rechecked_ns=current.raw_rechecked_ns if current else None,
            )
            session.add(gen)
            session.commit()
            session.refresh(gen)
        self._catch_up(group=agent_group)
        return gen
