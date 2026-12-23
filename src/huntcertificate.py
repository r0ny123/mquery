"""Finish and replay the coverage record of a catalog-backed search."""

from collections import Counter, defaultdict
from hashlib import sha256
from itertools import groupby
import json
import logging
from struct import Struct
from typing import Any, Iterable, NamedTuple

from sqlalchemy import text, update
from sqlmodel import Session, col, select

from .config import app_config
from .lib import indexbackend, yarax
from .reuse import INDEX_SALT
from .models.job import Job, JobStatus
from .models.jobagent import JobAgent
from .models.yarax import YaraxJob, YaraxRuleset


# Files of a shared sweep's batch that a member's own select leaves out,
# in the member's outcome counts.
INDEX_EXCLUDED = "index_excluded"
# Candidate ids the database packs into one value for their digest.
DIGEST_IDS = 1 << 16


def _json_hash(value: Any) -> str:
    return sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def candidate_digest(ids: Iterable[int]) -> str:
    """SHA-256 of distinct, ascending catalog IDs as big-endian uint64s."""
    digest = sha256()
    pack = Struct(">Q").pack
    for file_id, _ in groupby(ids):
        digest.update(pack(file_id))
    return digest.hexdigest()


_SCOPE = """
WITH pins AS (
    SELECT b.id, b.agent_id, a.name, b.tail_watermark, b.reuse_floor,
           b.raw_rechecked_ns, b.generation_id, g.watermark, g.manifest,
           g.not_indexed, b.blind,
           (SELECT min(d.stream_floor) FROM jobdataset d
            WHERE d.job_agent_id = b.id) AS stream_floor
    FROM jobagent b JOIN agentgroup a ON a.id = b.agent_id
    LEFT JOIN indexgeneration g ON g.id = b.generation_id
    WHERE b.job_id = :work AND b.tail_watermark IS NOT NULL
), ledger AS (
    SELECT j.reuse_key AS plan_hash, y.engine_build_hash, y.translator_key,
           coalesce(j.reuse_seq, 0) AS reuse_seq
    FROM job j JOIN yaraxjob y ON y.job_id = j.internal_id
    WHERE j.internal_id = :work
), omitted AS (
    SELECT p.id AS pin_id, n.id
    FROM pins p CROSS JOIN LATERAL unnest(p.not_indexed) AS n(id)
), scope AS (
    SELECT c.id, c.n, p.agent_id, c.source IS NULL AS raw,
           coalesce(c.retired_ns <= :pin, c.retired_ns IS NOT NULL) AS retired,
           c.id <= coalesce(p.reuse_floor, 0) OR
           NOT coalesce(p.blind, false) AND EXISTS (
               SELECT 1 FROM huntrange r
               JOIN ledger l USING (plan_hash, engine_build_hash)
               WHERE r.closed AND r.closed_seq <= l.reuse_seq
                 AND r.translator_key IS NOT DISTINCT FROM l.translator_key
                 AND r.index_salt = :salt AND r.agent_group = c.agent_group
                 AND c.id <= r.last_id AND c.source IS NOT NULL
                 AND NOT coalesce(c.retired_ns <= r.pinned_ns, false)
                 AND NOT EXISTS (
                     SELECT 1 FROM huntrevocation v
                     WHERE v.plan_hash = r.plan_hash
                       AND v.engine_build_hash = r.engine_build_hash
                       AND v.translator_key
                           IS NOT DISTINCT FROM r.translator_key
                       AND v.index_salt = r.index_salt
                       AND v.agent_group = r.agent_group
                       AND v.seq <= l.reuse_seq
                 )
           ) AS inherited,
           c.id > coalesce(p.watermark, 0) OR o.id IS NOT NULL AS unindexed,
           c.id > coalesce(p.watermark, 0) OR o.id IS NOT NULL
               OR p.stream_floor IS NOT NULL AS mandatory
    FROM pins p JOIN ({rows}) AS c
      ON c.agent_group = p.name AND c.id <= p.tail_watermark
    LEFT JOIN omitted o ON o.pin_id = p.id AND o.id = c.id AND NOT c.plain
)
"""
# The catalog rows of a scope, one by one.
EACH = """
    SELECT id, agent_group, source, retired_ns, 1 AS n, false AS plain
    FROM catalogfile
"""
# The same rows, counted. A row is judged by its id, by whether it is a
# stored sample, by when it was retired and by whether the index left it
# out. The few retired since the pin or left out stand for themselves
# (`odd`). Of those retired before it (`gone`) only their number matters.
# The rest are judged alike between two of the ids a judgement compares
# with, so the last id of each such stretch stands for all of it.
ALIKE = f"""
    WITH cuts AS (
        SELECT p.id AS pin_id, p.name, p.tail_watermark, p.not_indexed,
               (SELECT array_agg(DISTINCT least(x.id, p.tail_watermark)
                                 ORDER BY least(x.id, p.tail_watermark))
                FROM (
                    SELECT unnest(ARRAY[p.tail_watermark, p.watermark,
                                        p.reuse_floor])
                    UNION SELECT r.last_id FROM huntrange r
                    JOIN ledger l USING (plan_hash, engine_build_hash)
                    WHERE r.closed AND r.agent_group = p.name
                ) AS x(id) WHERE x.id > 0) AS ids
        FROM pins p
    ), since AS MATERIALIZED (  -- Read from the index alone.
        SELECT u.pin_id, c.id FROM cuts u JOIN catalogfile c
          ON c.agent_group = u.name AND c.id <= u.tail_watermark
        WHERE c.retired_ns IS NOT NULL AND c.retired_ns > :pin
    ), odd AS (
        SELECT u.pin_id, c.id, c.agent_group, c.source, c.retired_ns,
               width_bucket(c.id - 1, u.ids) + 1 AS part
        FROM (
            SELECT * FROM since
            UNION
            SELECT u.pin_id, o.id
            FROM cuts u CROSS JOIN LATERAL unnest(u.not_indexed) AS o(id)
        ) AS o JOIN cuts u USING (pin_id)
        JOIN catalogfile c
          ON c.id = o.id AND c.agent_group = u.name
         AND c.id <= u.tail_watermark
        WHERE NOT coalesce(c.retired_ns <= :pin, c.retired_ns IS NOT NULL)
    ), gone AS (
        SELECT pin_id, part, sum(file) AS files, sum(stored) AS stored
        FROM (
            SELECT u.pin_id, width_bucket(c.id - 1, u.ids) + 1 AS part,
                   1 AS file, 0 AS stored
            FROM cuts u JOIN catalogfile c
              ON c.agent_group = u.name AND c.id <= u.tail_watermark
            WHERE c.retired_ns IS NOT NULL
              AND coalesce(c.retired_ns <= :pin, true)
            UNION ALL
            SELECT u.pin_id, width_bucket(c.id - 1, u.ids) + 1, 0, 1
            FROM cuts u JOIN catalogfile c
              ON c.agent_group = u.name AND c.id <= u.tail_watermark
            WHERE c.retired_ns IS NOT NULL AND c.source IS NOT NULL
              AND coalesce(c.retired_ns <= :pin, true)
        ) AS one GROUP BY pin_id, part
    ), apart AS (
        SELECT pin_id, part, sum(files) AS files, sum(stored) AS stored
        FROM (
            SELECT * FROM gone
            UNION ALL
            SELECT pin_id, part, count(*), count(source)
            FROM odd GROUP BY pin_id, part
        ) AS two GROUP BY pin_id, part
    ), stretches AS (
        SELECT u.pin_id, u.name, m.part, m.id,
               t.files - lag(t.files, 1, 0::bigint) OVER w AS files,
               t.stored - lag(t.stored, 1, 0::bigint) OVER w AS stored
        FROM cuts u
        CROSS JOIN LATERAL unnest(u.ids) WITH ORDINALITY AS m(id, part)
        CROSS JOIN LATERAL ({indexbackend.ROWS_UP_TO.format(group="u.name", last="m.id")}) AS t
        WINDOW w AS (PARTITION BY u.pin_id ORDER BY m.part)
    )
    SELECT id, agent_group, source, retired_ns, 1 AS n, false AS plain
    FROM odd
    UNION ALL
    SELECT s.id, s.name, k.source, k.retired_ns, k.n, true
    FROM stretches s LEFT JOIN gone g USING (pin_id, part)
    LEFT JOIN apart a USING (pin_id, part)
    CROSS JOIN LATERAL (VALUES
        (NULL::bytea, 0, g.files),
        ('', NULL, s.stored - coalesce(a.stored, 0)),
        (NULL, NULL, s.files - s.stored - coalesce(a.files - a.stored, 0))
    ) AS k(source, retired_ns, n)
"""
SCOPE = _SCOPE.format(rows=EACH)
COUNTED_SCOPE = _SCOPE.format(rows=ALIKE)


class ScopeEvidence(NamedTuple):
    fields: dict[str, Any]
    counts: dict[str, Counter[str]]
    covered_batches: Counter[str]
    batches: int
    exact_candidates: bool
    inherited: int
    excluded: int
    unindexed: int = 0


def catalog_evidence(
    session: Session, work: Job, scope: str = COUNTED_SCOPE
) -> tuple[dict[str, Any], int, int, int]:
    """The catalog side of the certificate, read as of the scope pin:
    its fields, the inherited, the required and the active unindexed
    file counts."""
    params = dict(work=work.internal_id, pin=work.pinned_ns, salt=INDEX_SALT)
    connection = session.connection()
    pins = connection.execute(
        text(
            SCOPE
            + "SELECT name, manifest, not_indexed, raw_rechecked_ns FROM pins"
        ),
        params,
    ).all()
    catalog, raw, retired, inherited, required, unindexed = connection.execute(
        text(
            scope
            + """
            SELECT coalesce(sum(n) FILTER (WHERE NOT retired), 0)::bigint,
                   coalesce(sum(n) FILTER (WHERE NOT retired AND raw),
                            0)::bigint,
                   coalesce(sum(n) FILTER (WHERE retired), 0)::bigint,
                   coalesce(sum(n) FILTER (WHERE NOT retired AND inherited),
                            0)::bigint,
                   coalesce(sum(n) FILTER (WHERE NOT retired AND mandatory
                                           AND NOT inherited), 0)::bigint,
                   coalesce(sum(n) FILTER (WHERE NOT retired AND unindexed
                                           AND NOT inherited), 0)::bigint
            FROM scope
            """
        ),
        params,
    ).one()
    omitted_ids = sorted(
        id for _, _, omitted, _ in pins for id in omitted or []
    )
    fields = dict(
        pinned_ns=work.pinned_ns,
        manifest_hash=_json_hash(
            {name: manifest for name, manifest, _, _ in pins}
        ),
        catalog_files=catalog,
        raw_rows=raw,
        raw_rechecked_ns={name: checked for name, _, _, checked in pins},
        retired_rows=retired,
        not_indexed_count=len(omitted_ids),
        not_indexed_sha256=candidate_digest(omitted_ids),
    )
    return fields, inherited, required, unindexed


def scope_evidence(session: Session, work: Job) -> ScopeEvidence:
    """Check the actual queued IDs against the catalog as of the scope pin."""
    params = dict(work=work.internal_id, pin=work.pinned_ns, salt=INDEX_SALT)
    connection = session.connection()
    fields, inherited, required, unindexed = catalog_evidence(session, work)
    catalog = fields["catalog_files"]
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    covered_batches: Counter[str] = Counter()
    batches = 0
    with connection.execute(
        text(
            "SELECT count, cardinality(candidate_ids), outcome_counts "
            "FROM jobdelivery WHERE job_id = :work AND part >= 0 AND state = 'done'"
        ).execution_options(yield_per=1024),
        params,
    ) as rows:
        for count, id_count, outcomes in rows:
            batches += 1
            for member, tally in (outcomes or {}).items():
                counts[member].update(tally)
                if count == id_count == sum(tally.values()):
                    covered_batches[member] += 1

    # The bytes of candidate_digest, some at a time.
    selected = valid = required_seen = inherited_seen = 0
    digest = sha256()
    with connection.execute(
        text(
            SCOPE
            + """
            , chosen AS (
                SELECT DISTINCT ON (n.id) n.id, s.id IS NOT NULL AS valid,
                       s.mandatory AND NOT s.inherited AS required, s.inherited
                FROM jobdelivery d
                CROSS JOIN LATERAL unnest(d.candidate_ids) AS n(id)
                LEFT JOIN scope s ON s.id = n.id AND s.agent_id = d.agent_id
                                  AND NOT s.retired
                WHERE d.job_id = :work AND d.part >= 0 AND d.state = 'done'
                  AND n.id IS NOT NULL
                ORDER BY n.id
            )
            SELECT count(*), count(*) FILTER (WHERE valid),
                   count(*) FILTER (WHERE required),
                   count(*) FILTER (WHERE inherited),
                   string_agg(int8send(id), '' ORDER BY id)
            FROM (SELECT *, (row_number() OVER (ORDER BY id) - 1) / :packed
                      AS part FROM chosen) AS parts
            GROUP BY part ORDER BY part
            """
        ).execution_options(yield_per=1),
        dict(params, packed=DIGEST_IDS),
    ) as rows:
        for count, in_scope, required_ids, reused, ids in rows:
            selected += count
            valid += in_scope
            required_seen += required_ids
            inherited_seen += reused
            digest.update(ids)
    # An id counts once even if two batches hold it.
    inherited -= inherited_seen
    return ScopeEvidence(
        dict(
            fields,
            candidate_count=selected,
            candidate_digest=digest.hexdigest(),
        ),
        counts,
        covered_batches,
        batches,
        bool(fields["raw_rechecked_ns"])
        and selected == valid == work.total_files
        and required_seen == required,
        inherited,
        catalog - valid - inherited,
        unindexed,
    )


def build(
    session: Session, job: Job, work: Job, scope: ScopeEvidence | None = None
) -> dict[str, Any]:
    scope = scope if scope is not None else scope_evidence(session, work)
    assert job.internal_id is not None
    admitted = session.get(YaraxJob, job.internal_id)
    plan_hash = admitted.plan_hash if admitted else None
    if plan_hash is None:
        # A run-local search (e.g. with a file limit) has no reusable plan.
        # Identify its admitted rule and query without making it reusable.
        compiled = (
            session.get(YaraxRuleset, admitted.ruleset_id)
            if admitted and admitted.ruleset_id is not None
            else None
        )
        plan_hash = _json_hash(
            dict(
                source=yarax.source_sha256(job.raw_yara),
                compiled=compiled.compiled_sha256 if compiled else None,
                options=compiled.options if compiled else None,
                translator=admitted.translator_key if admitted else None,
                translation=admitted.translation if admitted else None,
                query=job.ursadb_query,
                files_limit=job.files_limit,
                required_plugins=sorted(job.required_plugins),
            )
        )
    member = str(job.internal_id)
    tally = scope.counts.get(member, {})
    counts = {
        kind: tally.get(kind, 0) for kind in (*yarax.OUTCOMES, "filtered")
    }
    # A sweep member's candidates are those of the shared pass that its
    # own select holds. Files the index never read are always its own:
    # leaving them out can't be covered. Its own ids are not recorded,
    # so it has no digest of them.
    left_out = tally.get(INDEX_EXCLUDED, 0)
    candidates = scope.fields["candidate_count"] - left_out
    digest = None if left_out else scope.fields.get("candidate_digest")
    covered = (
        scope.exact_candidates
        and left_out <= scope.fields["candidate_count"] - scope.unindexed
        and scope.covered_batches[member] == scope.batches
        and sum(counts.values()) == candidates
        and scope.inherited >= 0
        and scope.excluded >= 0
    )
    certificate = dict(
        version=1,
        **dict(
            scope.fields, candidate_count=candidates, candidate_digest=digest
        ),
        rule_plan_hash=plan_hash,
        engine_build_hash=admitted.engine_build_hash if admitted else None,
        outcome_counts=dict(
            counts,
            reused=scope.inherited,
            index_excluded=scope.excluded + left_out,
        ),
        coverage_ok=covered,
    )
    if app_config.canary.enabled and covered and scope.excluded > 0:
        try:
            # An audit that cannot be set up only goes without a canary.
            with session.begin_nested():
                if canary := _pending_canary(session, job, work, admitted):
                    certificate["canary"] = canary
        except Exception:
            logging.exception("could not queue the canary of a hunt")
    return certificate


def _pending_canary(
    session: Session, job: Job, work: Job, admitted: YaraxJob | None
) -> dict[str, Any]:
    if (
        job.sweep_id is not None
        or job.index_backend != indexbackend.URSADB
        or indexbackend.resolve_ursadb_ir(job, admitted) == indexbackend.ALL
    ):
        return {}
    pins = (
        session.connection()
        .execute(
            text(
                SCOPE + "SELECT id, name, generation_id FROM pins "
                "WHERE generation_id IS NOT NULL AND stream_floor IS NULL"
            ),
            {
                "work": work.internal_id,
                "pin": work.pinned_ns,
                "salt": INDEX_SALT,
            },
        )
        .all()
    )
    if pins:
        session.execute(
            update(JobAgent)
            .where(col(JobAgent.id).in_([pin.id for pin in pins]))
            .values(canary_attempts=0)
        )
    # The salt the pass selected with: a miss revokes its ledger.
    return {
        pin.name: {
            "status": "pending",
            "generation_id": pin.generation_id,
            "index_salt": INDEX_SALT,
        }
        for pin in pins
    }


def verify(session: Session, job_id: str) -> bool:
    """Replay the catalog scope of a finished job, row by row, and check
    the stored counts against it. The candidate IDs are not kept once the certificate
    is stored (only their digest), so those are not replayed. A sweep
    member the index narrowed has no digest: its own IDs are not kept."""
    job = session.exec(select(Job).where(Job.id == job_id)).one_or_none()
    if job is None or job.status != JobStatus.done or job.certificate is None:
        return False
    work = session.get(Job, job.sweep_id) if job.sweep_id else job
    if work is None:
        return False
    cert = job.certificate
    fields, *_ = catalog_evidence(session, work, SCOPE)
    counts = cert["outcome_counts"]
    reused, excluded = counts["reused"], counts["index_excluded"]
    return (
        cert["coverage_ok"]
        and all(cert.get(key) == value for key, value in fields.items())
        and sum(counts[kind] for kind in (*yarax.OUTCOMES, "filtered"))
        == cert["candidate_count"]
        and cert["candidate_count"] + reused + excluded
        == cert["catalog_files"]
    )
