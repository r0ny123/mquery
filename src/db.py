from alembic.config import Config
from alembic import command
from pathlib import Path
from collections import defaultdict
from contextlib import contextmanager
from itertools import zip_longest
from typing import List, NamedTuple, Optional, Dict, Any, Sequence, Tuple
from time import monotonic_ns, time, time_ns
import base64
import hashlib
import json
import logging
import os
import secrets
import string
from enum import Enum, auto
from sqlalchemy import case, func, insert, not_, or_, text, update
from sqlalchemy import select as sa_select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Row
from sqlmodel import (
    Session,
    create_engine,
    select,
    and_,
    col,
    delete,
    desc,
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
from .models.match import Match
from .models.queuedfile import QueuedFile
from .models.yarax import YaraxFilePath, YaraxFileRecord, YaraxJob
from .schema import (
    HuntAccounting,
    JobDetail,
    MatchesSchema,
    ConfigSchema,
    FileToQueueSchema,
    QueueStatusDatabaseSchema,
)
from .config import app_config
from .lib import indexbackend, samples
from .lib.indexbackend import PinnedScope, SegmentSpec
from .lib.ursadb import (
    QuarantinedDatasetsError,
    UrsaDb,
    display_path,
    encode_path,
    encodable,
    fs_path,
)
from . import jobqueue, lanes, reuse

# "Magic" plugin name, used for configuration of mquery itself
MQUERY_PLUGIN_NAME = "Mquery"


# See docs/users.md for documentation on the permission model.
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
):
    query = select(Match).where(Match.job == job)
    if after is not None:
        query = query.where(col(Match.id) > after)
    query = query.order_by(col(Match.id))
    if offset:
        query = query.offset(offset)
    if limit:
        query = query.limit(limit)
    return query


def not_held_back(now: int):
    return or_(
        col(QueuedFile.held_until).is_(None),
        col(QueuedFile.held_until) <= now,
    )


def pending_group_query(ursadb_id: str, now: int):
    """The biggest group of files (same index types and tags) that waits
    for indexing on the given ursadb. Files the indexer has put off for
    a while are not counted: they would keep their group on top without
    ever leaving the queue, and nothing else would get indexed."""
    return (
        select(  # type: ignore
            QueuedFile.index_types,
            QueuedFile.tags,
            func.count().label("count"),
        )
        .where(QueuedFile.ursadb_id == ursadb_id, not_held_back(now))
        .group_by(QueuedFile.index_types, QueuedFile.tags)
        .order_by(desc("count"))
        .limit(1)
        .subquery()
    )


def unfinished():
    """A search that is running, or waiting for its next attempt."""
    return or_(
        Job.status == JobStatus.processing,
        and_(
            Job.status == JobStatus.incomplete,
            col(Job.retry_at).is_not(None),
        ),
    )


# How a file a filter plugin left out shows among a batch's exceptions.
FILTERED = "filtered"
MAX_SEARCH_ATTEMPTS = 3
SEARCH_RETRY_DELAY = 5
BATCH_SIZE = 50
# Batches of one dataset in the queue at a time. The rest wait behind
# them, so a search submitted later gets workers before an earlier,
# bigger one has drained.
BATCH_WINDOW = 128
# A step is leased this many times in one attempt of a search. A step
# whose worker keeps getting lost (a file that kills it, say) ends the
# attempt instead of going round for ever.
MAX_STEP_LEASES = 3
# A leased step must be done within its timeout plus this many seconds,
# whatever its heartbeat says.
CLAIM_MARGIN = 60


class SearchTopologyError(RuntimeError):
    pass


class PermanentSearchError(RuntimeError):
    pass


def lease_seconds() -> int:
    return app_config.queue.lease


# Seconds a daemon's report of its live workers holds.
WORKER_TTL = 20


def seconds(ns: Optional[int]) -> Optional[float]:
    return None if ns is None else ns / 1e9


def match_rows(matches: List[Match]) -> str:
    """Matches as the JSON that ADD_MATCHES reads."""
    return json.dumps(
        [
            dict(
                file_b64=base64.b64encode(encode_path(match.file)).decode(
                    "ascii"
                ),
                meta=match.meta,
                matches=match.matches,
                context=match.context,
            )
            for match in matches
        ]
    )


# Add matches, each file once per search. Returns a row for each new one.
ADD_MATCHES_SQL = """
    INSERT INTO match (job_id, file, meta, matches, context)
    SELECT :job, decode(m.file_b64, 'base64'), m.meta, m.matches, m.context
    FROM json_to_recordset(CAST(:matches AS json))
        AS m(file_b64 text, meta json, matches text[], context json)
    ON CONFLICT (job_id, md5(file)) DO NOTHING
    RETURNING 1
"""
ADD_MATCHES = text(ADD_MATCHES_SQL)


def manifest_digest(files: List[str]) -> str:
    return hashlib.sha256(encode_path("\n".join(files))).hexdigest()


def take_next(
    session: Session,
    table: str,
    where: str,
    order: str,
    assign: str,
    params: Dict[str, Any],
    returning: str = "t.id",
) -> Optional[Row]:
    """Lease the first row of `table` (as `t`) that matches `where` and
    nobody else is taking right now, in one statement: rows locked by
    another worker are skipped, so workers that ask at the same time get
    different rows. Returns the `returning` columns of the row taken."""
    return session.execute(
        text(
            f"""
            WITH pick AS (
                SELECT t.id FROM {table} t WHERE {where}
                ORDER BY {order} LIMIT 1
                FOR UPDATE OF t SKIP LOCKED
            )
            UPDATE {table} t SET {assign}
            FROM pick WHERE t.id = pick.id
            RETURNING {returning}
            """
        ),
        params,
    ).first()


class Claim(NamedTuple):
    """A step this worker now holds, and what it needs to run it."""

    job: Job
    token: str
    endpoint: Optional[str]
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
    livehunt_ids: Optional[List[int]] = None
    reuse_floor: Optional[int] = None


class UserModelConfig:
    def __init__(self, db_instance):
        self.db = db_instance

    @property
    def auth_default_roles(self) -> List[UserRole]:
        auth_default_roles = self.db.get_mquery_config_key(
            "auth_default_roles"
        )
        if auth_default_roles is None:
            auth_default_roles = "admin"
        return [
            UserRole[role.strip()] for role in auth_default_roles.split(",")
        ]

    @property
    def openid_client_id(self) -> str | None:
        return self.db.get_mquery_config_key("openid_client_id")

    @property
    def query_allow_slow(self) -> bool:
        return self.db.get_mquery_config_key("query_allow_slow") == "true"

    @property
    def auth_enabled(self) -> bool:
        return self.db.get_mquery_config_key("auth_enabled") == "true"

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


class Database:
    def __init__(self) -> None:
        self.engine = create_engine(app_config.database.url)

    @property
    def config(self):
        return UserModelConfig(self)

    @contextmanager
    def session(self):
        with Session(self.engine) as session:
            yield session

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
                self._end_steps(session, job, CANCELLED)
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
            held = dict(
                session.execute(
                    select(  # type: ignore
                        JobDelivery.job_id, func.sum(JobDelivery.count)
                    )
                    .where(col(JobDelivery.job_id).in_(running))
                    .where(JobDelivery.state == CLAIMED)
                    .group_by(col(JobDelivery.job_id))
                ).all()
            )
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

    def get_job_detail(self, job_id: JobId) -> JobDetail:
        """A job with what its current attempt has cost so far: running
        totals the acknowledgements keep. A search in a shared sweep gets
        the sweep's work, and the timeouts of its own scans."""
        with self.session() as session:
            job = self.__get_job(session, job_id)
            self._with_progress(session, [job])
            work = session.get(Job, job.sweep_id) if job.sweep_id else job
            assert work is not None
            return JobDetail(
                **job.dict(),
                accounting=HuntAccounting(
                    candidates=work.total_files,
                    files_scanned=work.files_processed,
                    bytes_scanned=work.bytes_scanned,
                    timeouts=job.sweep_timeouts
                    if job.sweep_id
                    else job.scan_timeouts,
                    scan_cpu_seconds=work.scan_cpu_ns / 1e9,
                    index_lookup_seconds=work.lookup_ns / 1e9,
                    scan_seconds=work.scan_ns / 1e9,
                    translate_seconds=seconds(job.translate_ns),
                    admission_seconds=seconds(job.admission_ns),
                ),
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

    def get_valid_jobs(self, username_filter: Optional[str]) -> List[Job]:
        """Retrieves valid (accessible) jobs from the database."""
        with self.session() as session:
            query = (
                select(Job)
                .where(not_(Job.shared_sweep), not_(Job.livehunt))
                .order_by(col(Job.submitted).desc())
            )
            if username_filter:
                query = query.where(Job.rule_author == username_filter)
            jobs = list(session.exec(query).all())
            self._with_progress(session, jobs)
            return jobs

    def remove_query(self, job: JobId) -> None:
        """Delete the job, linked match and job agent from the database."""
        with self.session() as session:
            delete_query = delete(Job).where(Job.id == job)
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
        return session.execute(
            text(
                "SELECT CAST(EXTRACT(EPOCH FROM clock_timestamp()) AS BIGINT)"
            )
        ).scalar_one()

    def now(self) -> int:
        with self.session() as session:
            return self._clock(session)

    def _job_for_update(
        self, session: Session, job_id: JobId
    ) -> Optional[Job]:
        """Lock the job row. Every change of a search's state happens
        under this lock and is on disk before its commit returns."""
        self._synchronous(session)
        return session.exec(
            select(Job).where(Job.id == job_id).with_for_update()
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

    def _datasets(self, job: Job):
        return (
            select(JobDataset)
            .join(JobAgent)
            .where(JobAgent.job_id == job.internal_id)
        )

    def _undrained(self, job: Job):
        return self._datasets(job).where(
            or_(
                col(JobDataset.expected).is_(None),
                col(JobDataset.covered) != col(JobDataset.expected),
            )
        )

    def _deliveries(self, job: Job):
        return select(JobDelivery).where(JobDelivery.job_id == job.internal_id)

    def _finalize(self, session: Session, job: Job) -> None:
        """Call under the job lock, or within the admission transaction.

        A search in the sweep lane is never finished here, whatever it
        has scanned so far: only the end of its shared sweep finishes it
        (see _close_sweep). What it has until then is a preview."""
        if job.lane == lanes.SWEEP and not job.shared_sweep:
            return
        if (
            job.status != JobStatus.processing
            or job.datasets_left
            or job.error
            or job.files_processed + job.files_filtered != job.total_files
            or session.exec(self._undrained(job).limit(1)).first() is not None
            or session.exec(
                self._deliveries(job).where(JobDelivery.state != DONE).limit(1)
            ).first()
            is not None
        ):
            return
        dataset_count = session.execute(
            select(func.count()).select_from(  # type: ignore
                self._datasets(job).subquery()
            )
        ).scalar_one()
        if dataset_count != job.total_datasets:
            return
        if job.files_errored:
            if not job.shared_sweep:
                self._end_incomplete(
                    job,
                    f"{job.files_errored} files have no verdict from YARA-X, "
                    f"for one {self._no_verdict(session, job)}"[:1000],
                    int(time()),
                )
        else:
            job.status = JobStatus.done
            job.finished = int(time())
            if job.shared_sweep:
                self._close_sweep(session, job, job.finished)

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
            .where(JobDelivery.job_id == job.internal_id)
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

    def _dataset_drained(
        self, session: Session, job: Job, dataset: JobDataset
    ) -> None:
        """Count a dataset as covered, and its group once all of the
        group's datasets are."""
        job.datasets_left -= 1
        if (
            session.exec(
                self._undrained(job)
                .where(JobDataset.job_agent_id == dataset.job_agent_id)
                .limit(1)
            ).first()
            is None
        ):
            job.agents_left -= 1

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
        Selects of a group run one after the other, so ursadb gets one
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
        ursadb before this returns a claim.

        `last_lane` is the lowest lane (highest number) to take: a worker
        kept for interactive steps passes 0."""
        with self.session() as session:
            self._synchronous(session, on=False)
            now = self._clock(session)
            from . import livehunt

            livehunt.fill(session, group, now)
            taken = take_next(
                session,
                "jobdelivery",
                """
                t.agent_id = (SELECT id FROM agentgroup WHERE name = :group)
                AND t.state = 'queued' AND t.lane <= :last_lane
                AND EXISTS (
                    SELECT 1 FROM job j WHERE j.internal_id = t.job_id
                    AND j.status = 'processing')
                """,
                # In index order. watch_searches lifts a sweep step that
                # waited to the batch lane, so the sweep is not starved.
                "t.lane, t.queued_at, t.id",
                # The token names the step and its lease, so no two
                # leases ever share one.
                """
                state = 'claimed',
                attempts = t.attempts + 1,
                token = 'mquery-' || t.id || '-' || (t.attempts + 1)
                    || '-' || :nonce,
                deadline = :now + t.timeout + :margin,
                lease_until = LEAST(:now + t.timeout + :margin, :now + :lease)
                """,
                dict(
                    group=group,
                    now=now,
                    margin=CLAIM_MARGIN,
                    lease=lease_seconds(),
                    nonce=secrets.token_hex(4),
                    last_lane=last_lane,
                ),
            )
            if taken is None:
                session.commit()  # what livehunt.fill set up
                return None
            row = session.exec(
                select(JobDelivery, Job, JobDataset, JobAgent)
                .select_from(JobDelivery)
                .join(JobDataset, JobDataset.id == JobDelivery.dataset_id)
                .join(JobAgent, JobAgent.id == JobDataset.job_agent_id)
                .join(Job, Job.internal_id == JobAgent.job_id)
                .where(JobDelivery.id == taken.id)
                .execution_options(populate_existing=True)
            ).one()
            step, job, dataset, binding = row
            claim = Claim(
                job=job,
                token=step.token,
                endpoint=binding.ursadb_url,
                dataset_pk=dataset.id,  # type: ignore
                dataset_id=dataset.dataset_id,
                part=step.part,
                count=step.count,
                files=step.files,
                manifest_sha256=step.manifest_sha256,
                timeout=step.timeout,
                generation_id=binding.generation_id,
                tail_watermark=binding.tail_watermark,
                reuse_floor=binding.reuse_floor,
            )
            if job.livehunt:
                step.livehunt_version = livehunt.version_of(session, job)
                claim = claim._replace(
                    livehunt_version=step.livehunt_version,
                    livehunt_ids=step.livehunt_meta,
                )
            # Keep what was loaded: the commit would expire it.
            session.expunge(job)
            session.commit()
            return claim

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
                .where(JobDelivery.token == token)
                .where(JobDelivery.state == CLAIMED)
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

    def renew_deadline(self, token: str, seconds: int) -> None:
        """Move the deadline of a step this worker holds to `seconds`
        from now: a sweep batch renews it as it gets through its files."""
        with self.session() as session:
            now = self._clock(session)
            session.execute(
                update(JobDelivery)
                .where(JobDelivery.token == token)
                .where(JobDelivery.state == CLAIMED)
                .values(deadline=now + seconds + CLAIM_MARGIN)
                .execution_options(synchronize_session=False)
            )
            session.commit()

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
            livehunt.give_up(session, step, version, now)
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
    ) -> Optional[tuple[Job, JobDelivery, JobDataset]]:
        """The job, step and dataset of a lease that still stands. The
        job is locked first, in a statement of its own, so the step is
        read as the lock's last holder left it (a lease it took back).

        With `on_time`, a lease that ran out does not stand, and the step
        goes back to the queue right here. Whether a late result counts
        must not depend on when the reaper last looked."""
        job = self._job_for_update(session, job_id)
        if job is None or job.status != JobStatus.processing:
            return None
        row = session.exec(
            select(JobDelivery, JobDataset)
            .select_from(JobDelivery)
            .join(JobDataset, JobDataset.id == JobDelivery.dataset_id)
            .where(JobDelivery.job_id == job.internal_id)
            .where(JobDelivery.token == token)
            .where(JobDelivery.state == CLAIMED)
            # A heartbeat extends lease_until without the job lock, so
            # wait for it here rather than judge the lease by a stale row.
            .with_for_update(of=JobDelivery)
        ).one_or_none()
        if row is None:
            return None
        step, dataset = row
        if on_time:
            now = self._clock(session)
            if step.lease_until is None or step.lease_until <= now:
                self._expire(session, job, step, now)
                session.commit()
                return None
        return job, step, dataset

    def _claimed_select(
        self, session: Session, job_id: JobId, token: str, expected: int
    ) -> Optional[tuple[Job, JobDelivery, JobDataset]]:
        """_claimed for a select of `expected` candidates. Batch rows
        that a lost earlier lease of it staged are not its own: they are
        dropped."""
        claimed = self._claimed(session, job_id, token, on_time=True)
        if claimed is None:
            return None
        job, step, dataset = claimed
        if step.part != SELECT_PART or dataset.expected is not None:
            raise RuntimeError("Not a pending dataset select")
        if job.files_limit and job.total_files + expected > job.files_limit:
            raise PermanentSearchError(
                f"Too many candidates after prefiltering (limit: {job.files_limit}). "
                "Try a more precise query."
            )
        return claimed

    def _drop_stale_batches(
        self, session: Session, dataset: JobDataset, token: str
    ) -> None:
        session.execute(
            delete(JobDelivery)
            .where(JobDelivery.dataset_id == dataset.id)
            .where(JobDelivery.state == STAGED)
            .where(not_(col(JobDelivery.token).like(token + ":%")))
            .execution_options(synchronize_session=False)
        )

    def stage_batches(
        self,
        job_id: JobId,
        token: str,
        expected: int,
        start: int,
        files: List[str],
    ) -> bool:
        """Write candidates a select has read from its iterator, from
        position `start` on, as batch rows. They are not work yet: the
        select makes them so when it has read them all. Rows a lost
        earlier lease of the select wrote are dropped with the first
        chunk.

        Each chunk renews the select's deadline: a long candidate list is
        read in many steps of the timeout each, as long as every chunk
        comes in time."""
        if start % BATCH_SIZE:
            raise RuntimeError("Batches must start on a batch boundary")
        with self.session() as session:
            claimed = self._claimed_select(session, job_id, token, expected)
            if claimed is None:
                return False
            job, step, dataset = claimed
            if not files or start + len(files) > expected:
                raise RuntimeError("Invalid ursadb batch range")
            if start == 0:
                self._drop_stale_batches(session, dataset, token)
            now = self._clock(session)
            step.deadline = now + step.timeout + CLAIM_MARGIN
            step.lease_until = min(step.deadline, now + lease_seconds())
            rows = []
            for offset in range(0, len(files), BATCH_SIZE):
                names = files[offset : offset + BATCH_SIZE]
                part = (start + offset) // BATCH_SIZE
                rows.append(
                    dict(
                        dataset_id=dataset.id,
                        job_id=job.internal_id,
                        agent_id=step.agent_id,
                        part=part,
                        # The job's lane: the select may have aged.
                        lane=lanes.PRIORITY[job.lane],
                        count=len(names),
                        token=f"{token}:{part}",
                        timeout=step.timeout,
                        state=STAGED,
                        queued_at=now,
                        attempts=0,
                        start_offset=start + offset,
                        end_offset=start + offset + len(names),
                        manifest_sha256=manifest_digest(names),
                        files=names,
                        filtered=0,
                        matched=0,
                    )
                )
            session.execute(insert(JobDelivery.__table__), rows)  # type: ignore
            session.commit()
        return True

    def record_select(
        self,
        job_id: JobId,
        token: str,
        expected: int,
        lookup_ns: int = 0,
    ) -> bool:
        """The select has read its iterator to the end and staged every
        candidate: queue its first BATCH_WINDOW batches (the rest wait
        behind them), and the group's next select."""
        with self.session() as session:
            claimed = self._claimed_select(session, job_id, token, expected)
            if claimed is None:
                return False
            job, step, dataset = claimed
            now = self._clock(session)
            self._drop_stale_batches(session, dataset, token)
            mine = and_(
                JobDelivery.dataset_id == dataset.id,
                JobDelivery.state == STAGED,
                col(JobDelivery.token).like(token + ":%"),
            )
            staged, staged_files, last_end = session.execute(
                select(  # type: ignore
                    func.count(),
                    func.coalesce(func.sum(JobDelivery.count), 0),
                    func.coalesce(func.max(JobDelivery.end_offset), 0),
                ).where(mine)
            ).one()
            batches = -(-expected // BATCH_SIZE)
            if (staged, staged_files, last_end) != (
                batches,
                expected,
                expected,
            ):
                raise RuntimeError("Staged batches do not cover the select")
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
            job.total_files += expected
            job.last_progress = now
            dataset.expected = expected
            job.lookup_ns += lookup_ns
            step.state = DONE
            step.lease_until = step.deadline = None
            if expected == 0:
                self._dataset_drained(session, job, dataset)
            else:
                self._notify(session)
            self._reserve_next_select(session, job, dataset.job_agent_id, now)
            session.flush()
            self._finalize(session, job)
            session.commit()
        return True

    # A batch result, once its job is locked and its lease checked: the
    # matches (each file once per job), the step, the next batch behind
    # the window, the dataset's coverage and the job's counters. The
    # names leave the row: the batch is never run again.
    ACKNOWLEDGE = text(
        f"""
        WITH added AS ({ADD_MATCHES_SQL}), done AS (
            UPDATE jobdelivery
            SET state = 'done', lease_until = NULL, deadline = NULL,
                files = NULL, filtered = :filtered,
                matched = (SELECT count(*) FROM added),
                exceptions = CAST(:exceptions AS json),
                scanned_bytes = :bytes, scan_cpu_ns = :scan_cpu_ns
            WHERE id = :step
        ), promoted AS (
            UPDATE jobdelivery SET state = 'queued', queued_at = :now
            WHERE id = (
                SELECT id FROM jobdelivery
                WHERE dataset_id = :dataset AND state = 'waiting'
                ORDER BY part LIMIT 1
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
                files_matched = files_matched + (SELECT count(*) FROM added),
                bytes_scanned = bytes_scanned + :bytes,
                scan_timeouts = scan_timeouts + :timeouts,
                scan_cpu_ns = scan_cpu_ns + :scan_cpu_ns,
                scan_ns = scan_ns + :scan_ns,
                last_progress = :now
            WHERE internal_id = :job
            RETURNING files_processed + files_filtered = total_files
                AS complete,
                byte_budget > 0 AND bytes_scanned > byte_budget AS over
        )
        SELECT dataset.drained, counters.complete, counters.over
        FROM dataset, counters
        """
    )

    def acknowledge_batch(
        self,
        job_id: JobId,
        token: str,
        matches: List[Match],
        filtered: int,
        exceptions: Optional[List[Any]] = None,
        scanned_bytes: int = 0,
        fan_out: Optional[Dict[int, Tuple[List[Match], int, int]]] = None,
        errored: int = 0,
        timeouts: int = 0,
        scan_cpu_ns: int = 0,
        scan_ns: int = 0,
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
        and ends incomplete."""
        with self.session() as session:
            claimed = self._claimed(session, job_id, token, on_time=True)
            if claimed is None:
                return False
            job, step, dataset = claimed
            now = self._clock(session)
            if step.part == SELECT_PART:
                raise RuntimeError("Not a batch step")
            if not 0 <= filtered <= step.count:
                raise RuntimeError("Invalid count of filtered files")
            scanned = step.count - filtered
            if fan_out is not None:
                self._fan_out(session, job, fan_out, now)
                session.flush()
            elif job.shared_sweep:
                raise RuntimeError("A sweep batch needs outcomes per member")
            yara_limit = app_config.mquery.yara_limit
            if (
                yara_limit
                and not job.shared_sweep
                and job.files_processed + scanned > yara_limit
            ):
                raise PermanentSearchError(
                    f"Configured YARA scan limit of {yara_limit} exceeded"
                )
            match_limit = app_config.mquery.match_limit
            if match_limit and job.files_matched + len(matches) > match_limit:
                raise PermanentSearchError(
                    f"Search stopped at its limit of {match_limit} matches"
                )
            drained, complete, over = session.execute(
                self.ACKNOWLEDGE,
                dict(
                    job=job.internal_id,
                    step=step.id,
                    dataset=dataset.id,
                    count=step.count,
                    now=now,
                    filtered=filtered,
                    scanned=scanned,
                    matches=match_rows(matches),
                    exceptions=json.dumps(exceptions) if exceptions else None,
                    bytes=scanned_bytes,
                    errored=errored,
                    timeouts=timeouts,
                    scan_cpu_ns=scan_cpu_ns,
                    scan_ns=scan_ns,
                ),
            ).one()
            if drained or complete or over:
                # The rare end of a dataset or of the search, or a search
                # that ran past its lane's budget.
                session.refresh(job)
                if drained:
                    self._dataset_drained(session, job, dataset)
                if over and not complete:
                    # A search that just scanned its last file is done,
                    # whatever that file cost.
                    self._demote(session, job, now)
                session.flush()
                self._finalize(session, job)
            session.commit()
        return True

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
        if lane == lanes.SWEEP and not estimate.get("sweepable"):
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
            job.reused_from, job.candidates_reused = None, 0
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
        member.sweep_timeouts = 0
        member.error = None
        member.last_progress = now

    def _fan_out(
        self,
        session: Session,
        sweep: Job,
        outcomes: Dict[int, Tuple[List[Match], int, int]],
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
            if member.sweep_timeouts >= lanes.SWEEP_TIMEOUTS:
                reason = (
                    f"Timed out on {member.sweep_timeouts} files in the "
                    "shared sweep, so it was taken out of the sweep"
                )
            elif (
                match_limit
                and member.files_matched + len(matches) > match_limit
            ):
                reason = (
                    f"Search stopped at its limit of {match_limit} matches"
                )
            else:
                reason = None
            if reason is not None:
                self._end_incomplete(member, reason, now)
                continue
            if matches:
                member.files_matched += len(
                    session.execute(
                        ADD_MATCHES,
                        dict(
                            job=member.internal_id, matches=match_rows(matches)
                        ),
                    ).all()
                )
            if errored:
                member.files_errored += errored
            if matches or errored:
                member.last_progress = now

    def _end_incomplete(self, job: Job, reason: str, now: int) -> None:
        """End the search for good, incomplete."""
        job.status = JobStatus.incomplete
        job.error = reason
        job.retry_at = None
        job.finished = now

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
            elif member.files_errored:
                self._end_incomplete(
                    member,
                    f"{member.files_errored} files have no verdict from the "
                    "shared sweep (a timeout, or a file that could not be "
                    "read)",
                    now,
                )
            else:
                member.status = JobStatus.done
                member.finished = now

    # Held while a watchdog decides on and starts a sweep, so that two
    # watchdogs never start two.
    SWEEP_LOCK = 0x6D717377  # "mqsw"

    def _start_sweep(self, now: int) -> None:
        """Start a shared sweep for the searches waiting for one, unless
        one is running (or due to be retried). It starts once the waiting
        searches would together read as much as the whole index, or the
        first of them has waited lanes.sweep_interval. Searches with other
        taints than the oldest waiting one wait for a later sweep."""
        with self.engine.connect() as lock:
            if not lock.execute(
                text("SELECT pg_try_advisory_lock(:key)"),
                dict(key=self.SWEEP_LOCK),
            ).scalar():
                return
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

    def _start_sweep_locked(self, now: int) -> None:
        interval = app_config.lanes.sweep_interval
        with self.session() as session:
            if self._sweep_busy(session):
                return
            waiting = session.exec(
                select(Job)
                .where(Job.lane == lanes.SWEEP)
                .where(not_(Job.shared_sweep))
                .where(Job.status == JobStatus.processing)
                .where(col(Job.sweep_id).is_(None))
                .order_by(col(Job.internal_id))
            ).all()
            if not waiting:
                return
            taints = sorted(waiting[0].taints or [])
            members = [
                job for job in waiting if sorted(job.taints or []) == taints
            ]
            # A search with no estimate (one the index can't narrow)
            # reads everything anyway.
            share = sum(
                (job.estimate or {}).get("share", 1.0) for job in members
            )
            oldest = min(job.last_progress or 0 for job in members)
            if share < 1.0 and now < oldest + interval:
                return
            member_ids = [job.id for job in members]
            plugins = sorted(
                {name for job in members for name in job.required_plugins}
            )
        try:
            self.create_search_task(
                "shared sweep",
                "mquery",
                "",
                0,
                "",
                taints,
                self.get_active_agents(),
                lanes.EVERY_FILE,
                plugins,
                lane=lanes.SWEEP,
                lane_reason=f"Shared sweep for {len(member_ids)} searches",
                sweep_members=member_ids,
            )
        except SearchTopologyError:
            logging.exception("Cannot start a shared sweep now")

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
            claimed = self._claimed(session, job_id, token)
            if claimed is None:
                return
            job, step, _ = claimed
            if job.livehunt:
                # A standing search never fails: the step is tried again.
                self._expire(session, job, step, self._clock(session))
                session.commit()
                return
            step.state = FAILED
            step.error = reason
            step.lease_until = step.deadline = None
            session.flush()
            self._mark_incomplete(
                session,
                job,
                reason,
                self._clock(session),
                retryable,
                scan_error,
            )
            session.commit()

    def _pins(
        self, job: Job
    ) -> Optional[Tuple[Dict[int, List[str]], List[str]]]:
        """The datasets the search was pinned to, group by group, and the
        ones of them ursadb no longer has. A retry searches the same
        datasets: one that is gone (dropped, or merged by compaction)
        means the search cannot be complete, and a new submission picks
        up what ursadb has now. None when a group cannot say now."""
        with self.session() as session:
            pins: Dict[int, List[str]] = {}
            for binding_id, dataset_id in session.exec(
                select(JobDataset.job_agent_id, JobDataset.dataset_id)
                .join(JobAgent)
                .where(JobAgent.job_id == job.internal_id)
                .order_by(col(JobDataset.id))
            ).all():
                pins.setdefault(binding_id, []).append(dataset_id)
            bindings = session.exec(
                select(JobAgent).where(JobAgent.job_id == job.internal_id)
            ).all()
        gone = []
        for binding in bindings:
            assert binding.id is not None
            pinned = pins.setdefault(binding.id, [])
            if (
                binding.tail_watermark is not None
                or job.index_backend == indexbackend.S2
            ):
                # The foreign key keeps the pinned generation's row; its
                # segment files must be kept as long as a search pins it.
                continue
            try:
                existing = set(
                    UrsaDb(
                        binding.ursadb_url or app_config.mquery.backend
                    ).searchable_datasets()
                )
            except QuarantinedDatasetsError:
                raise
            except Exception:
                logging.exception(
                    "Cannot list the datasets for a retry of %s", job.id
                )
                return None
            gone += [dataset for dataset in pinned if dataset not in existing]
        return pins, gone

    def _restart(
        self,
        session: Session,
        job: Job,
        now: int,
        pins: Dict[int, List[str]],
    ) -> None:
        """Begin the next attempt on the same datasets, with nothing kept
        from the previous one."""
        bindings = session.exec(
            select(JobAgent).where(JobAgent.job_id == job.internal_id)
        ).all()
        if {binding.id for binding in bindings} != set(pins):
            return  # The groups changed under us. Next round.
        session.execute(
            delete(JobDelivery)
            .where(JobDelivery.job_id == job.internal_id)
            .execution_options(synchronize_session=False)
        )
        session.execute(
            delete(JobDataset)
            .where(col(JobDataset.job_agent_id).in_(list(pins)))
            .execution_options(synchronize_session=False)
        )
        session.execute(
            delete(Match)
            .where(col(Match.job_id) == job.internal_id)
            .execution_options(synchronize_session=False)
        )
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
        job.files_processed = job.files_filtered = job.files_matched = 0
        job.files_errored = job.total_files = 0
        job.bytes_scanned = job.scan_timeouts = job.scan_cpu_ns = 0
        job.scan_ns = job.lookup_ns = 0
        job.datasets_left = job.total_datasets = total
        job.agents_left = sum(bool(ids) for ids in pins.values())
        if job.reused_from:
            # The matches it took over went with the others. Take them
            # again, or scan every file if that search is gone.
            planned = reuse.plan(
                session,
                job.reuse_key,
                job.rule_author,
                {binding.agent_id for binding in bindings},
                job.reused_from,
            )
            reuse.take_over(session, job, list(bindings), planned)
        session.flush()
        if job.shared_sweep:
            for member in self._members(session, job):
                self._reset_member(session, job, member, now)
        for binding_id in sorted(pins):
            self._reserve_next_select(session, job, binding_id, now)
        session.flush()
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
        try:
            plan = self._pins(job)
        except QuarantinedDatasetsError as exc:
            self._give_up(job_id, now, str(exc))
            return
        if plan is None:
            # ursadb is away. The next round tries again, for as long as
            # a search may wait for a worker.
            wait = app_config.queue.wait
            if wait > 0 and job.retry_at is not None:
                if now - job.retry_at >= wait:
                    self._give_up(
                        job_id,
                        now,
                        f"{job.error}. The datasets could not be listed "
                        f"for a retry for {wait} s",
                    )
            return
        pins, gone = plan
        if gone:
            self._give_up(
                job_id,
                now,
                "Datasets the search was submitted with are gone (dropped "
                f"or compacted), submit it again: {', '.join(gone)}",
            )
            return
        with self.session() as session:
            job = self._job_for_update(session, job_id)
            if (
                job is None
                or job.status != JobStatus.incomplete
                or job.retry_at is None
                or job.retry_at > now
            ):
                return
            self._restart(session, job, now, pins)
            session.commit()

    def watch_searches(self, now: int) -> None:
        """Keep searches moving, whatever happened to a worker.

        A lease that ran out lost its worker (or the worker is stuck): the
        step goes back to the queue, and the worker can no longer record
        it. A step that keeps losing its worker ends the attempt. A search
        no worker has touched for queue.wait is given up for this
        attempt, and a due retry is started here, on the datasets ursadb
        lists now. A search waiting for a shared sweep has lanes.
        sweep_interval more, and none while a sweep runs.

        A sweep step that waited lanes.LANE_AGE moves up to the batch
        lane, so steady batch work can't starve the sweep. It goes no
        higher: interactive steps always go first.
        """
        with self.session() as session:
            retries = session.exec(
                select(Job.id).where(
                    Job.status == JobStatus.incomplete,
                    col(Job.retry_at) <= now,
                )
            ).all()
            expired = session.exec(
                select(Job.id, JobDelivery.token)
                .select_from(JobDelivery)
                .join(Job, Job.internal_id == JobDelivery.job_id)
                .where(JobDelivery.state == CLAIMED)
                .where(col(JobDelivery.lease_until) <= now)
                .where(Job.status == JobStatus.processing)
            ).all()
            session.execute(
                update(JobDelivery)
                .where(JobDelivery.state == QUEUED)
                .where(JobDelivery.lane == lanes.PRIORITY[lanes.SWEEP])
                .where(col(JobDelivery.queued_at) <= now - lanes.LANE_AGE)
                .values(lane=lanes.PRIORITY[lanes.BATCH])
                .execution_options(synchronize_session=False)
            )
            session.commit()
            queue_wait = app_config.queue.wait
            interval = app_config.lanes.sweep_interval
            idle = []
            if queue_wait > 0:
                # A member of a sweep is not idle: its sweep has the steps.
                watched = [Job.lane != lanes.SWEEP, col(Job.shared_sweep)]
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
                        not_(Job.livehunt),
                        col(Job.last_progress) <= now - queue_wait,
                        or_(*watched),
                    )
                ).all()

        for job_id, token in expired:
            with self.session() as session:
                claimed = self._claimed(session, job_id, token)
                if claimed is None:
                    continue  # It was recorded, or the attempt is over.
                job, step, _ = claimed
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

        try:
            self._start_sweep(now)
        except Exception:
            logging.exception("Cannot start a shared sweep")

    def create_search_task(
        self,
        rule_name: str,
        rule_author: str,
        raw_yara: str,
        files_limit: int,
        reference: str,
        taints: List[str],
        agents: Dict[str, AgentGroup],
        ursadb_query: str,
        required_plugins: List[str],
        yarax_ruleset: Optional[int] = None,
        yarax_translator: Optional[Dict[str, Any]] = None,
        lane: Optional[str] = lanes.BATCH,
        lane_reason: Optional[str] = None,
        byte_budget: int = 0,
        estimate: Optional[Dict[str, Any]] = None,
        sweep_members: Optional[List[JobId]] = None,
        reuse_results: bool = True,
        started_ns: Optional[int] = None,
        translate_ns: Optional[int] = None,
    ) -> JobId:
        """Pin submission-time coverage and queue the first selects, in one
        transaction.

        A search for the sweep lane pins nothing and queues nothing: it
        waits for a shared sweep. With `sweep_members` this creates that
        shared sweep, which pins and selects every file, and takes those
        searches in.

        A search on the s2 index takes over the outcomes of the last
        finished search of the same rules (see reuse.py) and scans only
        the files added since, unless `reuse_results` is False.

        Job ids double as the only handle to a job's results, so they come
        from the OS CSPRNG, not the seeded `random` module.
        """
        if not agents:
            raise SearchTopologyError("No worker groups are registered")
        shared_sweep = sweep_members is not None

        index_backend = app_config.mquery.index_backend
        pinned: Dict[str, PinnedScope] = {}
        with self.session() as session:
            reuse_key = None
            planned = None
            if index_backend == indexbackend.S2 and not (
                lane == lanes.SWEEP or shared_sweep
            ):
                reuse_key = reuse.key(
                    session,
                    yarax_ruleset,
                    (yarax_translator or {}).get("translator_key"),
                    files_limit=files_limit,
                    taints=taints,
                    required_plugins=required_plugins,
                )
                if reuse_results and reuse_key:
                    # The new pins must cover the source's watermarks.
                    planned = reuse.plan(
                        session,
                        reuse_key,
                        rule_author,
                        {agent.id for agent in agents.values()},
                    )
            # Before the datasets are listed: whatever is written to a file
            # from here on is not what those datasets describe.
            pinned_ns = time_ns()
            s2_pins = {}
            if lane != lanes.SWEEP or shared_sweep:
                for group in sorted(agents):
                    if indexbackend.is_s2(
                        index_backend, agents[group].ursadb_url
                    ):
                        try:
                            s2_pins[group] = indexbackend.pin(
                                session, group, retain=True
                            )
                        except Exception as exc:
                            raise SearchTopologyError(
                                f"Cannot pin datasets for worker group {group}: {exc}"
                            ) from exc
            if lane is None:
                ir = indexbackend.query_ir(
                    ursadb_query, (yarax_translator or {}).get("translation")
                )
                lane, lane_reason, byte_budget, estimate = lanes.route(
                    self,
                    agents,
                    ursadb_query,
                    taints,
                    files_limit,
                    s2=lanes.S2Scope(
                        session,
                        s2_pins,
                        ir,
                        planned.floors if planned else None,
                    )
                    if s2_pins
                    else None,
                )
                if not s2_pins:
                    pinned_ns = time_ns()
            waits = lane == lanes.SWEEP and not shared_sweep
            for group, agent in agents.items():
                if waits:
                    pinned[group] = PinnedScope([])
                    continue
                if group in s2_pins:
                    pinned[group] = s2_pins[group]
                    continue
                try:
                    # Raises when ursadb has quarantined datasets: a search
                    # that cannot cover them must not be admitted as
                    # complete.
                    pinned[group] = PinnedScope(
                        UrsaDb(agent.ursadb_url).searchable_datasets(taints)
                    )
                except Exception as exc:
                    raise SearchTopologyError(
                        f"Cannot pin datasets for worker group {group}: {exc}"
                    ) from exc

            job = "".join(
                secrets.choice(string.ascii_uppercase + string.digits)
                for _ in range(12)
            )
            now = pinned_ns // 10**9
            total = sum(len(scope.datasets) for scope in pinned.values())
            if not waits and not total and len(s2_pins) == len(agents):
                raise SearchTopologyError("The worker groups have no s2 index")
            self._synchronous(session)
            obj = Job(
                id=job,
                status=JobStatus.processing,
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
                total_files=0,
                agents_left=sum(
                    bool(scope.datasets) for scope in pinned.values()
                ),
                datasets_left=total,
                total_datasets=total,
                taints=taints,
                lane=lane,
                lane_reason=lane_reason,
                byte_budget=byte_budget,
                estimate=estimate,
                shared_sweep=shared_sweep,
                index_backend=index_backend,
                reuse_key=reuse_key if not waits else None,
            )
            session.add(obj)
            session.flush()
            for member in session.exec(
                select(Job)
                .where(col(Job.id).in_(sweep_members or []))
                .where(Job.status == JobStatus.processing)
                .where(Job.lane == lanes.SWEEP)
                .where(col(Job.sweep_id).is_(None))
                .with_for_update()
            ).all():
                self._reset_member(session, obj, member, now)
            if yarax_ruleset is not None or yarax_translator:
                # Tie the job to the exact YARA-X compile it was admitted
                # with and to the query the translator made for it, in the
                # same commit that creates it.
                session.add(
                    YaraxJob(
                        job_id=obj.internal_id,
                        ruleset_id=yarax_ruleset,
                        **(yarax_translator or {}),
                    )
                )
            bindings = []
            for group, agent in agents.items():
                binding = JobAgent(
                    job_id=obj.internal_id,
                    agent_id=agent.id,
                    ursadb_url=agent.ursadb_url,
                    generation_id=pinned[group].generation_id,
                    tail_watermark=pinned[group].tail_watermark,
                )
                bindings.append(binding)
                session.add(binding)
                session.flush()
                for dataset_id in pinned[group].datasets:
                    session.add(
                        JobDataset(
                            job_agent_id=binding.id, dataset_id=dataset_id
                        )
                    )
                self._reserve_next_select(session, obj, binding.id, now)
            if planned is not None and not waits:
                reuse.take_over(session, obj, bindings, planned)
            session.flush()
            self._finalize(session, obj)
            session.commit()
        return job

    def get_job_matches(
        self,
        job_id: JobId,
        offset: int = 0,
        limit: Optional[int] = None,
        after: Optional[int] = None,
    ) -> MatchesSchema:
        """Returns matches of a job, ordered by match id.

        Prefer `after` (id of the last match already seen) over `offset`:
        it is a keyset cursor, so it stays cheap on deep pages and doesn't
        skip or repeat rows when matches are still being added. `offset`
        is still honoured (on top of the stable ordering) for old clients.
        """
        with self.session() as session:
            job = self.__get_job(session, job_id)
            query = job_matches_query(job, offset, limit, after)
            matches = session.exec(query).all()
            next_cursor = None
            if limit and len(matches) == limit:
                next_cursor = matches[-1].id
            serialized = []
            for match in matches:
                serialized.append(
                    {
                        "id": match.id,
                        "file": display_path(match.file),
                        "meta": match.meta,
                        "matches": match.matches,
                        "job_id": match.job_id,
                        "context": match.context,
                    }
                )
            return MatchesSchema(
                job=job,
                matches=serialized,
                next_cursor=next_cursor,
            )

    def get_job_download_targets(self, job_id: JobId) -> List[Tuple[str, str]]:
        """Return (sha256, raw_path) pairs for every match in `job_id`."""
        with self.session() as session:
            job = self.__get_job(session, job_id)
            rows = session.exec(
                select(Match.meta, Match.file)
                .where(Match.job_id == job.internal_id)
                .order_by(col(Match.id))
            ).all()
            return [
                (meta["sha256"]["display_text"], path) for meta, path in rows
            ]

    def register_active_agent(
        self,
        group_id: str,
        ursadb_url: str,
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
                entry = AgentGroup(name=group_id)
            entry.ursadb_url = ursadb_url
            entry.plugins_spec = plugins_spec
            entry.active_plugins = active_plugins
            session.add(entry)
            session.commit()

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
        with self.session() as session:
            statement = select(ConfigEntry).where(
                and_(
                    ConfigEntry.plugin == MQUERY_PLUGIN_NAME,
                    ConfigEntry.key == key,
                )
            )
            entry = session.exec(statement).one_or_none()
            return entry.value if entry else None

    def set_config_key(self, plugin_name: str, key: str, value: str) -> None:
        with self.session() as session:
            entry = session.exec(
                select(ConfigEntry).where(
                    ConfigEntry.plugin == plugin_name,
                    ConfigEntry.key == key,
                )
            ).one_or_none()
            if not entry:
                entry = ConfigEntry(plugin=plugin_name, key=key)
            entry.value = value
            session.add(entry)
            session.commit()

    def alembic_upgrade(self) -> None:
        config_file = Path(__file__).parent / "alembic.ini"
        alembic_cfg = Config(str(config_file))
        command.upgrade(alembic_cfg, "head")

    def add_files_to_queue(
        self, ursadb_id: str, file_paths: List[FileToQueueSchema]
    ):
        with self.session() as session:
            session.bulk_insert_mappings(
                QueuedFile,
                [
                    {
                        "ursadb_id": ursadb_id,
                        "path": file.path,
                        "index_types": file.index_types,
                        "tags": file.tags,
                    }
                    for file in file_paths
                ],
            )
            session.commit()

    def get_queue_info(self, ursadb_id: str) -> QueueStatusDatabaseSchema:
        with self.session() as session:
            query = select(  # type: ignore
                func.count(QueuedFile.id),
                func.min(QueuedFile.created_at),
                func.max(QueuedFile.created_at),
            ).where(QueuedFile.ursadb_id == ursadb_id)
            queue_info = session.exec(query).one()

        return QueueStatusDatabaseSchema(
            size=queue_info[0],
            oldest_file=queue_info[1],
            newest_file=queue_info[2],
        )

    def delete_queued_files(self, ursadb_id: str) -> None:
        with self.session() as session:
            session.query(QueuedFile).filter_by(ursadb_id=ursadb_id).delete()
            session.commit()

    def get_pending_files(
        self, ursadb_id: str, limit: int
    ) -> List[QueuedFile]:
        # We can only batch files with the same tags and index types, so first find
        # the biggest group of files waiting to be indexed:
        # Then return files from that group.
        with self.session() as session:
            now = self._clock(session)
            group = session.execute(
                select(pending_group_query(ursadb_id, now))
            ).first()
            if not group:
                return []

            files = session.exec(
                select(QueuedFile)
                .where(
                    QueuedFile.ursadb_id == ursadb_id,
                    QueuedFile.index_types == group.index_types,
                    QueuedFile.tags == group.tags,
                    not_held_back(now),
                )
                .order_by(col(QueuedFile.id))
                .limit(limit)
            ).all()

            return files

    def hold_back_pending(self, files: list[QueuedFile], seconds: int) -> None:
        """Leave files in the queue, but out of the indexer's way for a
        while: it could not index them yet."""
        ids = [f.id for f in files]
        with self.session() as session:
            session.execute(
                update(QueuedFile)
                .where(QueuedFile.id.in_(ids))  # type: ignore
                .values(held_until=self._clock(session) + seconds)
            )
            session.commit()

    def searches_running(self, ursadb_id: str) -> bool:
        """Is a search on this ursadb under way, or waiting for its next
        attempt? Its datasets are pinned by id, and compaction replaces
        datasets by new ones: the search could not finish."""
        with self.session() as session:
            return (
                session.exec(
                    select(Job.internal_id)
                    .join(JobAgent, JobAgent.job_id == Job.internal_id)
                    .join(AgentGroup, AgentGroup.id == JobAgent.agent_id)
                    .where(AgentGroup.name == ursadb_id)
                    .where(not_(Job.livehunt))
                    .where(unfinished())
                    .limit(1)
                ).first()
                is not None
            )

    def remove_from_pending(self, files: list[QueuedFile]) -> None:
        ids = [f.id for f in files]
        with self.session() as session:
            session.execute(
                delete(QueuedFile).where(
                    QueuedFile.id.in_(ids),  # type: ignore
                )
            )
            session.commit()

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
                sa_select(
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
        """The files in the current s2 generation of each worker group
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
        entries: List[Tuple[str, List[str]]],
        sources: Optional[Dict[str, str]] = None,
    ) -> List[int]:
        """Add (path, taints) files to the group's s2 catalog; `sources`
        maps the paths that are stored samples to the paths they were
        added from. Gives their catalog ids, which commit in the order
        they are handed out."""
        sources = sources or {}
        rows = [
            CatalogFile(
                agent_group=agent_group,
                path=path,
                taints=taints,
                source=sources.get(path),
                size=samples.scan_size(fs_path(path), path in sources),
            )
            for path, taints in entries
        ]
        with self.session() as session:
            self._synchronous(session)
            session.execute(
                text("SELECT pg_advisory_xact_lock(:key)"),
                {"key": indexbackend.CATALOG_LOCK},
            )
            session.add_all(rows)
            session.flush()
            ids = [int(row.id) for row in rows if row.id is not None]
            if rows:
                self._notify(session)
            session.commit()
        return ids

    def stored_sources(
        self, paths: List[str], agent_group: Optional[str] = None
    ) -> Dict[str, str]:
        """The paths, of `paths`, that are stored samples in the catalog
        (of `agent_group`, or any), with the paths they were added from."""
        query = select(CatalogFile.path, CatalogFile.source).where(
            col(CatalogFile.source).is_not(None),
            col(CatalogFile.path).in_(paths),
        )
        if agent_group is not None:
            query = query.where(CatalogFile.agent_group == agent_group)
        with self.session() as session:
            return {p: s for p, s in session.exec(query) if s is not None}

    @staticmethod
    def catalog_mismatch(
        session: Session, agent_group: str, watermark: int, ids: Any
    ) -> Optional[int]:
        """The first id where sorted `ids` and the group's catalog ids up
        to `watermark` differ, or None when they are equal. Streams the
        catalog in id order."""
        rows = session.connection().execute(
            text(
                "SELECT id FROM catalogfile"
                " WHERE agent_group = :group AND id <= :watermark"
                " ORDER BY id"
            ).execution_options(
                stream_results=True, max_row_buffer=indexbackend.ID_CHUNK
            ),
            {"group": agent_group, "watermark": watermark},
        )
        try:
            for held, known in zip_longest(ids, (row[0] for row in rows)):
                if held != known:
                    return min(i for i in (held, known) if i is not None)
        finally:
            rows.close()
        return None

    def publish_generation(
        self,
        agent_group: str,
        watermark: int,
        base_segments: Sequence[str | Path | SegmentSpec],
        delta_segments: Sequence[str | Path | SegmentSpec] = (),
        expected: Optional[int] = None,
    ) -> IndexGeneration:
        """Make the given segments the group's current generation. Each
        segment is verified here, once; searches trust it after that.
        Refuses segments that do not hold exactly the group's catalog ids
        up to `watermark`, each once, and a watermark that goes back or
        past the catalog, since a later catalog id could then fall below
        it. With `expected` (a generation id, or 0 for none), refuses
        unless that generation is still current, and trusts a segment
        given as the same SegmentSpec as in its manifest without hashing
        it again."""
        trusted = set()
        if expected:
            with self.session() as session:
                prior = session.get(IndexGeneration, expected)
                if prior is not None:
                    specs = indexbackend.parse_manifest(prior.manifest)
                    trusted = {s for s in specs if s.size is not None}
        manifest: Dict[str, Any] = {"version": indexbackend.MANIFEST_VERSION}
        segments, held = [], 0
        for field, items in (
            ("base_segments", base_segments),
            ("delta_segments", delta_segments),
        ):
            manifest[field] = []
            for item in items:
                if isinstance(item, SegmentSpec) and item in trusted:
                    entry = item._asdict()
                    segment = indexbackend.open_segment(item)
                else:
                    path = item.path if isinstance(item, SegmentSpec) else item
                    _make_read_only(path)
                    entry, segment = indexbackend.verify_segment(path)
                manifest[field].append(entry)
                segments.append(segment)
                held += segment.file_count
        # Segments are immutable, so select all ids before taking the
        # global catalog lock to avoid stalling catalog inserts.
        ids, complete = indexbackend.s2py(
            "select", lambda m: m.select(segments, '"all"')
        )
        if not complete or held != len(ids):
            raise indexbackend.BackendError(
                f"The segments hold {held} files, {len(ids)} distinct"
            )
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
            first = self.catalog_mismatch(session, agent_group, watermark, ids)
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
                previous=current.generation if current is not None else None,
                current=True,
            )
            session.add(gen)
            session.commit()
            session.refresh(gen)
            return gen
