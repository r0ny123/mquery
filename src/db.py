from alembic.config import Config
from alembic import command
from pathlib import Path
from collections import defaultdict
from contextlib import contextmanager
from typing import List, NamedTuple, Optional, Dict, Any, Tuple
from time import time, time_ns
import hashlib
import json
import logging
import secrets
import string
from enum import Enum, auto
from sqlalchemy import case, func, insert, not_, or_, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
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
from .models.yarax import YaraxJob
from .schema import (
    MatchesSchema,
    ConfigSchema,
    FileToQueueSchema,
    QueueStatusDatabaseSchema,
)
from .config import app_config
from .lib.ursadb import QuarantinedDatasetsError, UrsaDb
from . import jobqueue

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


def manifest_digest(files: List[str]) -> str:
    return hashlib.sha256(
        "\n".join(files).encode("utf-8", "surrogateescape")
    ).hexdigest()


class Claim(NamedTuple):
    """A step this worker now holds, and what it needs to run it."""

    job: Job
    attempt_no: int
    token: str
    endpoint: Optional[str]
    dataset_pk: int
    dataset_id: str
    part: int
    count: int
    expected: Optional[int]
    timeout: int
    files: Optional[List[str]] = None
    start: Optional[int] = None
    manifest_sha256: Optional[str] = None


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
        for job in jobs:
            session.expunge(job)
            job.files_in_progress = held.get(job.internal_id, 0)  # type: ignore

    def get_job(self, job: JobId) -> Job:
        """Retrieves a job from the database."""
        with self.session() as session:
            found = self.__get_job(session, job)
            self._with_progress(session, [found])
            return found

    def get_valid_jobs(self, username_filter: Optional[str]) -> List[Job]:
        """Retrieves valid (accessible) jobs from the database."""
        with self.session() as session:
            query = select(Job).order_by(col(Job.submitted).desc())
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

    def job_contains(self, job: JobId, ordinal: int, file_path: str) -> bool:
        """Make sure that the file path is in the job results."""
        with self.session() as session:
            job_object = self.__get_job(session, job)
            statement = select(Match).where(
                and_(Match.job == job_object, Match.file == file_path)
            )
            entry = session.exec(statement).one_or_none()
            return entry is not None

    def _clock(self, session: Session) -> int:
        """The time claims are measured by: the database's own clock, so
        that workers and watchdogs on different hosts agree on it."""
        if self.engine.dialect.name == "postgresql":
            return session.execute(
                text(
                    "SELECT CAST(EXTRACT(EPOCH FROM clock_timestamp()) AS BIGINT)"
                )
            ).scalar_one()
        return int(time())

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

    def _postgres(self) -> bool:
        return self.engine.dialect.name == "postgresql"

    def _synchronous(self, session: Session, on: bool = True) -> None:
        """Results wait for the disk. A lease or a heartbeat need not: if
        the database loses one in a crash, the step is simply queued (or
        due) again, and the worker's result is refused by the fence."""
        if self._postgres():
            value = "on" if on else "off"
            session.execute(text(f"SET LOCAL synchronous_commit = {value}"))

    def _notify(self, session: Session) -> None:
        """Wake idle workers once this transaction commits."""
        if self._postgres():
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
        """Call under the job lock, or within the admission transaction."""
        if (
            job.status != JobStatus.processing
            or job.datasets_left
            or job.files_errored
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
        if dataset_count == job.total_datasets:
            job.status = JobStatus.done
            job.finished = int(time())

    def _end_steps(self, session: Session, job: Job, state: str) -> None:
        """Take every unfinished step of the search out of the queue and
        out of its workers' hands."""
        session.execute(
            update(JobDelivery)
            .where(JobDelivery.job_id == job.internal_id)
            .where(
                col(JobDelivery.state).in_([STAGED, WAITING, QUEUED, CLAIMED])
            )
            .values(state=state, lease_until=None, deadline=None)
            .execution_options(synchronize_session=False)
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

    @staticmethod
    def _token(job: Job, dataset_pk: Optional[int], part: int) -> str:
        return (
            f"mquery-{job.id}-{job.attempt_no}-{dataset_pk}-{part}-"
            f"{secrets.token_hex(4)}"
        )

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
            count=count,
            token=self._token(job, dataset.id, part),
            timeout=app_config.queue.job_timeout,
            queued_at=now,
            issued_at=now,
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

    def _pick(self, session: Session, group: str) -> Optional[JobDelivery]:
        """The first queued step for the group that nobody has locked."""
        agent_id = (
            select(AgentGroup.id)
            .where(AgentGroup.name == group)
            .scalar_subquery()
        )
        pick = (
            select(JobDelivery)
            .join(Job, Job.internal_id == JobDelivery.job_id)
            .where(JobDelivery.agent_id == agent_id)
            .where(JobDelivery.state == QUEUED)
            .where(Job.status == JobStatus.processing)
            .order_by(col(JobDelivery.queued_at), col(JobDelivery.id))
            .limit(1)
            .execution_options(populate_existing=True)
        )
        if self._postgres():
            pick = pick.with_for_update(
                of=JobDelivery,
                skip_locked=True,  # type: ignore
            )
        return session.exec(pick).first()

    # Take the first queued step of the group in one statement. The token
    # names the step and its lease, so no two leases ever share one.
    LEASE = text(
        """
        WITH pick AS (
            SELECT d.id FROM jobdelivery d
            JOIN job j ON j.internal_id = d.job_id
            WHERE d.agent_id = (SELECT id FROM agentgroup WHERE name = :group)
              AND d.state = 'queued' AND j.status = 'processing'
            ORDER BY d.queued_at, d.id
            LIMIT 1
            FOR UPDATE OF d SKIP LOCKED
        )
        UPDATE jobdelivery d SET
            state = 'claimed',
            attempts = d.attempts + 1,
            token = 'mquery-' || d.id || '-' || (d.attempts + 1) || '-' || :nonce,
            deadline = :now + d.timeout + :margin,
            lease_until = LEAST(:now + d.timeout + :margin, :now + :lease)
        FROM pick WHERE d.id = pick.id
        RETURNING d.id
        """
    )

    def lease(self, group: str) -> Optional[Claim]:
        """Take the first queued step of a running search for this worker
        group, or None when there is none. Workers that ask at the same
        time get different steps (SKIP LOCKED); without Postgres a
        conditional update does the same for one process at a time.

        The step gets a fresh token, a lease that the worker's heartbeat
        has to keep extending, and a deadline. Nothing may be asked of
        ursadb before this returns a claim."""
        with self.session() as session:
            self._synchronous(session, on=False)
            now = self._clock(session)
            if self._postgres():
                step_id = session.execute(
                    self.LEASE,
                    dict(
                        group=group,
                        now=now,
                        margin=CLAIM_MARGIN,
                        lease=lease_seconds(),
                        nonce=secrets.token_hex(4),
                    ),
                ).scalar()
            else:
                step_id = self._lease_compare_and_swap(session, group, now)
            if step_id is None:
                return None
            row = session.exec(
                select(JobDelivery, Job, JobDataset, JobAgent.ursadb_url)
                .select_from(JobDelivery)
                .join(JobDataset, JobDataset.id == JobDelivery.dataset_id)
                .join(JobAgent, JobAgent.id == JobDataset.job_agent_id)
                .join(Job, Job.internal_id == JobAgent.job_id)
                .where(JobDelivery.id == step_id)
                .execution_options(populate_existing=True)
            ).one()
            step, job, dataset, endpoint = row
            claim = Claim(
                job=job,
                attempt_no=job.attempt_no,
                token=step.token,
                endpoint=endpoint,
                dataset_pk=dataset.id,  # type: ignore
                dataset_id=dataset.dataset_id,
                part=step.part,
                count=step.count,
                expected=dataset.expected,
                files=step.files,
                start=step.start_offset,
                manifest_sha256=step.manifest_sha256,
                timeout=step.timeout,
            )
            # Keep what was loaded: the commit would expire it.
            session.expunge(job)
            session.commit()
            return claim

    def _lease_compare_and_swap(
        self, session: Session, group: str, now: int
    ) -> Optional[int]:
        """The lease without SKIP LOCKED: read the oldest queued step,
        and take it only if it is still queued."""
        for _ in range(10):
            step = self._pick(session, group)
            if step is None:
                return None
            deadline = now + step.timeout + CLAIM_MARGIN
            attempts = step.attempts + 1
            taken = session.execute(
                update(JobDelivery)
                .where(JobDelivery.id == step.id)
                .where(JobDelivery.state == QUEUED)
                .values(
                    state=CLAIMED,
                    token=f"mquery-{step.id}-{attempts}-"
                    f"{secrets.token_hex(4)}",
                    attempts=attempts,
                    deadline=deadline,
                    lease_until=min(deadline, now + lease_seconds()),
                )
                .execution_options(synchronize_session=False)
            )
            if taken.rowcount == 1:  # type: ignore
                return step.id
            session.rollback()
        return None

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

    def _expire(
        self, session: Session, job: Job, step: JobDelivery, now: int
    ) -> None:
        """A lease ran out: its worker is gone or too slow. The step goes
        back to the queue, where any worker can take it, unless it has
        lost its worker too often already. Call under the job lock."""
        step.lease_until = step.deadline = None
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
        step.issued_at = now
        self._notify(session)

    def _claimed(
        self,
        session: Session,
        job_id: JobId,
        token: str,
        on_time: bool = False,
    ) -> Optional[tuple[Job, JobDelivery, JobDataset]]:
        """The job, step and dataset of a lease that still stands.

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

    def _check_files_limit(self, job: Job, expected: int) -> None:
        total = job.total_files + expected
        if job.files_limit and total > job.files_limit:
            raise PermanentSearchError(
                f"Too many candidates after prefiltering (limit: {job.files_limit}). "
                "Try a more precise query."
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
            claimed = self._claimed(session, job_id, token, on_time=True)
            if claimed is None:
                return False
            job, step, dataset = claimed
            if step.part != SELECT_PART or dataset.expected is not None:
                raise RuntimeError("Not a pending dataset select")
            self._check_files_limit(job, expected)
            if not files or start + len(files) > expected:
                raise RuntimeError("Invalid ursadb batch range")
            if start == 0:
                session.execute(
                    delete(JobDelivery)
                    .where(JobDelivery.dataset_id == dataset.id)
                    .where(JobDelivery.state == STAGED)
                    .where(not_(col(JobDelivery.token).like(token + ":%")))
                    .execution_options(synchronize_session=False)
                )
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
                        count=len(names),
                        token=f"{token}:{part}",
                        timeout=step.timeout,
                        state=STAGED,
                        queued_at=now,
                        issued_at=now,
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
        self, job_id: JobId, token: str, iterator: str, expected: int
    ) -> bool:
        """The select has read its iterator to the end and staged every
        candidate: queue its first BATCH_WINDOW batches (the rest wait
        behind them), and the group's next select."""
        with self.session() as session:
            claimed = self._claimed(session, job_id, token, on_time=True)
            if claimed is None:
                return False
            job, step, dataset = claimed
            now = self._clock(session)
            if step.part != SELECT_PART or dataset.expected is not None:
                raise RuntimeError("Not a pending dataset select")
            self._check_files_limit(job, expected)
            mine = and_(
                JobDelivery.dataset_id == dataset.id,
                JobDelivery.state == STAGED,
                col(JobDelivery.token).like(token + ":%"),
            )
            session.execute(
                delete(JobDelivery)
                .where(JobDelivery.dataset_id == dataset.id)
                .where(JobDelivery.state == STAGED)
                .where(not_(col(JobDelivery.token).like(token + ":%")))
                .execution_options(synchronize_session=False)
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
                    issued_at=now,
                )
                .execution_options(synchronize_session=False)
            )
            job.total_files += expected
            job.last_progress = now
            dataset.iterator = iterator
            dataset.expected = expected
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

    def _insert_matches(
        self, session: Session, job: Job, matches: List[Match]
    ) -> int:
        """Add a batch's matches in one statement, each file once per
        job. Returns how many are new."""
        table = Match.__table__  # type: ignore
        rows = []
        seen = set()
        for match in matches:
            if match.file in seen:
                continue
            seen.add(match.file)
            rows.append(
                dict(
                    job_id=job.internal_id,
                    file=match.file,
                    meta=match.meta,
                    matches=match.matches,
                    context=match.context,
                )
            )
        if not rows:
            return 0
        if self._postgres():
            statement = (
                pg_insert(table)
                .values(rows)
                .on_conflict_do_nothing(
                    index_elements=[table.c.job_id, func.md5(table.c.file)]
                )
                .returning(table.c.id)
            )
            return len(session.execute(statement).all())
        known = set(
            session.exec(
                select(Match.file)
                .where(Match.job_id == job.internal_id)
                .where(col(Match.file).in_(list(seen)))
            ).all()
        )
        rows = [row for row in rows if row["file"] not in known]
        if rows:
            session.execute(insert(table), rows)
        return len(rows)

    # A batch result in two statements for the case where everything
    # checks out: take the job lock, then record. Anything else (a lease
    # that ran out, a bad range, a limit) finds no row and goes the long
    # way, which says what is wrong. The lock must be its own statement:
    # a statement sees the database as it was when it started, so one
    # that waited for the lock would not see what the holder changed
    # (a lease it took back, say).
    ACKNOWLEDGE_LOCK = text(
        """
        SELECT internal_id FROM job
        WHERE id = :job AND status = 'processing'
          AND files_processed + :scanned <= :yara_limit
          AND files_matched + :found <= :match_limit
        FOR UPDATE
        """
    )
    ACKNOWLEDGE = text(
        """
        WITH step AS (
            SELECT d.id, d.job_id, d.dataset_id, d.count FROM jobdelivery d
            WHERE d.job_id = :internal_id AND d.token = :token
              AND d.state = 'claimed' AND d.lease_until > :now
              AND d.part >= 0 AND d.start_offset = :start
              AND d.end_offset = :end AND d.count = :end - :start
              AND d.manifest_sha256 = :manifest
              AND :filtered BETWEEN 0 AND d.count
            FOR UPDATE OF d
        ), added AS (
            INSERT INTO match (job_id, file, meta, matches, context)
            SELECT step.job_id, m.file, m.meta, m.matches, m.context
            FROM step, json_to_recordset(CAST(:matches AS json))
                AS m(file text, meta json, matches text[], context json)
            ON CONFLICT (job_id, md5(file)) DO NOTHING
            RETURNING 1
        ), done AS (
            UPDATE jobdelivery d
            SET state = 'done', lease_until = NULL, deadline = NULL,
                filtered = :filtered, matched = (SELECT count(*) FROM added),
                exceptions = CAST(:exceptions AS json)
            FROM step WHERE d.id = step.id
            RETURNING d.id
        ), promoted AS (
            UPDATE jobdelivery w SET state = 'queued', queued_at = :now,
                issued_at = :now
            FROM step WHERE w.id = (
                SELECT x.id FROM jobdelivery x
                WHERE x.dataset_id = step.dataset_id AND x.state = 'waiting'
                ORDER BY x.part LIMIT 1
            )
            RETURNING w.id
        ), dataset AS (
            UPDATE jobdataset s SET covered = s.covered + step.count
            FROM step WHERE s.id = step.dataset_id
            RETURNING s.covered, s.expected
        ), counters AS (
            UPDATE job SET
                files_processed = files_processed + :scanned,
                files_filtered = files_filtered + :filtered,
                files_matched = files_matched + (SELECT count(*) FROM added),
                last_progress = :now
            FROM step WHERE job.internal_id = step.job_id
            RETURNING files_processed + files_filtered = total_files
        )
        SELECT (SELECT count(*) FROM done), dataset.covered = dataset.expected,
               (SELECT * FROM counters)
        FROM dataset
        """
    )

    def _acknowledge_fast(
        self,
        session: Session,
        job_id: JobId,
        token: str,
        start: int,
        end: int,
        manifest_sha256: str,
        matches: List[Match],
        filtered: int,
        exceptions: Optional[List[Any]],
    ) -> bool:
        self._synchronous(session)
        unlimited = 2**62
        limits = dict(
            job=job_id,
            scanned=end - start - filtered,
            found=len(matches),
            yara_limit=app_config.mquery.yara_limit or unlimited,
            match_limit=app_config.mquery.match_limit or unlimited,
        )
        internal_id = session.execute(self.ACKNOWLEDGE_LOCK, limits).scalar()
        if internal_id is None:
            return False
        now = self._clock(session)
        rows = [
            dict(
                file=match.file,
                meta=match.meta,
                matches=match.matches,
                context=match.context,
            )
            for match in matches
        ]
        found = session.execute(
            self.ACKNOWLEDGE,
            dict(
                internal_id=internal_id,
                token=token,
                now=now,
                start=start,
                end=end,
                manifest=manifest_sha256,
                filtered=filtered,
                scanned=end - start - filtered,
                matches=json.dumps(rows),
                exceptions=json.dumps(exceptions) if exceptions else None,
            ),
        ).first()
        if found is None or found[0] != 1:
            return False
        _, drained, complete = found
        if drained or complete:
            # The rare end of a dataset or of the search: the long way.
            job = session.exec(select(Job).where(Job.id == job_id)).one()
            if drained:
                dataset = session.exec(
                    select(JobDataset)
                    .join(JobDelivery, JobDelivery.dataset_id == JobDataset.id)
                    .where(JobDelivery.token == token)
                ).one()
                self._dataset_drained(session, job, dataset)
            session.flush()
            self._finalize(session, job)
        session.commit()
        return True

    def acknowledge_batch(
        self,
        job_id: JobId,
        token: str,
        start: int,
        end: int,
        manifest_sha256: str,
        matches: List[Match],
        filtered: int,
        exceptions: Optional[List[Any]] = None,
    ) -> bool:
        """Record the outcome of a batch: its matches, its counts and the
        files that were not plainly scanned, all or nothing, for the
        lease's holder only."""
        if self._postgres():
            with self.session() as session:
                if self._acknowledge_fast(
                    session,
                    job_id,
                    token,
                    start,
                    end,
                    manifest_sha256,
                    matches,
                    filtered,
                    exceptions,
                ):
                    return True
        with self.session() as session:
            claimed = self._claimed(session, job_id, token, on_time=True)
            if claimed is None:
                return False
            job, step, dataset = claimed
            now = self._clock(session)
            count = end - start
            if (
                step.part == SELECT_PART
                or dataset.expected is None
                or not 0 <= start < end <= dataset.expected
                or (start, end) != (step.start_offset, step.end_offset)
                or count != step.count
            ):
                raise RuntimeError("Invalid ursadb batch range")
            if manifest_sha256 != step.manifest_sha256:
                raise RuntimeError("Batch names differ from the queued ones")
            if not 0 <= filtered <= count:
                raise RuntimeError("Invalid count of filtered files")

            scanned = count - filtered
            yara_limit = app_config.mquery.yara_limit
            if yara_limit and job.files_processed + scanned > yara_limit:
                raise PermanentSearchError(
                    f"Configured YARA scan limit of {yara_limit} exceeded"
                )
            match_limit = app_config.mquery.match_limit
            if match_limit and job.files_matched + len(matches) > match_limit:
                raise PermanentSearchError(
                    f"Search stopped at its limit of {match_limit} matches"
                )

            added = self._insert_matches(session, job, matches)
            step.state = DONE
            step.lease_until = step.deadline = None
            step.filtered = filtered
            step.matched = added
            step.exceptions = list(exceptions or []) or None
            job.files_processed += scanned
            job.files_filtered += filtered
            job.files_matched += added
            job.last_progress = now
            dataset.covered += count
            self._queue_next(session, dataset, now)
            # Disjoint ranges contained in [0, expected) tile it exactly
            # when their total length is expected, in any arrival order.
            if dataset.covered == dataset.expected:
                self._dataset_drained(session, job, dataset)
            session.flush()
            self._finalize(session, job)
            session.commit()
        return True

    def _queue_next(
        self, session: Session, dataset: JobDataset, now: int
    ) -> None:
        """A batch of the dataset is done: the next one waiting behind
        the window joins the queue, at its end."""
        following = session.exec(
            select(JobDelivery)
            .where(JobDelivery.dataset_id == dataset.id)
            .where(JobDelivery.state == WAITING)
            .order_by(col(JobDelivery.part))
            .limit(1)
        ).first()
        if following is not None:
            following.state = QUEUED
            following.queued_at = following.issued_at = now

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
        job.datasets_left = job.total_datasets = total
        job.agents_left = sum(bool(ids) for ids in pins.values())
        session.flush()
        for binding_id in sorted(pins):
            self._reserve_next_select(session, job, binding_id, now)
        session.flush()
        self._finalize(session, job)

    def _give_up(self, job_id: JobId, now: int, reason: str) -> None:
        """End a search that waits for a retry for good."""
        with self.session() as session:
            job = self._job_for_update(session, job_id)
            if job is not None and job.status == JobStatus.incomplete:
                job.error = reason
                job.retry_at = None
                job.finished = now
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
        lists now.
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
            queue_wait = app_config.queue.wait
            idle = []
            if queue_wait > 0:
                idle = session.exec(
                    select(Job.id).where(
                        Job.status == JobStatus.processing,
                        col(Job.last_progress) <= now - queue_wait,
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
                if (
                    job is None
                    or job.status != JobStatus.processing
                    or job.last_progress is None
                    or job.last_progress > now - queue_wait
                    or session.exec(
                        self._deliveries(job)
                        .where(JobDelivery.state == CLAIMED)
                        .limit(1)
                    ).first()
                    is not None
                ):
                    continue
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
        taints: List[str],
        agents: Dict[str, AgentGroup],
        ursadb_query: str,
        required_plugins: List[str],
        yarax_ruleset: Optional[int] = None,
        yarax_unavailable: Optional[str] = None,
        yarax_translator: Optional[Dict[str, Any]] = None,
    ) -> JobId:
        """Pin submission-time coverage and queue the first selects, in one
        transaction.

        Job ids double as the only handle to a job's results, so they come
        from the OS CSPRNG, not the seeded `random` module.
        """
        if not agents:
            raise SearchTopologyError("No worker groups are registered")

        # Before the datasets are listed: whatever is written to a file
        # from here on is not what those datasets describe.
        pinned_ns = time_ns()
        pinned = {}
        for group, agent in agents.items():
            try:
                # Raises when ursadb has quarantined datasets: a search
                # that cannot cover them must not be admitted as complete.
                pinned[group] = UrsaDb(agent.ursadb_url).searchable_datasets(
                    taints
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
        total = sum(len(ids) for ids in pinned.values())
        with self.session() as session:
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
                pinned_ns=pinned_ns,
                files_limit=files_limit,
                reference=reference,
                files_in_progress=0,
                files_processed=0,
                files_matched=0,
                files_errored=0,
                total_files=0,
                agents_left=sum(bool(ids) for ids in pinned.values()),
                datasets_left=total,
                total_datasets=total,
                taints=taints,
            )
            session.add(obj)
            session.flush()
            if (
                yarax_ruleset is not None
                or yarax_unavailable
                or yarax_translator
            ):
                # Tie the job to the exact YARA-X compile it was admitted
                # with (or note that there is none) and to the query the
                # translator made for it, in the same commit that
                # creates it.
                session.add(
                    YaraxJob(
                        job_id=obj.internal_id,
                        ruleset_id=yarax_ruleset,
                        unavailable=yarax_unavailable,
                        **(yarax_translator or {}),
                    )
                )
            for group, agent in agents.items():
                binding = JobAgent(
                    job_id=obj.internal_id,
                    agent_id=agent.id,
                    ursadb_url=agent.ursadb_url,
                )
                session.add(binding)
                session.flush()
                for dataset_id in pinned[group]:
                    session.add(
                        JobDataset(
                            job_agent_id=binding.id, dataset_id=dataset_id
                        )
                    )
                self._reserve_next_select(session, obj, binding.id, now)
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
            return MatchesSchema(
                job=job, matches=matches, next_cursor=next_cursor
            )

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
            "auth_default_roles": "Roles assigned to everyone - including anonymous users (available roles: admin, user, nobody)",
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
                    .where(
                        or_(
                            Job.status == JobStatus.processing,
                            and_(
                                Job.status == JobStatus.incomplete,
                                col(Job.retry_at).is_not(None),
                            ),
                        )
                    )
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
