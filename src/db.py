from alembic.config import Config
from alembic import command
from pathlib import Path
from collections import defaultdict
from contextlib import contextmanager
from typing import List, NamedTuple, Optional, Dict, Any
from time import time, time_ns
import logging
import secrets
import string
from redis import StrictRedis
from enum import Enum, auto
from rq import Queue  # type: ignore
from rq.utils import as_text  # type: ignore
from rq.registry import StartedJobRegistry  # type: ignore
from sqlalchemy import func, or_, text, update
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
    CLAIMED,
    DONE,
    QUEUED,
    SELECT_PART,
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
from .lib.ursadb import UrsaDb

# "Magic" plugin name, used for configuration of mquery itself
MQUERY_PLUGIN_NAME = "Mquery"


class TaskType(Enum):
    SEARCH = "search"
    YARA = "yara"
    RELOAD = "reload"
    COMMAND = "command"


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
# Batches of one dataset that may be queued or running at once. The next
# one is queued when one of them is done.
BATCH_WINDOW = 128
# A queued step that is in no Redis queue for this long gets a new delivery.
HANDOFF_GRACE = 30
# A claimed step gets the RQ job timeout plus this many seconds.
CLAIM_MARGIN = 60
DEFAULT_STEP_TIMEOUT = 300


class SearchTopologyError(RuntimeError):
    pass


class PermanentSearchError(RuntimeError):
    pass


def step_timeout() -> int:
    """Seconds one search step may run. RQ takes a timeout of -1 for "no
    limit", but a claim has to run out at some point, so a search step
    always gets a finite one. It is written down with the step when that
    is reserved, and both RQ and the claim take it from there: a worker
    whose own setting differs still gets the time RQ gives it."""
    timeout = app_config.rq.job_timeout
    return timeout if timeout > 0 else DEFAULT_STEP_TIMEOUT


class Claim(NamedTuple):
    """A step this worker now owns, and what it needs to run it."""

    job: Job
    attempt_no: int
    token: str
    endpoint: Optional[str]
    dataset_pk: int
    dataset_id: str
    part: int
    count: int
    iterator: Optional[str]
    expected: Optional[int]


def batch_count(expected: int, part: int) -> int:
    return min(BATCH_SIZE, expected - part * BATCH_SIZE)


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
    def __init__(self, redis_host: str, redis_port: int) -> None:
        self.redis: Any = StrictRedis(
            host=redis_host,
            port=redis_port,
            socket_timeout=5,
            socket_connect_timeout=5,
        )
        self.engine = create_engine(app_config.database.url)

    @property
    def config(self):
        return UserModelConfig(self)

    @contextmanager
    def session(self):
        with Session(self.engine) as session:
            yield session

    def cancel_job(self, job_id: JobId) -> None:
        """Cancel an active search or a pending retry."""
        with self.session() as session:
            job = self._job_for_update(session, job_id)
            if job is not None and job.finished is None:
                job.status = JobStatus.cancelled
                job.finished = int(time())
                job.retry_at = None
                job.error = None
                job.files_in_progress = 0
                session.commit()

    def __get_job(self, session: Session, job: JobId) -> Job:
        """Internal helper to get a job from the database."""
        return session.exec(select(Job).where(Job.id == job)).one()

    def get_job(self, job: JobId) -> Job:
        """Retrieves a job from the database."""
        with self.session() as session:
            return self.__get_job(session, job)

    def get_valid_jobs(self, username_filter: Optional[str]) -> List[Job]:
        """Retrieves valid (accessible) jobs from the database."""
        with self.session() as session:
            query = select(Job).order_by(col(Job.submitted).desc())
            if username_filter:
                query = query.where(Job.rule_author == username_filter)
            return session.exec(query).all()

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
        if self.engine.dialect.name == "postgresql":
            session.execute(text("SET LOCAL synchronous_commit = on"))
        return session.exec(
            select(Job).where(Job.id == job_id).with_for_update()
        ).one_or_none()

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
        return (
            select(JobDelivery)
            .join(JobDataset, JobDataset.id == JobDelivery.dataset_id)
            .join(JobAgent, JobAgent.id == JobDataset.job_agent_id)
            .where(JobAgent.job_id == job.internal_id)
        )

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
            job.files_in_progress = 0
            job.finished = int(time())

    def _dataset_drained(
        self, session: Session, job: Job, dataset: JobDataset, now: int
    ) -> Optional[JobDelivery]:
        """Count a dataset as covered and reserve the select of the
        group's next one. Not earlier: ursadb drops an iterator nobody
        reads, so one made while this dataset still had files to scan
        could be gone by the time its turn comes."""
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
        return self._reserve_next_select(
            session, job, dataset.job_agent_id, now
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
        """Write down a step before it is queued, with the id its
        delivery will carry."""
        token = (
            f"mquery-{job.id}-{job.attempt_no}-{dataset.id}-{part}-"
            f"{secrets.token_hex(4)}"
        )
        step = JobDelivery(
            dataset_id=dataset.id,
            part=part,
            count=count,
            token=token,
            timeout=step_timeout(),
            queued_at=now,
            issued_at=now,
        )
        session.add(step)
        return step

    def _reserve_next_select(
        self, session: Session, job: Job, job_agent_id: int, now: int
    ) -> Optional[JobDelivery]:
        """The select of the group's next dataset that has none yet."""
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

    def _reserve_next_batch(
        self, session: Session, job: Job, dataset: JobDataset, now: int
    ) -> Optional[JobDelivery]:
        assert dataset.expected is not None
        session.flush()
        last = session.exec(
            select(JobDelivery.part)
            .where(JobDelivery.dataset_id == dataset.id)
            .order_by(col(JobDelivery.part).desc())
            .limit(1)
        ).first()
        part = 0 if last is None or last < 0 else last + 1
        if part * BATCH_SIZE >= dataset.expected:
            return None
        return self._reserve(
            session,
            job,
            dataset,
            part,
            batch_count(dataset.expected, part),
            now,
        )

    def _publish(self, steps: List[tuple[str, JobId, str, bool, int]]) -> None:
        """Queue reserved steps: (group, job, token, is it a select, its
        timeout). Losing one here is fine, the watchdog queues it again."""
        from . import tasks

        for group, job_id, token, is_select, timeout in steps:
            try:
                Queue(group, connection=self.redis).enqueue(
                    tasks.query_ursadb if is_select else tasks.run_yara_batch,
                    job_id,
                    token,
                    job_id=token,
                    job_timeout=timeout,
                )
            except Exception:
                logging.exception("Could not queue search step %s", token)

    def publish_queued(self, job_id: JobId) -> None:
        """Queue every step of a search that waits for a worker. One that
        is in the queue already gets a second delivery, which finds its
        step taken and does nothing."""
        with self.session() as session:
            job = session.exec(select(Job).where(Job.id == job_id)).one()
            if job.status != JobStatus.processing:
                return
            steps = session.exec(
                self._deliveries(job).where(JobDelivery.state == QUEUED)
            ).all()
            publish = self._publishable(session, job, list(steps))
        self._publish(publish)

    def _publishable(
        self, session: Session, job: Job, steps: List[Optional[JobDelivery]]
    ) -> List[tuple[str, JobId, str, bool, int]]:
        """Call before the commit, while the rows are still loaded."""
        result = []
        for step in steps:
            if step is None:
                continue
            group = session.exec(
                select(AgentGroup.name)
                .join(JobAgent, JobAgent.agent_id == AgentGroup.id)
                .join(JobDataset, JobDataset.job_agent_id == JobAgent.id)
                .where(JobDataset.id == step.dataset_id)
            ).one()
            result.append(
                (
                    group,
                    job.id,
                    step.token,
                    step.part == SELECT_PART,
                    step.timeout,
                )
            )
        return result

    def claim_delivery(
        self, job_id: JobId, token: str, group: str
    ) -> Optional[Claim]:
        """Take the step `token` was queued for, or None when this
        delivery has no business running it: a repeat, one that was
        replaced, or one of an attempt that is over. Nothing may be asked
        of ursadb before this returns a claim."""
        with self.session() as session:
            job = self._job_for_update(session, job_id)
            now = self._clock(session)
            if job is None or job.status != JobStatus.processing:
                return None
            row = session.exec(
                select(JobDelivery, JobDataset, JobAgent.ursadb_url)
                .select_from(JobDelivery)
                .join(JobDataset, JobDataset.id == JobDelivery.dataset_id)
                .join(JobAgent, JobAgent.id == JobDataset.job_agent_id)
                .join(AgentGroup, AgentGroup.id == JobAgent.agent_id)
                .where(JobAgent.job_id == job.internal_id)
                .where(JobDelivery.token == token, AgentGroup.name == group)
            ).one_or_none()
            if row is None:
                return None
            step, dataset, endpoint = row
            if step.state != QUEUED:
                return None
            step.state = CLAIMED
            step.deadline = now + step.timeout + CLAIM_MARGIN
            job.files_in_progress += step.count
            job.last_progress = now
            attempt_no, part, count = job.attempt_no, step.part, step.count
            dataset_pk, dataset_id = dataset.id, dataset.dataset_id
            iterator, expected = dataset.iterator, dataset.expected
            session.commit()
            session.refresh(job)
            assert dataset_pk is not None
            return Claim(
                job=job,
                attempt_no=attempt_no,
                token=token,
                endpoint=endpoint,
                dataset_pk=dataset_pk,
                dataset_id=dataset_id,
                part=part,
                count=count,
                iterator=iterator,
                expected=expected,
            )

    def _claimed(
        self,
        session: Session,
        job_id: JobId,
        token: str,
        on_time: bool = False,
    ) -> Optional[tuple[Job, JobDelivery, JobDataset]]:
        """The job, step and dataset of a claim that still stands.

        With `on_time`, a claim past its deadline does not stand, and the
        attempt ends right here. Whether a late result counts must not
        depend on when the watchdog last looked."""
        job = self._job_for_update(session, job_id)
        if job is None or job.status != JobStatus.processing:
            return None
        row = session.exec(
            select(JobDelivery, JobDataset)
            .select_from(JobDelivery)
            .join(JobDataset, JobDataset.id == JobDelivery.dataset_id)
            .join(JobAgent, JobAgent.id == JobDataset.job_agent_id)
            .where(JobAgent.job_id == job.internal_id)
            .where(JobDelivery.token == token)
            .where(JobDelivery.state == CLAIMED)
        ).one_or_none()
        if row is None:
            return None
        step, dataset = row
        if on_time:
            now = self._clock(session)
            if step.deadline is None or step.deadline <= now:
                self._mark_incomplete(
                    job, "A search step finished after its claim ran out", now
                )
                session.commit()
                return None
        return job, step, dataset

    def delivery_done(self, token: str) -> bool:
        """Did the step of this delivery get recorded? This is how a
        worker finds out after a commit whose answer never arrived."""
        with self.session() as session:
            state = session.exec(
                select(JobDelivery.state).where(JobDelivery.token == token)
            ).one_or_none()
            return state == DONE

    def record_select(
        self, job_id: JobId, token: str, iterator: str, expected: int
    ) -> bool:
        with self.session() as session:
            claimed = self._claimed(session, job_id, token, on_time=True)
            if claimed is None:
                return False
            job, step, dataset = claimed
            now = self._clock(session)
            if step.part != SELECT_PART or dataset.expected is not None:
                raise RuntimeError("Not a pending dataset select")
            total = job.total_files + expected
            if job.files_limit and total > job.files_limit:
                raise PermanentSearchError(
                    f"Too many candidates after prefiltering (limit: {job.files_limit}). "
                    "Try a more precise query."
                )
            job.total_files = total
            job.last_progress = now
            dataset.iterator = iterator
            dataset.expected = expected
            step.state = DONE
            step.deadline = None
            steps: List[Optional[JobDelivery]] = []
            for _ in range(BATCH_WINDOW):
                batch = self._reserve_next_batch(session, job, dataset, now)
                if batch is None:
                    break
                steps.append(batch)
            if expected == 0:
                steps.append(self._dataset_drained(session, job, dataset, now))
            session.flush()
            self._finalize(session, job)
            publish = self._publishable(session, job, steps)
            session.commit()
        self._publish(publish)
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
    ) -> bool:
        """Record the outcome of a batch: its matches, its range and the
        job counters, all or nothing, for the claim's holder only."""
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
                or count != step.count
            ):
                raise RuntimeError("Invalid ursadb batch range")
            if not 0 <= filtered <= count:
                raise RuntimeError("Invalid count of filtered files")

            # Finished ranges don't overlap. The last one starting before
            # this end is enough to detect any overlap.
            previous_end = session.exec(
                select(JobDelivery.end_offset)
                .where(JobDelivery.dataset_id == dataset.id)
                .where(JobDelivery.state == DONE)
                .where(col(JobDelivery.start_offset) < end)
                .order_by(col(JobDelivery.start_offset).desc())
                .limit(1)
            ).first()
            if previous_end is not None and previous_end > start:
                raise RuntimeError("Overlapping ursadb cursor ranges")

            scanned = count - filtered
            yara_limit = app_config.mquery.yara_limit
            if yara_limit and job.files_processed + scanned > yara_limit:
                raise PermanentSearchError(
                    f"Configured YARA scan limit of {yara_limit} exceeded"
                )

            for match in matches:
                match.job = job
                session.add(match)
            step.state = DONE
            step.deadline = None
            step.start_offset = start
            step.end_offset = end
            step.manifest_sha256 = manifest_sha256
            step.filtered = filtered
            job.files_processed += scanned
            job.files_filtered += filtered
            job.files_in_progress = max(0, job.files_in_progress - count)
            job.files_matched += len(matches)
            job.last_progress = now
            dataset.covered += count
            steps = [self._reserve_next_batch(session, job, dataset, now)]
            # Disjoint ranges contained in [0, expected) tile it exactly
            # when their total length is expected, in any arrival order.
            if dataset.covered == dataset.expected:
                steps.append(self._dataset_drained(session, job, dataset, now))
            session.flush()
            self._finalize(session, job)
            publish = self._publishable(session, job, steps)
            session.commit()
        self._publish(publish)
        return True

    def _mark_incomplete(
        self,
        job: Job,
        reason: str,
        now: int,
        retryable: bool = True,
        scan_error: bool = False,
    ) -> None:
        job.status = JobStatus.incomplete
        job.error = reason
        job.files_in_progress = 0
        job.files_errored += int(scan_error)
        if retryable and job.attempt_no < MAX_SEARCH_ATTEMPTS:
            job.retry_at = now + job.attempt_no * SEARCH_RETRY_DELAY
        else:
            job.retry_at = None
            job.finished = now

    def fail_attempt(
        self,
        job_id: JobId,
        token: str,
        reason: str,
        *,
        retryable: bool = True,
        scan_error: bool = False,
    ) -> None:
        """A claimed step failed, so its attempt cannot finish. Only the
        claim's holder can say so: a stray delivery fails nothing."""
        with self.session() as session:
            claimed = self._claimed(session, job_id, token)
            if claimed is None:
                return
            self._mark_incomplete(
                claimed[0],
                reason,
                self._clock(session),
                retryable,
                scan_error,
            )
            session.commit()

    def _queued_in_redis(self, group: str) -> set[str]:
        """Ids of the deliveries of a group that Redis still holds: in
        the queue, between the queue and a worker, or with a worker."""
        queue = Queue(group, connection=self.redis)
        found = set(queue.get_job_ids())
        found.update(
            as_text(job_id)
            for job_id in self.redis.lrange(
                queue.intermediate_queue_key, 0, -1
            )
        )
        found.update(StartedJobRegistry(queue=queue).get_job_ids())
        return found

    def _restart(self, session: Session, job: Job, now: int) -> list:
        """Begin the next attempt from the pinned datasets, with nothing
        kept from the previous one."""
        datasets = session.exec(self._datasets(job)).all()
        dataset_ids = [dataset.id for dataset in datasets]
        session.execute(
            delete(JobDelivery).where(
                col(JobDelivery.dataset_id).in_(dataset_ids)
            )
        )
        session.execute(
            delete(Match).where(col(Match.job_id) == job.internal_id)
        )
        for dataset in datasets:
            dataset.iterator = None
            dataset.expected = None
            dataset.covered = 0
        job.attempt_no += 1
        job.status = JobStatus.processing
        job.last_progress = now
        job.retry_at = job.finished = job.error = None
        job.files_processed = job.files_filtered = job.files_matched = 0
        job.files_in_progress = job.files_errored = job.total_files = 0
        job.datasets_left = job.total_datasets
        bindings = sorted({dataset.job_agent_id for dataset in datasets})
        job.agents_left = len(bindings)
        steps = [
            self._reserve_next_select(session, job, binding, now)
            for binding in bindings
        ]
        session.flush()
        self._finalize(session, job)
        return self._publishable(session, job, steps)

    def watch_searches(self, now: int) -> None:
        """Keep searches moving, whatever happened to RQ or to a worker.

        Postgres says which steps are due. A step that is queued there but
        gone from Redis is queued again under a new id, which is safe
        because the old delivery can no longer claim it. A step that was
        claimed and not finished in time lost its worker: the files it
        popped are gone, so the attempt is over and the next one starts
        from the pinned datasets. A due retry is started here too.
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
                .join(JobDataset, JobDataset.id == JobDelivery.dataset_id)
                .join(JobAgent, JobAgent.id == JobDataset.job_agent_id)
                .join(Job, Job.internal_id == JobAgent.job_id)
                .where(Job.status == JobStatus.processing)
                .where(JobDelivery.state == CLAIMED)
                .where(col(JobDelivery.deadline) <= now)
            ).all()
            queue_wait = app_config.rq.queue_wait
            idle = []
            if queue_wait > 0:
                idle = session.exec(
                    select(Job.id).where(
                        Job.status == JobStatus.processing,
                        col(Job.last_progress) <= now - queue_wait,
                    )
                ).all()
            waiting = session.exec(
                select(Job.id, JobDelivery.token, AgentGroup.name)
                .select_from(JobDelivery)
                .join(JobDataset, JobDataset.id == JobDelivery.dataset_id)
                .join(JobAgent, JobAgent.id == JobDataset.job_agent_id)
                .join(AgentGroup, AgentGroup.id == JobAgent.agent_id)
                .join(Job, Job.internal_id == JobAgent.job_id)
                .where(Job.status == JobStatus.processing)
                .where(JobDelivery.state == QUEUED)
                .where(col(JobDelivery.issued_at) <= now - HANDOFF_GRACE)
            ).all()

        for job_id, token in expired:
            with self.session() as session:
                claimed = self._claimed(session, job_id, token)
                if claimed is None:
                    continue  # It was recorded, or the attempt is over.
                job, step, _ = claimed
                if step.deadline is None or step.deadline > now:
                    continue
                self._mark_incomplete(
                    job,
                    "A worker was lost in the middle of a search step",
                    now,
                )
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
                    job, f"No worker took the search for {queue_wait} s", now
                )
                session.commit()

        in_redis: Dict[str, set[str]] = {}
        for job_id, token, group in waiting:
            if group not in in_redis:
                try:
                    in_redis[group] = self._queued_in_redis(group)
                except Exception:
                    # Redis is away. Nothing can be queued now anyway.
                    logging.exception("Cannot list the queue of %s", group)
                    break
            if token in in_redis[group]:
                continue
            with self.session() as session:
                job = self._job_for_update(session, job_id)
                if job is None or job.status != JobStatus.processing:
                    continue
                step = session.exec(
                    self._deliveries(job)
                    .where(JobDelivery.token == token)
                    .where(JobDelivery.state == QUEUED)
                ).one_or_none()
                if step is None:
                    continue  # Claimed in the meantime.
                step.token = (
                    token.rsplit("-", 1)[0] + "-" + secrets.token_hex(4)
                )
                step.issued_at = now
                publish = self._publishable(session, job, [step])
                session.commit()
            logging.warning("Search step %s was lost, queued again", token)
            self._publish(publish)

        for job_id in retries:
            with self.session() as session:
                job = self._job_for_update(session, job_id)
                if (
                    job is None
                    or job.status != JobStatus.incomplete
                    or job.retry_at is None
                    or job.retry_at > now
                ):
                    continue
                publish = self._restart(session, job, now)
                session.commit()
            self._publish(publish)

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
        """Pin submission-time coverage before publishing any deliveries.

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
            if self.engine.dialect.name == "postgresql":
                session.execute(text("SET LOCAL synchronous_commit = on"))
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
            steps = []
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
                steps.append(
                    self._reserve_next_select(session, obj, binding.id, now)
                )
            session.flush()
            self._finalize(session, obj)
            publish = self._publishable(session, obj, steps)
            session.commit()

        self._publish(publish)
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
