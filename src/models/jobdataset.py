from typing import Any, List, Optional

from sqlalchemy import (
    ARRAY,
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    UniqueConstraint,
    text,
)
from sqlmodel import Column, Field, SQLModel


class JobDataset(SQLModel, table=True):
    """A pinned dataset and its progress in the job's current attempt."""

    __table_args__ = (
        UniqueConstraint(
            "job_agent_id", "dataset_id", name="uq_jobdataset_pin"
        ),
        CheckConstraint(
            "covered >= 0 AND (expected IS NULL OR "
            "(expected >= 0 AND covered <= expected))",
            name="ck_jobdataset_counts",
        ),
    )

    id: Optional[int] = Field(default=None, primary_key=True)
    job_agent_id: int = Field(
        sa_column=Column(
            ForeignKey("jobagent.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        )
    )
    dataset_id: str
    expected: Optional[int] = Field(default=None, sa_column=Column(BigInteger))
    covered: int = Field(
        default=0, sa_column=Column(BigInteger, nullable=False)
    )
    stream_next: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """For a select of every file: the catalog id its next batch starts
    after. Batches are read from the catalog as the window moves on, not
    all at the select (see Database.open_stream). None once they all
    are, and for any other select."""
    stream_floor: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """The reuse floor the streamed batches are read with."""


SELECT_PART = -1

# Written by a select that is still reading its iterator: not work yet.
STAGED = "staged"
# A batch behind its dataset's window: queued when one ahead of it is
# done, so that later searches get workers before this one drains.
WAITING = "waiting"
# Waiting for a worker to lease it.
QUEUED = "queued"
# Leased by a worker (the row's token), until lease_until.
CLAIMED = "claimed"
DONE = "done"
# Ended with its attempt: the step failed, or the search was cancelled
# or given up while the step waited or ran.
FAILED = "failed"
CANCELLED = "cancelled"


class JobDelivery(SQLModel, table=True):
    """One step of the current attempt: the select of a pinned dataset
    (part -1) or one batch of its candidates.

    This table is the work queue. A worker leases a queued row (SELECT
    ... FOR UPDATE SKIP LOCKED), which gives the row a fresh token and a
    lease that the worker's heartbeat extends, never past the step's
    deadline. Only the holder of the current token can record the step,
    and only while its lease runs. A lease that runs out goes back to the
    queue, so a step whose worker died is run again, and a late answer
    from that worker is refused. A select reads its whole iterator into
    batch rows, so a batch holds its own file names and can be run again
    from them.
    """

    __table_args__ = (
        UniqueConstraint("dataset_id", "part", name="uq_jobdelivery_step"),
        CheckConstraint(
            "count >= 0 AND filtered >= 0 AND filtered <= count AND "
            "(start_offset IS NULL OR (start_offset >= 0 AND "
            "end_offset = start_offset + count))",
            name="ck_jobdelivery_counts",
        ),
        # What a worker of a group looks for: the first lane first, and
        # in a lane the first queued first.
        Index(
            "ix_jobdelivery_queued",
            "agent_id",
            "lane",
            "queued_at",
            "id",
            postgresql_where=text("state = 'queued'"),
        ),
        # The next batch of a dataset to queue.
        Index(
            "ix_jobdelivery_waiting",
            "dataset_id",
            "part",
            postgresql_where=text("state = 'waiting'"),
        ),
        # What the reaper looks for.
        Index(
            "ix_jobdelivery_leased",
            "lease_until",
            postgresql_where=text("state = 'claimed'"),
        ),
        Index("ix_jobdelivery_job_state", "job_id", "state"),
    )

    id: Optional[int] = Field(default=None, primary_key=True)
    dataset_id: int = Field(
        sa_column=Column(
            ForeignKey("jobdataset.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        )
    )
    job_id: int = Field(
        sa_column=Column(
            ForeignKey("job.internal_id", ondelete="CASCADE"), nullable=False
        )
    )
    agent_id: int = Field(
        sa_column=Column(
            ForeignKey("agentgroup.id", ondelete="CASCADE"), nullable=False
        )
    )
    """The worker group that runs the step."""
    part: int = Field(sa_column=Column(BigInteger, nullable=False))
    lane: int = Field(
        default=1,
        sa_column=Column(SmallInteger, nullable=False, server_default="1"),
    )
    """The search's lane when the step was queued, as a priority:
    0 interactive, 1 batch, 2 sweep. Workers take lower numbers first."""
    count: int = Field(default=0, sa_column=Column(BigInteger, nullable=False))
    """Candidates in this batch. Zero for a select."""
    token: Optional[str] = Field(default=None, index=True)
    """Names the current lease. Only its holder may record the step.
    None for a step that was never leased."""
    timeout: int = Field(sa_column=Column(BigInteger, nullable=False))
    """Seconds a worker gets for the step. Its lease can be extended up to
    then and a little longer, never further."""
    state: str = QUEUED
    queued_at: int = Field(sa_column=Column(BigInteger, nullable=False))
    """When the step was queued. Workers take steps in this order."""
    attempts: int = Field(
        default=0, sa_column=Column(Integer, nullable=False, default=0)
    )
    """Leases this step has had in the current attempt of the search."""
    lease_until: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """A leased step goes back to the queue after this, unless the
    worker's heartbeat moved it on."""
    deadline: Optional[int] = Field(default=None, sa_column=Column(BigInteger))
    """A leased step must be done by then, heartbeat or not."""
    start_offset: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    end_offset: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """The candidates a batch covers, as the iterator numbered them (None
    once a slow batch was shared), and a digest of their names in order."""
    manifest_sha256: Optional[str] = None
    files: Optional[List[str]] = Field(
        default=None, sa_column=Column(JSON(none_as_null=True))
    )
    """The batch's candidate names, until the batch is recorded."""
    candidate_ids: Optional[List[int]] = Field(
        default=None, sa_column=Column(ARRAY(BigInteger))
    )
    outcome_counts: Optional[dict[str, dict[str, int]]] = Field(
        default=None, sa_column=Column(JSON(none_as_null=True))
    )
    """Observed outcomes by member job ID, recorded with the acknowledgement."""
    filtered: int = Field(
        default=0, sa_column=Column(BigInteger, nullable=False)
    )
    matched: int = Field(
        default=0, sa_column=Column(BigInteger, nullable=False, default=0)
    )
    exact: Optional[bool] = Field(default=None, sa_column=Column(Boolean))
    """Every raw file of the batch had its registered stamp when it was
    scanned, or answered from an earlier scan that saw the same."""
    exceptions: Optional[List[Any]] = Field(
        default=None, sa_column=Column(JSON(none_as_null=True))
    )
    """Outcomes per batch: every file was scanned, except the ones listed
    here as [name, outcome] (a filter plugin left it out, say)."""
    error: Optional[str] = None
    """Why the step failed, for a failed one."""
    livehunt_version: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """Ruleset version of the current livehunt lease."""
    pinned_ns: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    retry_at: Optional[int] = Field(default=None, sa_column=Column(BigInteger))
    scanned_bytes: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    scan_cpu_ns: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """What a batch cost, for the scan figures per worker group: bytes
    scanned and the scan process's CPU time."""
