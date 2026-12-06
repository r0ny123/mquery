from typing import Optional

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    ForeignKey,
    UniqueConstraint,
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
    iterator: Optional[str] = None
    expected: Optional[int] = Field(default=None, sa_column=Column(BigInteger))
    covered: int = Field(
        default=0, sa_column=Column(BigInteger, nullable=False)
    )


SELECT_PART = -1

QUEUED = "queued"
CLAIMED = "claimed"
DONE = "done"


class JobDelivery(SQLModel, table=True):
    """One step of the current attempt: the select of a pinned dataset
    (part -1) or one batch of its candidates.

    The row is written before the step is queued. A worker has to claim
    it, with the token its delivery carries, before it talks to ursadb,
    and only the claim's holder can record the step as done. So a step
    runs at most once per attempt however often it is delivered.
    """

    __table_args__ = (
        UniqueConstraint("dataset_id", "part", name="uq_jobdelivery_step"),
        CheckConstraint(
            "count >= 0 AND filtered >= 0 AND filtered <= count AND "
            "(start_offset IS NULL OR (start_offset >= 0 AND "
            "end_offset = start_offset + count))",
            name="ck_jobdelivery_counts",
        ),
    )

    id: Optional[int] = Field(default=None, primary_key=True)
    dataset_id: int = Field(
        sa_column=Column(
            ForeignKey("jobdataset.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        )
    )
    part: int = Field(sa_column=Column(BigInteger, nullable=False))
    count: int = Field(default=0, sa_column=Column(BigInteger, nullable=False))
    """Candidates this batch pops. Zero for a select."""
    token: str = Field(index=True)
    """RQ id of the one delivery that may claim the step."""
    timeout: int = Field(sa_column=Column(BigInteger, nullable=False))
    """Seconds a worker gets for the step: RQ stops it after that, and
    its claim runs out a little later."""
    state: str = QUEUED
    queued_at: int = Field(sa_column=Column(BigInteger, nullable=False))
    """When the step was first queued."""
    issued_at: int = Field(sa_column=Column(BigInteger, nullable=False))
    """When its current delivery was queued."""
    deadline: Optional[int] = Field(default=None, sa_column=Column(BigInteger))
    """A claimed step must be done by then, or its worker is gone."""
    start_offset: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    end_offset: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """The candidates a finished batch covered, as the iterator numbered
    them, and a digest of their names in that order."""
    manifest_sha256: Optional[str] = None
    filtered: int = Field(
        default=0, sa_column=Column(BigInteger, nullable=False)
    )
