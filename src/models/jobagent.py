from sqlalchemy import (
    BigInteger,
    Boolean,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    text,
)
from sqlmodel import SQLModel, Field, Relationship, Column
from typing import Optional, Union, TYPE_CHECKING

if TYPE_CHECKING:
    from ..models.match import Job
    from ..models.agentgroup import AgentGroup


class JobAgent(SQLModel, table=True):
    """Information about job relating to a specific agent group."""

    __table_args__ = (
        Index("ix_jobagent_job_id", "job_id"),
        Index(
            "ix_jobagent_canary_pending",
            "agent_id",
            postgresql_where=text("canary_attempts IS NOT NULL"),
        ),
    )

    id: Union[int, None] = Field(default=None, primary_key=True)
    generation_id: Optional[int] = Field(
        default=None,
        sa_column=Column(
            Integer,
            ForeignKey("indexgeneration.id", ondelete="RESTRICT"),
            nullable=True,
            index=True,
        ),
    )
    tail_watermark: Optional[int] = Field(
        default=None,
        sa_column=Column(BigInteger, nullable=True),
    )
    raw_rechecked_ns: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """The generation's latest rolling raw check when this scope was pinned."""
    reuse_floor: Optional[int] = Field(
        default=None,
        sa_column=Column(BigInteger, nullable=True),
    )
    """Catalog ids up to this one had their outcome from an earlier pass
    of the search, kept live: its selects read only the ids above."""

    canary_attempts: Optional[int] = Field(
        default=None, sa_column=Column(SmallInteger)
    )
    """Attempts at the pending canary audit of this scope; NULL when none
    is pending."""

    blind: Optional[bool] = Field(default=None, sa_column=Column(Boolean))
    """The group's select ran on a worker whose filters change the bytes
    it scans: the group takes nothing from the coverage ledger, in its
    count, its batches or the matches it takes over (see
    indexbackend.begin_select)."""

    start_id: Optional[int] = Field(default=None, sa_column=Column(BigInteger))
    """Where a livehunt's stream starts; on a search kept live, the first
    catalog id its next pass reads."""
    follow: Optional[bool] = Field(default=None, sa_column=Column(Boolean))
    job_id: int = Field(
        sa_column=Column(
            ForeignKey("job.internal_id", ondelete="CASCADE"), nullable=False
        ),
    )
    job: "Job" = Relationship(back_populates="agents")

    agent_id: int = Field(foreign_key="agentgroup.id")
    agent: "AgentGroup" = Relationship(back_populates="jobs")
