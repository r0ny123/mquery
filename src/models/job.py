from enum import Enum

from sqlalchemy import BigInteger, UniqueConstraint
from sqlalchemy.dialects import postgresql

from sqlmodel import SQLModel, Field, ARRAY, String, Column, Relationship
from typing import Optional, List, Union, TYPE_CHECKING

if TYPE_CHECKING:
    from ..models.match import Match
    from ..models.jobagent import JobAgent


def _bigint(nullable: bool = False):
    """Job counters (and timestamps) don't fit in int4 on a big index."""
    return Field(sa_column=Column(BigInteger, nullable=nullable))


class JobStatus(Enum):
    done = "done"
    new = "new"
    cancelled = "cancelled"
    processing = "processing"
    incomplete = "incomplete"


class JobView(SQLModel):
    """Public fields of mquery jobs."""

    __table_args__ = {"extend_existing": True}

    id: str
    """Unique job public ID (this is not a database ID)."""

    status: JobStatus = Field(
        sa_column=Column(postgresql.ENUM(JobStatus, name="jobstatus"))
    )  # type: ignore

    error: Optional[str]
    """For incomplete or failed historical jobs, this contains the reason."""

    rule_name: str
    """Name of the queried yara (obtained by parsing the rule)."""

    rule_author: str
    """Login of the person who executed the rule, or 'anonymous'."""

    raw_yara: str
    """Raw yara rule that is related to this job."""

    submitted: int = _bigint()
    """Unix timestamp with the date when the job was submitted."""

    finished: Optional[int] = _bigint(nullable=True)
    """Unix timestamp with the date when the job has finished."""

    files_limit: int = _bigint()
    """Max number of files to scan."""

    reference: str
    files_processed: int = _bigint()
    files_matched: int = _bigint()
    files_in_progress: int = _bigint()
    total_files: int = _bigint()
    files_errored: int = _bigint()
    files_filtered: int = Field(
        default=0, sa_column=Column(BigInteger, nullable=False)
    )
    retry_at: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )
    taints: List[str] = Field(sa_column=Column(ARRAY(String)))
    datasets_left: int
    total_datasets: int
    agents_left: int

    class Config:
        arbitrary_types_allowed = True


class Job(JobView, table=True):
    """Job object in the database. Internal ID is an implementation detail."""

    __table_args__ = (  # type: ignore[assignment]
        UniqueConstraint("id", name="uq_job_id"),
        {"extend_existing": True},
    )

    attempt_no: int = 0
    last_progress: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    ursadb_query: Optional[str] = None
    pinned_ns: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """When the datasets were pinned, in nanoseconds: a candidate file
    changed after that is not the file that was indexed."""
    required_plugins: List[str] = Field(
        default_factory=list, sa_column=Column(ARRAY(String), nullable=False)
    )

    internal_id: Union[int, None] = Field(default=None, primary_key=True)
    """Unique job database ID."""

    matches: List["Match"] = Relationship(back_populates="job")
    agents: List["JobAgent"] = Relationship(back_populates="job")
