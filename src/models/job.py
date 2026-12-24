from enum import Enum

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    ForeignKey,
    Index,
    Integer,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects import postgresql

from sqlmodel import SQLModel, Field, ARRAY, String, Column, Relationship
from typing import Any, Dict, Optional, List, Union, TYPE_CHECKING

if TYPE_CHECKING:
    from ..models.match import Match
    from ..models.jobagent import JobAgent


def _bigint(nullable: bool = False):
    """Job counters (and timestamps) don't fit in int4 on a big index."""
    return Field(sa_column=Column(BigInteger, nullable=nullable))


def _counter():
    return Field(
        default=0,
        sa_column=Column(BigInteger, nullable=False, server_default="0"),
    )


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

    error: Optional[str] = None
    """For incomplete or failed historical jobs, this contains the reason."""

    rule_name: str
    """Name of the queried yara (obtained by parsing the rule)."""

    rule_author: str
    """Login of the person who executed the rule, or 'anonymous'."""

    raw_yara: str
    """Raw yara rule that is related to this job."""

    submitted: int = _bigint()
    """Unix timestamp with the date when the job was submitted."""

    finished: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )
    """Unix timestamp with the date when the job has finished."""

    files_limit: int = _bigint()
    """Max number of files to scan."""

    reference: str
    files_processed: int = _bigint()
    files_matched: int = _bigint()
    files_in_progress: int = _bigint()
    total_files: int = _bigint()
    files_errored: int = _bigint()
    files_retired: int = _counter()
    files_filtered: int = Field(
        default=0, sa_column=Column(BigInteger, nullable=False)
    )
    retry_at: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )
    datasets_left: int
    total_datasets: int
    agents_left: int
    lane: str = Field(
        default="batch",
        sa_column=Column(String, nullable=False, server_default="batch"),
    )
    """Where the search runs: "interactive", "batch" or "sweep" (the
    shared pass over every file). See lanes.py."""
    lane_reason: Optional[str] = None
    """Why the search is in its lane, in words."""
    reused_from: Optional[str] = None
    """Only on searches from before the coverage ledger: the earlier
    search whose results this one took over."""
    candidates_reused: int = Field(
        default=0,
        sa_column=Column(BigInteger, nullable=False, server_default="0"),
    )
    """Candidates whose outcomes this search took over from closed
    ranges of the coverage ledger instead of scanning them."""


class Job(JobView, table=True):
    """Job object in the database. Internal ID is an implementation detail."""

    __table_args__ = (  # type: ignore[assignment]
        UniqueConstraint("id", name="uq_job_id"),
        # The few searches that are still open, among all there have been.
        Index(
            "ix_job_processing",
            "internal_id",
            postgresql_where=text("status = 'processing'"),
        ),
        Index(
            "ix_job_retry",
            "retry_at",
            postgresql_where=text("retry_at IS NOT NULL"),
        ),
        {"extend_existing": True},
    )

    translate_ns: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    admission_ns: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """Time the submission spent translating the rules, and the rest of
    its time before the search was queued."""
    scan_timeouts: int = _counter()
    certificate: Optional[Dict[str, Any]] = Field(
        default=None, sa_column=Column(JSON(none_as_null=True))
    )
    bytes_read: int = _counter()
    index_bytes: int = _counter()
    scan_cpu_ns: int = _counter()
    scan_ns: int = _counter()
    lookup_ns: int = _counter()
    """Running totals of the current attempt, kept by the steps'
    acknowledgements: timed-out files, bytes read from disk, index bytes
    the selects read, scan process CPU time, scan and index lookup wall
    time."""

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
    index_backend: Optional[str] = None
    """The index the search was pinned on: "s2", the stored name of the
    ursadb index. Anything else (None included) is a search from the removed ursadb v6 index."""
    required_plugins: List[str] = Field(
        default_factory=list, sa_column=Column(ARRAY(String), nullable=False)
    )
    byte_budget: int = Field(
        default=0,
        sa_column=Column(BigInteger, nullable=False, server_default="0"),
    )
    """Bytes the search may scan in its lane before it is moved to the
    next one (0: no limit)."""
    bytes_scanned: int = Field(
        default=0,
        sa_column=Column(BigInteger, nullable=False, server_default="0"),
    )
    sweep_timeouts: int = Field(
        default=0,
        sa_column=Column(Integer, nullable=False, server_default="0"),
    )
    """Files of its shared sweep that this search's own scan timed out
    on. At lanes.SWEEP_TIMEOUTS it leaves the sweep."""
    estimate: Optional[Dict[str, Any]] = Field(
        default=None, sa_column=Column(JSON(none_as_null=True))
    )
    """What the cost guard estimated at submission, and the predicted
    cost (see costestimate.predict)."""
    wall_ns: Optional[int] = Field(default=None, sa_column=Column(BigInteger))
    """Nanoseconds from submission to the end, for a search that is done."""
    shared_sweep: bool = Field(
        default=False,
        sa_column=Column(Boolean, nullable=False, server_default="false"),
    )
    """This is not a user's search but a shared sweep: one pass over
    every file that scans for the rules of all its member searches."""
    livehunt: bool = Field(
        default=False,
        sa_column=Column(Boolean, nullable=False, server_default="false"),
    )
    """Standing livehunt job (not shown in user retrohunt job lists)."""
    sweep_id: Optional[int] = Field(
        default=None,
        sa_column=Column(
            Integer,
            ForeignKey("job.internal_id", ondelete="SET NULL"),
            nullable=True,
            index=True,
        ),
    )
    """For a search in the sweep lane: the shared sweep it is part of,
    or None while it waits for the next one."""

    reuse_key: Optional[str] = Field(default=None, index=True)
    """What a search's results depend on besides the files (see reuse.py).
    A later search with the same key can take them over."""
    reuse_seq: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """The closing order of the last range of the ledger that was closed
    when the search began to select: it takes over the outcomes of no
    range closed after, so its selects and its certificate agree."""
    learns: Optional[List[str]] = Field(
        default=None, sa_column=Column(ARRAY(String))
    )
    """The values of the files that narrow the search: it looks up the ones
    known and learns the others (see lib/learned.py). NULL: neither. A
    shared sweep has those of its searches."""

    parent_job_id: Optional[int] = Field(
        default=None,
        sa_column=Column(
            ForeignKey(
                "job.internal_id", name="fk_job_parent", ondelete="SET NULL"
            ),
            unique=True,
        ),
    )
    """Finished search that this follower was created from."""

    diff_mark: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """Kept live: the highest match id before its last pass. The matches
    after it are new in that pass."""
    diff_gone: Optional[List[int]] = Field(
        default=None, sa_column=Column(ARRAY(BigInteger))
    )
    """Kept live: the catalog ids whose matches the last pass dropped, as
    their files were retired."""
    diff_sent: Optional[List[int]] = Field(
        default=None, sa_column=Column(ARRAY(BigInteger))
    )
    """Kept live: the catalog ids its last pass posted to the webhook, as
    new matches, and negated, as files gone."""
    webhook: Optional[str] = None
    """Kept live: where each pass's new matches are POSTed."""

    internal_id: Union[int, None] = Field(default=None, primary_key=True)
    """Unique job database ID."""

    matches: List["Match"] = Relationship(back_populates="job")
    agents: List["JobAgent"] = Relationship(back_populates="job")
