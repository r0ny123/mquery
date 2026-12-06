from sqlalchemy import DDL, ForeignKey, event
from sqlmodel import SQLModel, Field, ARRAY, String, Column, JSON, Relationship
from typing import List, Union, Dict, Any

from ..models.job import Job


class Match(SQLModel, table=True):
    """Represents a file matched to a job, along with a related metadata."""

    id: Union[int, None] = Field(default=None, primary_key=True)
    """Unique match ID"""

    file: str
    """A file path on one of the daemons"""

    meta: Dict[str, Any] = Field(sa_column=Column(JSON))
    """A metadata dictionary - contains various tags added by plugins"""

    matches: List[str] = Field(sa_column=Column(ARRAY(String)))
    """A list of yara rules matched to this file"""

    job_id: int = Field(
        sa_column=Column(
            ForeignKey("job.internal_id", ondelete="CASCADE"), nullable=False
        )
    )
    job: Job = Relationship(back_populates="matches")
    context: Dict[str, Dict[str, Dict[str, str]]] = Field(
        sa_column=Column(JSON, nullable=False)
    )


# A file is one result of a job, however many batches or datasets named
# it (a retry re-lists the datasets, and a file can sit in two of them).
# Names can be longer than a btree entry may be, hence the digest.
MATCH_UNIQUE_INDEX = "uq_match_job_file"
event.listen(
    Match.__table__,  # type: ignore
    "after_create",
    DDL(
        f"CREATE UNIQUE INDEX {MATCH_UNIQUE_INDEX} ON match (job_id, md5(file))"
    ).execute_if(dialect="postgresql"),
)
