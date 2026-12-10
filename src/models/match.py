from sqlalchemy import (
    BigInteger,
    ForeignKey,
    Index,
    LargeBinary,
    TypeDecorator,
    text,
)
from sqlmodel import SQLModel, Field, ARRAY, String, Column, JSON, Relationship
from typing import List, Union, Dict, Any

from ..lib.paths import decode_path, encode_path
from ..models.job import Job


class FsPath(TypeDecorator):
    """Stores POSIX file paths (including surrogateescape bytes) in BYTEA."""

    impl = LargeBinary
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if isinstance(value, bytes):
            return value
        return encode_path(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return decode_path(bytes(value))


class Match(SQLModel, table=True):
    """Represents a file matched to a job, along with a related metadata."""

    id: Union[int, None] = Field(default=None, primary_key=True)
    """Unique match ID"""

    file: str = Field(sa_column=Column(FsPath, nullable=False))
    """A file path on one of the daemons"""

    catalog_file_id: Union[int, None] = Field(
        default=None,
        sa_column=Column(
            BigInteger,
            ForeignKey("catalogfile.id", name="fk_match_catalog_file"),
        ),
    )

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
    __table_args__ = (
        # Moving stored samples repoints their matches by path.
        Index("ix_match_file", "file", postgresql_using="hash"),
        # A job's matches in order: pages, facets and exports read them.
        Index("ix_match_job_id", "job_id", "id"),
        # Long paths can exceed the btree entry size.
        Index(
            "uq_match_job_file",
            "job_id",
            text("md5(file)"),
            unique=True,
            postgresql_where=text("catalog_file_id IS NULL"),
        ),
        Index(
            "uq_match_job_catalog_file",
            "job_id",
            "catalog_file_id",
            unique=True,
            postgresql_where=text("catalog_file_id IS NOT NULL"),
        ),
    )


class FileTag(SQLModel, table=True):
    """A tag on a catalog file, so it follows the file across jobs."""

    catalog_file_id: int = Field(
        sa_column=Column(
            BigInteger,
            ForeignKey("catalogfile.id", ondelete="CASCADE"),
            primary_key=True,
        )
    )
    tag: str = Field(primary_key=True)
    owner: str  # Who set it: only they take it off.
