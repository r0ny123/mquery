from typing import Any, Dict, List, Optional

from sqlalchemy import (
    ARRAY,
    JSON,
    BigInteger,
    Boolean,
    Index,
    UniqueConstraint,
    text,
)
from sqlmodel import Column, Field, SQLModel

from .match import FsPath


class CatalogFile(SQLModel, table=True):
    """A file registered in the catalog.

    `id` is the catalog id stored inside segments. Files with
    `id > generation.watermark` are above the generation's watermark and
    are scanned directly (the tail). Every insert must go through
    `Database.register_catalog_files`, which holds the catalog lock so ids
    commit in order; nothing in the database enforces that.
    """

    __table_args__ = (
        Index("ix_catalogfile_group_id", "agent_group", "id"),
        Index(
            "ix_catalogfile_raw",
            "agent_group",
            "id",
            postgresql_where=text("source IS NULL"),
            postgresql_include=["retired_ns"],
        ),
        Index(
            "ix_catalogfile_stored",
            "path",
            postgresql_where=text("source IS NOT NULL"),
        ),
        Index(
            "ix_catalogfile_raw_path",
            "path",
            postgresql_using="hash",
            postgresql_where=text("source IS NULL"),
        ),
        Index(
            "ix_catalogfile_source",
            "source",
            postgresql_using="hash",
            postgresql_where=text("source IS NOT NULL"),
        ),
        Index(
            "ix_catalogfile_retired",
            "agent_group",
            "id",
            postgresql_where=text("retired_ns IS NOT NULL"),
            # Sums of retired sizes read the index alone.
            postgresql_include=["size", "retired_ns", "superseded_by"],
        ),
        Index(
            "ix_catalogfile_retired_stored",
            "agent_group",
            "id",
            postgresql_where=text(
                "retired_ns IS NOT NULL AND source IS NOT NULL"
            ),
            postgresql_include=["retired_ns"],
        ),
        Index(
            "ix_catalogfile_added",
            "added_ns",
            postgresql_where=text("added_ns IS NOT NULL"),
            postgresql_include=["agent_group", "size"],
        ),
    )

    id: Optional[int] = Field(
        default=None,
        sa_column=Column(BigInteger, primary_key=True, autoincrement=True),
    )
    agent_group: str = Field(nullable=False)
    path: str = Field(sa_column=Column(FsPath, nullable=False))
    # Set for a sample kept in the store (see lib/samples.py), and only
    # for one: the path it was added from, the name rules see.
    source: Optional[str] = Field(
        default=None, sa_column=Column(FsPath, nullable=True)
    )
    # The decoded length for stored samples. Older rows may have no size.
    size: Optional[int] = Field(default=None, sa_column=Column(BigInteger))
    # The raw file's stamp at registration. Older rows have none.
    raw_stamp: Optional[str] = Field(default=None)
    retired_ns: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    # When the row was added. Rows from before it was kept have none.
    added_ns: Optional[int] = Field(default=None, sa_column=Column(BigInteger))
    # Set with retired_ns when the raw path was registered again: the
    # newer row that took this one's place. Not a retirement to count.
    superseded_by: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )


class CatalogCount(SQLModel, table=True):
    """How many catalog rows a group has up to an id, and how many of them
    are stored samples: kept every few thousand rows as they are added, so
    a search never counts the whole catalog."""

    agent_group: str = Field(primary_key=True)
    last_id: int = Field(
        sa_column=Column(BigInteger, primary_key=True, autoincrement=False)
    )
    files: int = Field(sa_column=Column(BigInteger, nullable=False))
    stored: int = Field(sa_column=Column(BigInteger, nullable=False))


class LearnedValue(SQLModel, table=True):
    """The value named `name` ("md5") of a catalog file, as YARA-X gave it
    (see lib/learned.py). A row named "md5 of <group>" is a watermark: each
    file of the group up to this id has a row named "md5", but those retired
    by then. It is in the same table on purpose: without those rows a search
    would take a file nobody has read for one that does not match."""

    __table_args__ = (Index("ix_learnedvalue_value", "name", "value"),)

    name: str = Field(primary_key=True)
    catalog_file_id: int = Field(
        sa_column=Column(BigInteger, primary_key=True, autoincrement=False)
    )
    value: Optional[int] = Field(default=None, sa_column=Column(BigInteger))
    """The first 8 bytes of a hash, NULL when the file has none, or
    learned.UNKNOWN or learned.DISTRUSTED."""


class IndexGeneration(SQLModel, table=True):
    """A published index generation for one agent group.

    The segments and `not_indexed` together cover every catalog file up
    to `watermark`. A search pins the generation current at its start.
    """

    __table_args__ = (
        UniqueConstraint(
            "agent_group", "generation", name="uq_indexgeneration_group_gen"
        ),
        Index(
            "uq_indexgeneration_current",
            "agent_group",
            unique=True,
            postgresql_where=text("current = true"),
        ),
    )

    id: Optional[int] = Field(default=None, primary_key=True)
    agent_group: str = Field(nullable=False)
    generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    watermark: int = Field(
        default=0, sa_column=Column(BigInteger, nullable=False)
    )
    manifest: Dict[str, Any] = Field(sa_column=Column(JSON, nullable=False))
    not_indexed: List[int] = Field(
        default_factory=list,
        sa_column=Column(
            ARRAY(BigInteger), nullable=False, server_default="{}"
        ),
    )
    file_count: int = Field(
        default=0,
        sa_column=Column(BigInteger, nullable=False, server_default="0"),
    )
    # The generation that was current when this one was published.
    previous: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )
    current: bool = Field(
        default=False,
        sa_column=Column(Boolean, nullable=False, server_default="false"),
    )
    # The last catalog id the indexer's rolling raw file check reached.
    recheck_cursor: int = Field(
        default=0,
        sa_column=Column(BigInteger, nullable=False, server_default="0"),
    )
    published_ns: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """When it was published. Generations from before it was kept have
    none."""
    raw_rechecked_ns: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """When the indexer's latest successful rolling raw check finished."""
