"""The coverage ledger: catalog id ranges a hunt plan has answered."""

from typing import Any, Dict, List, Optional

from sqlalchemy import ARRAY, JSON, BigInteger, ForeignKey, Index, String
from sqlmodel import Column, Field, SQLModel


class HuntRange(SQLModel, table=True):
    """A group's catalog ids up to `last_id` as one search of a plan and
    engine build saw them at its pin. Once closed, a stored sample of the
    range without a match row has no match: proved by a scan or by the
    index, which the translator and index salt here selected with."""

    __table_args__ = (
        # A close reads the maximum under its lock; one place each.
        Index("ix_huntrange_closed_seq", "closed_seq", unique=True),
    )

    id: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger, primary_key=True)
    )
    plan_hash: str
    engine_build_hash: str
    agent_group: str
    last_id: int = Field(sa_column=Column(BigInteger, nullable=False))
    # Catalog rows of the range the search covers: a range closes only
    # if the catalog still holds just these.
    catalog_rows: int = Field(sa_column=Column(BigInteger, nullable=False))
    pinned_ns: int = Field(sa_column=Column(BigInteger, nullable=False))
    job_id: int = Field(index=True)
    translator_key: Optional[str] = None
    index_salt: int
    closed: bool = False
    closed_seq: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """The place of the range in the order ranges closed in."""
    revoked_seq: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    """Set when a canary found a match the plan's index left out: from
    this place in the closing order on, the range proves nothing. A
    search that began before it still counts it, as it did."""


class HuntMatch(SQLModel, table=True):
    """A match of a file of a closed range."""

    range_id: int = Field(
        default=0,
        sa_column=Column(
            BigInteger,
            ForeignKey("huntrange.id", ondelete="CASCADE"),
            primary_key=True,
        ),
    )
    catalog_file_id: int = Field(
        default=0, sa_column=Column(BigInteger, primary_key=True)
    )
    rules: List[str] = Field(
        default=[], sa_column=Column(ARRAY(String), nullable=False)
    )
    context: Dict[str, Any] = Field(
        default={}, sa_column=Column(JSON, nullable=False)
    )
    meta: Dict[str, Any] = Field(
        default={}, sa_column=Column(JSON, nullable=False)
    )
