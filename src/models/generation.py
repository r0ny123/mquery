from time import time
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    ARRAY,
    JSON,
    BigInteger,
    Boolean,
    Index,
    String,
    UniqueConstraint,
    text,
)
from sqlmodel import Column, Field, SQLModel

from .match import FsPath


def _now() -> int:
    return int(time())


class CatalogFile(SQLModel, table=True):
    """A file registered in the stage-2 catalog.

    `id` is the monotonic u64 catalog_id stored inside stage-2 segments.
    Files with `id > generation.watermark` are above the generation's
    watermark and are scanned directly via the tail scan.
    """

    __table_args__ = (Index("ix_catalogfile_group_id", "agent_group", "id"),)

    id: Optional[int] = Field(
        default=None,
        sa_column=Column(BigInteger, primary_key=True, autoincrement=True),
    )
    agent_group: str = Field(nullable=False)
    path: str = Field(sa_column=Column(FsPath, nullable=False))
    taints: List[str] = Field(
        default_factory=list,
        sa_column=Column(ARRAY(String), nullable=False, server_default="{}"),
    )
    sha256: Optional[str] = Field(default=None)
    size: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )
    created_at: int = Field(
        default_factory=_now,
        sa_column=Column(BigInteger, nullable=False),
    )


class IndexGeneration(SQLModel, table=True):
    """A published stage-2 index generation for one agent group.

    `manifest` holds manifest JSON v1 (version, watermark, base_segments,
    delta_segments). A search pins the generation current at its start so it
    finishes on generation N even after N+1 is published.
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
    agent_group: str = Field(nullable=False, index=True)
    generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    watermark: int = Field(
        default=0, sa_column=Column(BigInteger, nullable=False)
    )
    manifest: Dict[str, Any] = Field(sa_column=Column(JSON, nullable=False))
    current: bool = Field(
        default=False,
        sa_column=Column(Boolean, nullable=False, server_default="false"),
    )
    published_at: int = Field(
        default_factory=_now,
        sa_column=Column(BigInteger, nullable=False),
    )
