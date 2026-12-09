"""YARA-X tables: the compiled rules, what the translator made of them,
and file records.

The tables of the old engine comparison (yaraxbatch, yaraxoutcome) and a
few columns of these stay in the database, unused, so that the release
before can still run on it. A later migration drops them.
"""

from time import time
from typing import Any, Dict, List, Optional, Union

import sqlalchemy
from sqlalchemy import (
    BigInteger,
    ForeignKey,
    LargeBinary,
    UniqueConstraint,
)
from sqlmodel import SQLModel, Field, Column


def _now() -> int:
    return int(time())


class YaraxRuleset(SQLModel, table=True):
    """A rule source compiled once at submission.

    Keyed by what decides the compiler's output: the exact source, the
    engine build and the compile options. Submitting the same rule again
    reuses the row.
    """

    __table_args__ = (
        UniqueConstraint(
            "source_sha256",
            "engine_version",
            "options",
            "engine_build_hash",
            name="uq_yaraxruleset_build",
            postgresql_nulls_not_distinct=True,
        ),
    )

    id: Union[int, None] = Field(default=None, primary_key=True)
    source_sha256: str = Field(index=True)
    engine_version: str
    engine_build_hash: Optional[str] = None
    options: str
    """Canonical JSON of lib.yarax.Options."""

    status: str
    """"compiled" or "rejected"."""
    error: Optional[str] = None
    diagnostics: Optional[Dict[str, Any]] = Field(
        default=None,
        sa_column=Column(sqlalchemy.JSON(none_as_null=True), nullable=True),
    )
    warnings: int = 0
    imports: Optional[List[str]] = Field(
        default=None,
        sa_column=Column(sqlalchemy.JSON(none_as_null=True), nullable=True),
    )
    """Modules the compiled rules import; None for rows compiled before."""
    compiled_sha256: Optional[str] = None
    compile_seconds: float = 0.0
    created: int = Field(default_factory=_now)
    sweep_sample: Optional[str] = None
    """Fingerprint of the files (lanes.sweep_samples) the rules were last
    timed on before a shared sweep, "" when none could be read."""
    sweep_cost: Optional[float] = None
    """CPU seconds per GB those rules took over an empty ruleset, None
    when they could not be timed."""


class YaraxJob(SQLModel, table=True):
    """The ruleset a job was admitted with. Written with the job itself,
    so a job is always checked against that exact compile, whatever the
    configuration says later."""

    job_id: int = Field(
        sa_column=Column(
            ForeignKey("job.internal_id", ondelete="CASCADE"),
            primary_key=True,
        ),
    )
    ruleset_id: Optional[int] = Field(
        default=None, foreign_key="yaraxruleset.id", index=True
    )
    plan_hash: Optional[str] = None
    engine_build_hash: Optional[str] = None
    translator_key: Optional[str] = None
    """Translator version and options, as JSON."""
    translation: Any = Field(
        default=None,
        sa_column=Column(sqlalchemy.JSON(none_as_null=True), nullable=True),
    )
    """What yx2ursa made of the rule: the combined query, and per rule
    its query and where each part of it comes from."""
    translator_note: Optional[str] = None
    """Why the translator's query is missing or would not be used."""


class YaraxFileRecord(SQLModel, table=True):
    """YARA-X's module output, first 4 KiB and size of one file content,
    as made by one YARA-X release at indexing time (lib.filerecord)."""

    sha256: str = Field(primary_key=True)
    build: str = Field(primary_key=True)
    """The YARA-X release that made the record. A record made by another
    one is not used."""
    size: int = Field(sa_column=Column(BigInteger, nullable=False))
    record: bytes = Field(sa_column=Column(LargeBinary, nullable=False))


class YaraxFilePath(SQLModel, table=True):
    """Which content an indexed file had, and how to tell it changed."""

    path: str = Field(primary_key=True)
    sha256: str
    stamp: str
    """Device, inode, size, mtime and ctime when it was read."""
