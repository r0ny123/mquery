"""Tables of the YARA-X worker.

None of these feed the results users see. They hold the compiled rules
and, in shadow mode, what YARA-X said about the files libyara scanned.
"""

from time import time
from typing import Any, List, Optional, Union

from sqlalchemy import (
    BigInteger,
    ForeignKey,
    LargeBinary,
    UniqueConstraint,
)
from sqlmodel import SQLModel, Field, Column, JSON


def _now() -> int:
    return int(time())


class YaraxRuleset(SQLModel, table=True):
    """A rule source compiled once at submission.

    Keyed by what decides the compiler's output: the exact source, the
    engine build and the compile options. Submitting the same rule again
    reuses the row.
    """

    __table_args__ = (
        UniqueConstraint("source_sha256", "engine_version", "options"),
    )

    id: Union[int, None] = Field(default=None, primary_key=True)
    source_sha256: str = Field(index=True)
    engine_version: str
    options: str
    """Canonical JSON of lib.yarax.Options."""

    status: str
    """"compiled" or "rejected"."""
    error: Optional[str] = None
    warnings: int = 0
    compiled: Optional[bytes] = Field(
        default=None, sa_column=Column(LargeBinary, nullable=True)
    )
    compiled_sha256: Optional[str] = None
    compiled_mac: Optional[str] = None
    """Signature over source, engine, options and artifact, made with a
    key that is not in the database. Workers check it before loading."""
    compile_seconds: float = 0.0
    created: int = Field(default_factory=_now)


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
        default=None, foreign_key="yaraxruleset.id"
    )
    unavailable: Optional[str] = None
    """Why the job has no ruleset: YARA-X gave no answer for the rule
    (busy, timed out, crashed). Such a job has no shadow coverage."""


class YaraxBatch(SQLModel, table=True):
    """One batch of candidates handed to the YARA-X workers.

    The row is written before the batch is queued, so a batch that never
    comes back still shows up as pending. It leaves `queued` exactly
    once: `committed` with a count per outcome, or `aborted`.
    """

    __table_args__ = (UniqueConstraint("job_id", "attempt", "batch_key"),)

    id: Union[int, None] = Field(default=None, primary_key=True)
    job_id: int = Field(
        sa_column=Column(
            ForeignKey("job.internal_id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
    )
    ruleset_id: int = Field(foreign_key="yaraxruleset.id")
    attempt: int
    batch_key: str
    state: str = "queued"
    reason: Optional[str] = None
    files: int
    manifest_sha256: str
    """Digest of the file names, in order."""

    n_match: int = 0
    n_no_match: int = 0
    n_error: int = 0
    n_timeout: int = 0
    n_incomplete: int = 0
    n_excluded: int = 0
    """Part of n_incomplete: files a filter plugin told us to skip."""
    n_disagree: int = 0
    bytes_scanned: int = Field(
        default=0, sa_column=Column(BigInteger, nullable=False)
    )
    cpu_seconds: float = 0.0
    queued_at: int = Field(default_factory=_now)
    finished_at: Optional[int] = None


class YaraxOutcome(SQLModel, table=True):
    """A file whose YARA-X outcome is worth a row of its own.

    That is every file except the ones where YARA-X and libyara both said
    "no match": matches, errors, timeouts, incomplete scans and every
    disagreement. The plain no-matches are the batch's n_no_match.
    """

    id: Union[int, None] = Field(default=None, primary_key=True)
    batch_id: int = Field(
        sa_column=Column(
            ForeignKey("yaraxbatch.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
    )
    job_id: int = Field(
        sa_column=Column(
            ForeignKey("job.internal_id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
    )
    file: str
    outcome: str
    reason: str = ""
    rules: List[str] = Field(default=[], sa_column=Column(JSON))
    size: int = Field(default=-1, sa_column=Column(BigInteger))
    sha256: Optional[str] = None
    libyara: str
    """What libyara said: match, no_match, error or filtered."""
    libyara_rules: List[str] = Field(default=[], sa_column=Column(JSON))
    disagreement: Optional[str] = Field(default=None, index=True)
    context: Any = Field(default={}, sa_column=Column(JSON))
