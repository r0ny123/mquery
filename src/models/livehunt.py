"""Livehunt tables: ruleset versions, each group's state, and outcomes."""

from typing import Any, Dict, Optional

from sqlalchemy import JSON, BigInteger, ForeignKey
from sqlmodel import Column, Field, SQLModel


def _bigint(*fk: Any, pk: bool = False):
    return Field(
        default=None if pk else 0,
        sa_column=Column(BigInteger, *fk, primary_key=pk, nullable=False),
    )


def _fk(target: str, ondelete: str = "CASCADE") -> ForeignKey:
    return ForeignKey(target, ondelete=ondelete)


class LivehuntVersion(SQLModel, table=True):
    """All rule sets as they were at one version. Never changes."""

    version: Optional[int] = _bigint(pk=True)
    rules: Dict[str, Any] = Field(sa_column=Column(JSON, nullable=False))
    member_plans: Optional[Dict[str, Dict[str, Optional[str]]]] = Field(
        default=None, sa_column=Column(JSON(none_as_null=True))
    )
    # The version's matches are kept under this job.
    job_id: int = Field(
        sa_column=Column(_fk("job.internal_id"), nullable=False, unique=True)
    )
    created: int = _bigint()


class Livehunt(SQLModel, table=True):
    """One group's standing livehunt: its job and the catalog ids queued."""

    id: Optional[int] = Field(default=None, primary_key=True)
    agent_group: str = Field(nullable=False, unique=True)
    ruleset_version: int = _bigint(
        _fk("livehuntversion.version", ondelete="RESTRICT")
    )
    start_id: int = _bigint()
    high_water: int = _bigint()
    job_id: int = Field(
        sa_column=Column(_fk("job.internal_id"), nullable=False)
    )
    dataset_id: int = Field(
        sa_column=Column(_fk("jobdataset.id"), nullable=False)
    )


class LivehuntOutcome(SQLModel, table=True):
    """The final outcome of one catalog file for one ruleset version."""

    catalog_file_id: int = _bigint(_fk("catalogfile.id"), pk=True)
    ruleset_version: int = _bigint(_fk("livehuntversion.version"), pk=True)
    outcome: str = Field(nullable=False)
    reason: Optional[str] = None
    created: int = _bigint()
