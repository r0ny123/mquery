"""Git sources of library rule sets, and their searches."""

from typing import Any, Dict, Optional

from sqlalchemy import JSON, BigInteger
from sqlmodel import Column, Field, SQLModel


class LibrarySource(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(nullable=False, unique=True)
    url: str = Field(nullable=False)
    branch: str = Field(nullable=False)
    glob: str = Field(nullable=False)
    owner: str = Field(nullable=False)
    # Seconds between syncs (0: only on demand).
    interval: int = Field(default=0, nullable=False)
    # The commit last synced, when, and what came of it.
    commit: Optional[str] = None
    synced: int = Field(
        default=0, sa_column=Column(BigInteger, nullable=False)
    )
    report: Optional[Dict[str, Any]] = Field(
        default=None, sa_column=Column(JSON(none_as_null=True))
    )


class LibrarySearch(SQLModel, table=True):
    """The search of a library rule set's source (by its sha256), or why
    there is none."""

    rule_id: int = Field(
        sa_column=Column(BigInteger, primary_key=True, autoincrement=False)
    )
    source_sha: str = Field(nullable=False)
    job: Optional[str] = None
    note: str = Field(default="", nullable=False)
