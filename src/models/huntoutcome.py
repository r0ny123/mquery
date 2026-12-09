import os
from time import time_ns
from typing import TYPE_CHECKING, Optional

from sqlalchemy import ARRAY, JSON, BigInteger, CheckConstraint, ForeignKey
from sqlalchemy import Index, String, UniqueConstraint, text
from sqlmodel import Column, Field, SQLModel

from ..lib import filerecord, yarax
from ..lib.paths import fs_path
from .generation import CatalogFile

if TYPE_CHECKING:
    from ..plugins import PluginManager


class HuntOutcome(SQLModel, table=True):
    """One observation for an independently compiled hunt member."""

    __table_args__ = (
        Index(
            "uq_huntoutcome_final",
            "plan_hash",
            "engine_build_hash",
            "catalog_file_id",
            unique=True,
            postgresql_where=text("reusable"),
        ),
        UniqueConstraint(
            "job_id",
            "delivery_id",
            "attempt",
            "member_id",
            "catalog_file_id",
            name="uq_huntoutcome_producer",
        ),
        CheckConstraint(
            "kind IN ('match', 'no_match', 'error', 'timeout', 'incomplete', "
            "'filtered', 'unvisited')",
            name="ck_huntoutcome_kind",
        ),
        CheckConstraint(
            "NOT reusable OR (kind IN ('match', 'no_match') AND (NOT raw OR "
            "(raw_stamp IS NOT NULL AND raw_stamp <> '' AND "
            "raw_checked_ns IS NOT NULL AND raw_checked_ns > 0)))",
            name="ck_huntoutcome_final",
        ),
    )

    id: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger, primary_key=True)
    )
    plan_hash: str
    engine_build_hash: str
    catalog_file_id: int = Field(
        sa_column=Column(
            BigInteger, ForeignKey("catalogfile.id"), nullable=False
        )
    )
    # Producer IDs survive delivery cleanup and job deletion.
    job_id: int
    delivery_id: int
    attempt: int
    member_id: str
    kind: str
    reason: str
    rules: list[str] = Field(sa_column=Column(ARRAY(String), nullable=False))
    context: dict[str, dict[str, dict[str, str]]] = Field(
        sa_column=Column(JSON, nullable=False)
    )
    raw: bool
    raw_stamp: Optional[str] = None
    raw_checked_ns: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger)
    )
    reusable: bool = False

    @classmethod
    def observe(
        cls,
        plan_hash: Optional[str],
        engine_build_hash: Optional[str],
        catalog: CatalogFile,
        outcome: yarax.Outcome,
        *,
        worker_plan_hash: Optional[str],
        plugins: "PluginManager",
        job_id: int,
        delivery_id: int,
        attempt: int,
        member_id: str,
        reusable: bool = False,
        raw_fd: Optional[int] = None,
    ) -> Optional["HuntOutcome"]:
        """Build a row for a scan that matches its admitted plan and build.

        The worker computes its plan using the rules and settings it
        scanned with. For a final raw verdict, pass the still-open scan
        descriptor so both the descriptor and path can be rechecked.
        """
        if (
            not plan_hash
            or worker_plan_hash != plan_hash
            or not engine_build_hash
            or engine_build_hash != yarax.engine_build_hash()
            or any(plugin.is_filter for plugin in plugins.active_plugins)
        ):
            return None
        assert catalog.id is not None
        raw = catalog.source is None
        final = reusable and outcome.is_verdict
        raw_stamp = raw_checked_ns = None
        if final and raw and raw_fd is not None and catalog.raw_stamp:
            try:
                if (
                    filerecord.stamp(os.stat(fs_path(catalog.path)))
                    == filerecord.stamp(os.fstat(raw_fd))
                    == catalog.raw_stamp
                ):
                    raw_stamp = catalog.raw_stamp
                    raw_checked_ns = time_ns()
            except OSError:
                pass  # The file can disappear while the scan finishes.
        return cls(
            plan_hash=plan_hash,
            engine_build_hash=engine_build_hash,
            catalog_file_id=catalog.id,
            job_id=job_id,
            delivery_id=delivery_id,
            attempt=attempt,
            member_id=member_id,
            kind=outcome.kind,
            reason=outcome.reason,
            rules=list(outcome.rules),
            context=outcome.context or {},
            raw=raw,
            raw_stamp=raw_stamp,
            raw_checked_ns=raw_checked_ns,
            reusable=final and (not raw or raw_stamp is not None),
        )
