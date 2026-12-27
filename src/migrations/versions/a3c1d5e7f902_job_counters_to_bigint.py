"""Widen job counters and timestamps to bigint
Revision ID: a3c1d5e7f902
Revises: f623e1057b00
Create Date: 2026-12-05 12:00:00.000000
"""

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = "a3c1d5e7f902"
down_revision = "f623e1057b00"
branch_labels = None
depends_on = None

# Columns of the job table that were int4. The file counters can pass 2^31
# on a big enough index, and the timestamps stop fitting in 2038.
COLUMNS = {
    "submitted": False,
    "finished": True,  # nullable
    "files_limit": False,
    "files_processed": False,
    "files_matched": False,
    "files_in_progress": False,
    "total_files": False,
    "files_errored": False,
}

INT4_MAX = 2**31 - 1


def upgrade() -> None:
    # Widening int4 -> int8 can't lose data. It rewrites the table, which is
    # fine, the job table is small compared to the match table.
    for name, nullable in COLUMNS.items():
        op.alter_column(
            "job",
            name,
            existing_type=sa.Integer(),
            type_=sa.BigInteger(),
            existing_nullable=nullable,
        )


def downgrade() -> None:
    # Going back can't be lossless once a value is above int4. Clamp those
    # instead of failing half way through (NULLs stay NULL; LEAST() would turn them
    # into the maximum).
    for name, nullable in COLUMNS.items():
        op.alter_column(
            "job",
            name,
            existing_type=sa.BigInteger(),
            type_=sa.Integer(),
            existing_nullable=nullable,
            postgresql_using=(
                f"CASE WHEN {name} > {INT4_MAX} THEN {INT4_MAX} "
                f"ELSE {name} END::integer"
            ),
        )
