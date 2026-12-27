"""Keep how long a search took, next to its predicted cost, and sum the
retired catalog files from their index alone

Revision ID: e3a7c1d9b5f2
Revises: a8c3e5f71d02
"""

from alembic import op
import sqlalchemy as sa

revision = "e3a7c1d9b5f2"
down_revision = "a8c3e5f71d02"
branch_labels = None
depends_on = None


def _retired_index(include: list) -> None:
    op.drop_index("ix_catalogfile_retired", table_name="catalogfile")
    op.create_index(
        "ix_catalogfile_retired",
        "catalogfile",
        ["agent_group", "id"],
        postgresql_where=sa.text("retired_ns IS NOT NULL"),
        postgresql_include=include,
    )


def upgrade() -> None:
    # Fail rather than queue behind a long read of a table while holding
    # a lock that blocks every other query of it.
    op.execute("SET lock_timeout = '10s'")
    op.add_column("job", sa.Column("wall_ns", sa.BigInteger()))
    # The cost guard and the editor subtract the retired files' sizes on
    # every estimate: an index-only scan instead of a heap read per file.
    _retired_index(["size", "retired_ns", "superseded_by"])
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    op.execute("SET lock_timeout = '10s'")
    _retired_index([])
    op.drop_column("job", "wall_ns")
    op.execute("RESET lock_timeout")
