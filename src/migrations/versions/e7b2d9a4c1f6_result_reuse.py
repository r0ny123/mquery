"""Take over a finished search's results when the same rules run again.

Revision ID: e7b2d9a4c1f6
Revises: 2b19e43b8f76
"""

from alembic import op
import sqlalchemy as sa

revision = "e7b2d9a4c1f6"
down_revision = "2b19e43b8f76"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("job", sa.Column("reused_from", sa.String()))
    op.add_column(
        "job",
        sa.Column(
            "candidates_reused",
            sa.BigInteger(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column("job", sa.Column("reuse_key", sa.String()))
    op.create_index("ix_job_reuse_key", "job", ["reuse_key"])
    op.add_column("jobagent", sa.Column("reuse_floor", sa.BigInteger()))


def downgrade() -> None:
    op.drop_column("jobagent", "reuse_floor")
    op.drop_index("ix_job_reuse_key", table_name="job")
    op.drop_column("job", "reuse_key")
    op.drop_column("job", "candidates_reused")
    op.drop_column("job", "reused_from")
