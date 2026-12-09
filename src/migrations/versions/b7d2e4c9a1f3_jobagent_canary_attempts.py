"""Track pending canary audits of finished hunts

Revision ID: b7d2e4c9a1f3
Revises: 24f78e36b59c
"""

from alembic import op
import sqlalchemy as sa

revision = "b7d2e4c9a1f3"
down_revision = "24f78e36b59c"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("jobagent", sa.Column("canary_attempts", sa.SmallInteger()))
    op.create_index(
        "ix_jobagent_canary_pending",
        "jobagent",
        ["agent_id"],
        postgresql_where=sa.text("canary_attempts IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_jobagent_canary_pending", table_name="jobagent")
    op.drop_column("jobagent", "canary_attempts")
