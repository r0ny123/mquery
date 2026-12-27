"""Drop queue columns nothing reads, and let a step that was never leased
have no token

Revision ID: e1f4a7c2b9d3
Revises: b7e3f1a2c9d4
"""

from alembic import op
import sqlalchemy as sa

revision = "e1f4a7c2b9d3"
down_revision = "b7e3f1a2c9d4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_column("jobdelivery", "issued_at")
    op.drop_column("jobdataset", "iterator")
    op.drop_column("jobagent", "task_in_progress")
    op.alter_column("jobdelivery", "token", nullable=True)


def downgrade() -> None:
    op.execute(
        "UPDATE jobdelivery SET token = 'unleased-' || id WHERE token IS NULL"
    )
    op.alter_column("jobdelivery", "token", nullable=False)
    op.add_column(
        "jobagent",
        sa.Column(
            "task_in_progress",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column("jobdataset", sa.Column("iterator", sa.String()))
    op.add_column(
        "jobdelivery",
        sa.Column(
            "issued_at", sa.BigInteger(), nullable=False, server_default="0"
        ),
    )
    op.execute("UPDATE jobdelivery SET issued_at = queued_at")
