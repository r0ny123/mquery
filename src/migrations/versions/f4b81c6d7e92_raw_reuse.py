"""Reuse the verdicts of raw files that did not change

Revision ID: f4b81c6d7e92
Revises: d1f7a4c8e260
"""

from alembic import op
import sqlalchemy as sa

revision = "f4b81c6d7e92"
down_revision = "d1f7a4c8e260"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("SET lock_timeout = '10s'")
    op.add_column("jobdelivery", sa.Column("exact", sa.Boolean()))
    op.add_column("huntrange", sa.Column("raw", sa.Boolean()))


def downgrade() -> None:
    op.execute("SET lock_timeout = '10s'")
    op.drop_column("huntrange", "raw")
    op.drop_column("jobdelivery", "exact")
