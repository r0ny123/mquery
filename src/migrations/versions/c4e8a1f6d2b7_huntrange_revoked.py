"""Revoke the ranges of a plan whose index a canary caught missing a match

Revision ID: c4e8a1f6d2b7
Revises: a8c3e5f7b912
"""

from alembic import op
import sqlalchemy as sa

revision = "c4e8a1f6d2b7"
down_revision = "a8c3e5f7b912"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "huntrange", sa.Column("revoked_seq", sa.BigInteger(), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("huntrange", "revoked_seq")
