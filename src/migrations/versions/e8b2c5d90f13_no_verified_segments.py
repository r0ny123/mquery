"""Drop the record of segment files that were read through

Revision ID: e8b2c5d90f13
Revises: f4b81c6d7e92
"""

from alembic import op
import sqlalchemy as sa

revision = "e8b2c5d90f13"
down_revision = "f4b81c6d7e92"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("SET lock_timeout = '10s'")
    op.drop_table("verifiedsegment")
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    op.create_table(
        "verifiedsegment",
        sa.Column("path", sa.String(), primary_key=True),
        sa.Column("sha256", sa.String(), nullable=False),
        sa.Column("stamp", sa.String(), nullable=False),
    )
