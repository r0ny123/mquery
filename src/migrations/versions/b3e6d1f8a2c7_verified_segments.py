"""Remember which segment files were read through and verified

Revision ID: b3e6d1f8a2c7
Revises: a8d3f5c2e7b1
"""

from alembic import op
import sqlalchemy as sa

revision = "b3e6d1f8a2c7"
down_revision = "a8d3f5c2e7b1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Starts empty: a segment published before is read through once,
    # the first time it is opened.
    op.create_table(
        "verifiedsegment",
        sa.Column("path", sa.String(), primary_key=True),
        sa.Column("sha256", sa.String(), nullable=False),
        sa.Column("stamp", sa.String(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("verifiedsegment")
