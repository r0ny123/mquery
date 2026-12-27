"""Per-file YARA-X records

Revision ID: c2d8e5f1a7b3
Revises: c5d2e8f4a1b6
"""

from alembic import op
import sqlalchemy as sa

revision = "c2d8e5f1a7b3"
down_revision = "c5d2e8f4a1b6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "yaraxfilerecord",
        sa.Column("sha256", sa.String(), nullable=False),
        sa.Column("build", sa.String(), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("record", sa.LargeBinary(), nullable=False),
        sa.PrimaryKeyConstraint("sha256", "build"),
    )
    op.create_table(
        "yaraxfilepath",
        sa.Column("path", sa.String(), nullable=False),
        sa.Column("sha256", sa.String(), nullable=False),
        sa.Column("stamp", sa.String(), nullable=False),
        sa.PrimaryKeyConstraint("path"),
    )


def downgrade() -> None:
    op.drop_table("yaraxfilepath")
    op.drop_table("yaraxfilerecord")
