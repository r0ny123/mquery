"""Git sources of library rule sets, and their searches

Revision ID: a8c3e5f7b912
Revises: d2c7f4a9e1b5
"""

from alembic import op
import sqlalchemy as sa

revision = "a8c3e5f7b912"
down_revision = "d2c7f4a9e1b5"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "librarysource",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(), nullable=False, unique=True),
        sa.Column("url", sa.String(), nullable=False),
        sa.Column("branch", sa.String(), nullable=False),
        sa.Column("glob", sa.String(), nullable=False),
        sa.Column("owner", sa.String(), nullable=False),
        sa.Column("interval", sa.Integer(), nullable=False),
        sa.Column("commit", sa.String()),
        sa.Column("synced", sa.BigInteger(), nullable=False),
        sa.Column("report", sa.JSON()),
    )
    op.create_table(
        "librarysearch",
        sa.Column("rule_id", sa.BigInteger(), primary_key=True),
        sa.Column("source_sha", sa.String(), nullable=False),
        sa.Column("job", sa.String()),
        sa.Column("note", sa.String(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("librarysearch")
    op.drop_table("librarysource")
