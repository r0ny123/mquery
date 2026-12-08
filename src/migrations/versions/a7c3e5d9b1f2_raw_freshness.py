"""Keep compiled rules' imports, superseded raw rows and the recheck cursor

Revision ID: a7c3e5d9b1f2
Revises: 6d8c3a1f2b47
"""

from alembic import op
import sqlalchemy as sa

revision = "a7c3e5d9b1f2"
down_revision = "6d8c3a1f2b47"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("yaraxruleset", sa.Column("imports", sa.JSON()))
    op.add_column("catalogfile", sa.Column("superseded_by", sa.BigInteger()))
    op.add_column(
        "indexgeneration",
        sa.Column(
            "recheck_cursor",
            sa.BigInteger(),
            nullable=False,
            server_default="0",
        ),
    )


def downgrade() -> None:
    op.drop_column("indexgeneration", "recheck_cursor")
    op.drop_column("catalogfile", "superseded_by")
    op.drop_column("yaraxruleset", "imports")
