"""Keep when each catalog file was added and each index generation
published, for the corpus page

Revision ID: c4e9a2d7f318
Revises: e3a7c1d9b5f2
"""

from alembic import op
import sqlalchemy as sa

revision = "c4e9a2d7f318"
down_revision = "e3a7c1d9b5f2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("SET lock_timeout = '10s'")
    # Nullable with no default: older rows stay as they are, unrewritten.
    op.add_column("catalogfile", sa.Column("added_ns", sa.BigInteger()))
    op.add_column(
        "indexgeneration", sa.Column("published_ns", sa.BigInteger())
    )
    # The corpus page sums the last day's files from the index alone.
    op.create_index(
        "ix_catalogfile_added",
        "catalogfile",
        ["added_ns"],
        postgresql_where=sa.text("added_ns IS NOT NULL"),
        postgresql_include=["agent_group", "size"],
    )
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    op.drop_index("ix_catalogfile_added", table_name="catalogfile")
    op.drop_column("indexgeneration", "published_ns")
    op.drop_column("catalogfile", "added_ns")
