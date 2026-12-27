"""Find stored samples by their source path, and matches by file

Revision ID: a8c3e5f71d02
Revises: b6e1d4c9a273
"""

from alembic import op
import sqlalchemy as sa

revision = "a8c3e5f71d02"
down_revision = "b6e1d4c9a273"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # A source path can exceed PostgreSQL's btree key size.
    op.create_index(
        "ix_catalogfile_source",
        "catalogfile",
        ["source"],
        postgresql_using="hash",
        postgresql_where=sa.text("source IS NOT NULL"),
    )
    op.create_index(
        "ix_match_file", "match", ["file"], postgresql_using="hash"
    )


def downgrade() -> None:
    op.drop_index("ix_match_file", table_name="match")
    op.drop_index("ix_catalogfile_source", table_name="catalogfile")
