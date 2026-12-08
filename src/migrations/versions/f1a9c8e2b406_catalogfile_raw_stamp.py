"""Remember the file stamp of raw catalog registrations

Revision ID: f1a9c8e2b406
Revises: c4e9b1d7a3f2
"""

from alembic import op
import sqlalchemy as sa

revision = "f1a9c8e2b406"
down_revision = "c4e9b1d7a3f2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("catalogfile", sa.Column("raw_stamp", sa.String()))
    # A raw path can exceed PostgreSQL's btree key size.
    op.create_index(
        "ix_catalogfile_raw_path",
        "catalogfile",
        ["path"],
        postgresql_using="hash",
        postgresql_where=sa.text("source IS NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_catalogfile_raw_path", table_name="catalogfile")
    op.drop_column("catalogfile", "raw_stamp")
