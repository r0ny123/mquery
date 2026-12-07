"""Mark the catalog files kept in the sample store

Revision ID: 4e7a2c9d1b63
Revises: 9b4d2e7c1a30
"""

from alembic import op
import sqlalchemy as sa

revision = "4e7a2c9d1b63"
down_revision = "9b4d2e7c1a30"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "catalogfile", sa.Column("source", sa.LargeBinary(), nullable=True)
    )
    op.create_index(
        "ix_catalogfile_stored",
        "catalogfile",
        ["path"],
        postgresql_where=sa.text("source IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_catalogfile_stored", table_name="catalogfile")
    op.drop_column("catalogfile", "source")
