"""Record the number of bytes scanned for each catalog file.

Revision ID: 2b19e43b8f76
Revises: c83b4d7e619a
"""

from alembic import op
import sqlalchemy as sa

revision = "2b19e43b8f76"
down_revision = "c83b4d7e619a"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("catalogfile", sa.Column("size", sa.BigInteger()))


def downgrade() -> None:
    op.drop_column("catalogfile", "size")
