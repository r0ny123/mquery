"""Record the bytes of index a search's selects read.

Revision ID: c4e9b1d7a3f2
Revises: 8d2a6f4c1e90
"""

from alembic import op
import sqlalchemy as sa

revision = "c4e9b1d7a3f2"
down_revision = "8d2a6f4c1e90"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "job",
        sa.Column(
            "index_bytes",
            sa.BigInteger(),
            nullable=False,
            server_default="0",
        ),
    )


def downgrade() -> None:
    op.drop_column("job", "index_bytes")
