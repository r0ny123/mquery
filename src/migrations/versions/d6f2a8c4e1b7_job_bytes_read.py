"""Record the bytes a search read from disk.

Revision ID: d6f2a8c4e1b7
Revises: b3e6d1f8a2c7
"""

from alembic import op
import sqlalchemy as sa

revision = "d6f2a8c4e1b7"
down_revision = "b3e6d1f8a2c7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "job",
        sa.Column(
            "bytes_read",
            sa.BigInteger(),
            nullable=False,
            server_default="0",
        ),
    )


def downgrade() -> None:
    op.drop_column("job", "bytes_read")
