"""Store file count and previous generation on indexgeneration

Revision ID: 9b4d2e7c1a30
Revises: 8a3c9e1f4d20
"""

from alembic import op
import sqlalchemy as sa

revision = "9b4d2e7c1a30"
down_revision = "8a3c9e1f4d20"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "indexgeneration",
        sa.Column(
            "file_count", sa.BigInteger(), nullable=False, server_default="0"
        ),
    )
    op.add_column(
        "indexgeneration",
        sa.Column("previous", sa.BigInteger(), nullable=True),
    )
    op.execute(
        "UPDATE indexgeneration g SET file_count = ("
        " SELECT count(*) FROM catalogfile c"
        " WHERE c.agent_group = g.agent_group AND c.id <= g.watermark"
        ")"
    )


def downgrade() -> None:
    op.drop_column("indexgeneration", "previous")
    op.drop_column("indexgeneration", "file_count")
