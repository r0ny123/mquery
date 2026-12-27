"""The diff of a search kept live and the webhook outbox.

Revision ID: b5d2e8f1a3c7
Revises: c4e9a2d7f318
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "b5d2e8f1a3c7"
down_revision = "c4e9a2d7f318"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("SET lock_timeout = '10s'")
    op.add_column("job", sa.Column("diff_mark", sa.BigInteger()))
    for name in ("diff_gone", "diff_sent"):
        op.add_column(
            "job", sa.Column(name, postgresql.ARRAY(sa.BigInteger()))
        )
    op.add_column("job", sa.Column("webhook", sa.String()))
    op.create_table(
        "webhookoutbox",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("source", sa.String(), nullable=False),
        sa.Column("url", sa.String(), nullable=False),
        sa.Column("key", sa.String(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("created", sa.BigInteger(), nullable=False),
        sa.Column("next_try", sa.BigInteger()),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("sent", sa.BigInteger()),
        sa.Column("error", sa.String()),
    )
    op.create_index("ix_webhookoutbox_source", "webhookoutbox", ["source"])
    op.create_index(
        "ix_webhookoutbox_due",
        "webhookoutbox",
        ["next_try"],
        postgresql_where=sa.text("sent IS NULL"),
    )
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    op.execute("SET lock_timeout = '10s'")
    op.drop_table("webhookoutbox")
    for name in ("webhook", "diff_sent", "diff_gone", "diff_mark"):
        op.drop_column("job", name)
    op.execute("RESET lock_timeout")
