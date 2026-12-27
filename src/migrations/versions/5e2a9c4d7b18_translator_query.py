"""Translator query and explanation stored with the job
Revision ID: 5e2a9c4d7b18
Revises: 3b7c1f0a9e52
"""

from alembic import op
import sqlalchemy as sa


revision = "5e2a9c4d7b18"
down_revision = "3b7c1f0a9e52"
branch_labels = None
depends_on = None

COLUMNS = (
    ("translator_mode", sa.String()),
    ("translator_key", sa.String()),
    ("translation", sa.JSON()),
    ("translator_note", sa.String()),
    ("yaraparse_query", sa.String()),
    ("translator_query", sa.String()),
)


def upgrade() -> None:
    for name, kind in COLUMNS:
        op.add_column("yaraxjob", sa.Column(name, kind, nullable=True))
    op.create_index("ix_yaraxjob_ruleset_id", "yaraxjob", ["ruleset_id"])


def downgrade() -> None:
    op.drop_index("ix_yaraxjob_ruleset_id", table_name="yaraxjob")
    for name, _ in reversed(COLUMNS):
        op.drop_column("yaraxjob", name)
