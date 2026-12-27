"""Keep structured YARA-X rejection diagnostics.

Revision ID: c83b4d7e619a
Revises: 5f3e8a7b2c91
"""

from alembic import op
import sqlalchemy as sa

revision = "c83b4d7e619a"
down_revision = "5f3e8a7b2c91"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("yaraxruleset", sa.Column("diagnostics", sa.JSON()))


def downgrade() -> None:
    op.drop_column("yaraxruleset", "diagnostics")
