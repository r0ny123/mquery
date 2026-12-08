"""Record the CPU cost of a ruleset before it joins a shared sweep."""

import sqlalchemy as sa
from alembic import op

revision = "8d2a6f4c1e90"
down_revision = "d6f2a8c4e1b7"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("yaraxruleset", sa.Column("sweep_sample", sa.String()))
    op.add_column("yaraxruleset", sa.Column("sweep_cost", sa.Float()))


def downgrade():
    op.drop_column("yaraxruleset", "sweep_cost")
    op.drop_column("yaraxruleset", "sweep_sample")
