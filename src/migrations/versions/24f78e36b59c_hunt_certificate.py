"""Store finished hunt certificates and their coverage evidence."""

from alembic import op
import sqlalchemy as sa

revision = "24f78e36b59c"
down_revision = "91d3f2a6c847"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("job", sa.Column("certificate", sa.JSON()))
    op.add_column(
        "jobdelivery", sa.Column("candidate_ids", sa.ARRAY(sa.BigInteger()))
    )
    op.add_column("jobdelivery", sa.Column("outcome_counts", sa.JSON()))
    op.add_column(
        "indexgeneration", sa.Column("raw_rechecked_ns", sa.BigInteger())
    )
    op.add_column("jobagent", sa.Column("raw_rechecked_ns", sa.BigInteger()))


def downgrade() -> None:
    op.drop_column("jobagent", "raw_rechecked_ns")
    op.drop_column("indexgeneration", "raw_rechecked_ns")
    op.drop_column("jobdelivery", "outcome_counts")
    op.drop_column("jobdelivery", "candidate_ids")
    op.drop_column("job", "certificate")
