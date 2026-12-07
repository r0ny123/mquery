"""Keep the ruleset version of a livehunt lease.

Stop the workers before upgrading or downgrading.

Revision ID: 5f3e8a7b2c91
Revises: d4a9e2b1c8f0
"""

from alembic import op
import sqlalchemy as sa

revision = "5f3e8a7b2c91"
down_revision = "d4a9e2b1c8f0"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "jobdelivery", sa.Column("livehunt_version", sa.BigInteger())
    )
    # The old leases did not record their version. Fence and retry them.
    op.execute(
        """
        UPDATE jobdelivery d
        SET state = 'queued', token = NULL, lease_until = NULL, deadline = NULL
        FROM job j
        WHERE d.job_id = j.internal_id AND j.livehunt AND d.state = 'claimed'
        """
    )


def downgrade() -> None:
    op.drop_column("jobdelivery", "livehunt_version")
