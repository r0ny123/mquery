"""Let a select of every file read its batches as the window moves on

Revision ID: a8d3f5c2e7b1
Revises: 7ac514bef223
"""

from alembic import op
import sqlalchemy as sa

revision = "a8d3f5c2e7b1"
down_revision = "7ac514bef223"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("jobdataset", sa.Column("stream_next", sa.BigInteger()))
    op.add_column("jobdataset", sa.Column("stream_floor", sa.BigInteger()))


def downgrade() -> None:
    # A search still streaming would never get its later batches: retry
    # it, which selects again the old way.
    op.execute(
        """
        UPDATE job SET status = 'incomplete', retry_at = 0,
            error = 'Interrupted by a downgrade'
        WHERE status = 'processing' AND internal_id IN (
            SELECT a.job_id FROM jobagent a
            JOIN jobdataset d ON d.job_agent_id = a.id
            WHERE d.stream_next IS NOT NULL)
        """
    )
    op.drop_column("jobdataset", "stream_floor")
    op.drop_column("jobdataset", "stream_next")
