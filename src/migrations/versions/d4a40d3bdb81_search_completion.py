"""Pin search datasets and record what each attempt has covered

Stop the workers before going either way: a worker of the other version
does not understand the searches that are still running, so those are
closed here as incomplete instead of being left to it.

Revision ID: d4a40d3bdb81
Revises: 5e2a9c4d7b18
"""

from alembic import op
import sqlalchemy as sa

revision = "d4a40d3bdb81"
down_revision = "5e2a9c4d7b18"
branch_labels = None
depends_on = None

NOW = "CAST(EXTRACT(EPOCH FROM NOW()) AS BIGINT)"


def upgrade() -> None:
    # PostgreSQL requires the new enum value to be committed before use.
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE jobstatus ADD VALUE IF NOT EXISTS 'incomplete'")

    op.create_unique_constraint("uq_job_id", "job", ["id"])
    # Searches from before this change keep attempt 0.
    op.add_column(
        "job",
        sa.Column(
            "attempt_no", sa.Integer(), nullable=False, server_default="0"
        ),
    )
    op.add_column("job", sa.Column("last_progress", sa.BigInteger()))
    op.add_column("job", sa.Column("retry_at", sa.BigInteger()))
    op.add_column("job", sa.Column("ursadb_query", sa.String()))
    op.add_column("job", sa.Column("pinned_ns", sa.BigInteger()))
    op.add_column(
        "job",
        sa.Column(
            "required_plugins",
            sa.ARRAY(sa.String()),
            nullable=False,
            server_default="{}",
        ),
    )
    op.add_column(
        "job",
        sa.Column(
            "files_filtered",
            sa.BigInteger(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column("jobagent", sa.Column("ursadb_url", sa.String()))
    op.add_column("queuedfile", sa.Column("held_until", sa.BigInteger()))
    op.create_table(
        "jobdataset",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "job_agent_id",
            sa.Integer(),
            sa.ForeignKey("jobagent.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("dataset_id", sa.String(), nullable=False),
        sa.Column("iterator", sa.String()),
        sa.Column("expected", sa.BigInteger()),
        sa.Column("covered", sa.BigInteger(), nullable=False),
        sa.UniqueConstraint(
            "job_agent_id", "dataset_id", name="uq_jobdataset_pin"
        ),
        sa.CheckConstraint(
            "covered >= 0 AND (expected IS NULL OR "
            "(expected >= 0 AND covered <= expected))",
            name="ck_jobdataset_counts",
        ),
    )
    op.create_table(
        "jobdelivery",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "dataset_id",
            sa.Integer(),
            sa.ForeignKey("jobdataset.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("part", sa.BigInteger(), nullable=False),
        sa.Column("count", sa.BigInteger(), nullable=False),
        sa.Column("token", sa.String(), nullable=False),
        sa.Column("timeout", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(), nullable=False),
        sa.Column("queued_at", sa.BigInteger(), nullable=False),
        sa.Column("issued_at", sa.BigInteger(), nullable=False),
        sa.Column("deadline", sa.BigInteger()),
        sa.Column("start_offset", sa.BigInteger()),
        sa.Column("end_offset", sa.BigInteger()),
        sa.Column("manifest_sha256", sa.String()),
        sa.Column("filtered", sa.BigInteger(), nullable=False),
        sa.UniqueConstraint("dataset_id", "part", name="uq_jobdelivery_step"),
        sa.CheckConstraint(
            "count >= 0 AND filtered >= 0 AND filtered <= count AND "
            "(start_offset IS NULL OR (start_offset >= 0 AND "
            "end_offset = start_offset + count))",
            name="ck_jobdelivery_counts",
        ),
    )
    op.create_index("ix_jobdelivery_dataset_id", "jobdelivery", ["dataset_id"])
    op.create_index("ix_jobdelivery_token", "jobdelivery", ["token"])
    op.create_index(
        "ix_jobdataset_job_agent_id", "jobdataset", ["job_agent_id"]
    )
    op.execute(
        f"""
        UPDATE job
        SET status = 'incomplete',
            error = 'Search was submitted before datasets could be pinned',
            finished = {NOW},
            files_in_progress = 0
        WHERE status IN ('new', 'processing')
        """
    )


def downgrade() -> None:
    # The older code cannot carry on a search that is running or waiting
    # for a retry, and has no "incomplete". Close those searches, with a
    # finish time and a reason, and show every incomplete one as
    # cancelled (PostgreSQL cannot remove an enum label).
    op.execute(
        f"""
        UPDATE job
        SET status = 'cancelled',
            error = COALESCE(
                error, 'Search was stopped by a downgrade of mquery'
            ),
            finished = COALESCE(finished, {NOW}),
            files_in_progress = 0
        WHERE status IN ('new', 'processing', 'incomplete')
        """
    )
    op.drop_table("jobdelivery")
    op.drop_table("jobdataset")
    op.drop_column("jobagent", "ursadb_url")
    op.drop_column("queuedfile", "held_until")
    for column in (
        "files_filtered",
        "required_plugins",
        "pinned_ns",
        "ursadb_query",
        "retry_at",
        "last_progress",
        "attempt_no",
    ):
        op.drop_column("job", column)
    op.drop_constraint("uq_job_id", "job", type_="unique")
