"""Lanes, the cost guard's pilot and the shared sweep

Searches get a lane (interactive, batch or sweep), a byte budget and a
count of the bytes they scanned. Queued steps carry their lane, and
workers take the first lane first. A shared sweep is a job row of its
own that its member searches point to. The pilot's files and sizes get
a table.

Revision ID: c5d2e8f4a1b6
Revises: e1f4a7c2b9d3
"""

from alembic import op
import sqlalchemy as sa

revision = "c5d2e8f4a1b6"
down_revision = "e1f4a7c2b9d3"
branch_labels = None
depends_on = None

NOW = "CAST(EXTRACT(EPOCH FROM NOW()) AS BIGINT)"


def upgrade() -> None:
    op.add_column(
        "job",
        sa.Column("lane", sa.String(), nullable=False, server_default="batch"),
    )
    op.add_column("job", sa.Column("lane_reason", sa.String(), nullable=True))
    op.add_column(
        "job",
        sa.Column(
            "byte_budget", sa.BigInteger(), nullable=False, server_default="0"
        ),
    )
    op.add_column(
        "job",
        sa.Column(
            "bytes_scanned",
            sa.BigInteger(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column(
        "job",
        sa.Column(
            "sweep_timeouts", sa.Integer(), nullable=False, server_default="0"
        ),
    )
    op.add_column("job", sa.Column("estimate", sa.JSON(), nullable=True))
    op.add_column(
        "job",
        sa.Column(
            "shared_sweep",
            sa.Boolean(),
            nullable=False,
            server_default="false",
        ),
    )
    op.add_column(
        "job",
        sa.Column(
            "sweep_id",
            sa.Integer(),
            sa.ForeignKey("job.internal_id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index("ix_job_sweep_id", "job", ["sweep_id"])

    op.add_column(
        "jobdelivery",
        sa.Column(
            "lane", sa.SmallInteger(), nullable=False, server_default="1"
        ),
    )
    op.drop_index("ix_jobdelivery_queued", table_name="jobdelivery")
    op.create_index(
        "ix_jobdelivery_queued",
        "jobdelivery",
        ["agent_id", "lane", "queued_at", "id"],
        postgresql_where=sa.text("state = 'queued'"),
    )

    op.create_table(
        "pilotfile",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("backend", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("weight", sa.Float(), nullable=False, server_default="1"),
        sa.Column(
            "taints",
            sa.ARRAY(sa.String()),
            nullable=False,
            server_default="{}",
        ),
        sa.UniqueConstraint("backend", "name", name="uq_pilotfile_name"),
    )


def downgrade() -> None:
    # The older version has no sweep. Searches waiting for one, or in
    # one, may have no datasets pinned, so a retry there would find
    # nothing and call it done. They end, and the sweeps themselves go.
    op.execute(
        f"""
        UPDATE job
        SET status = 'incomplete',
            error = 'The shared sweep was removed before this search ran: '
                    'submit it again',
            retry_at = NULL,
            finished = {NOW},
            files_in_progress = 0
        WHERE lane = 'sweep' AND NOT shared_sweep
          AND status = 'processing'
        """
    )
    op.execute("DELETE FROM job WHERE shared_sweep")

    op.drop_table("pilotfile")
    op.drop_index("ix_jobdelivery_queued", table_name="jobdelivery")
    op.create_index(
        "ix_jobdelivery_queued",
        "jobdelivery",
        ["agent_id", "queued_at", "id"],
        postgresql_where=sa.text("state = 'queued'"),
    )
    op.drop_column("jobdelivery", "lane")
    op.drop_index("ix_job_sweep_id", table_name="job")
    for column in (
        "sweep_id",
        "shared_sweep",
        "estimate",
        "sweep_timeouts",
        "bytes_scanned",
        "byte_budget",
        "lane_reason",
        "lane",
    ):
        op.drop_column("job", column)
