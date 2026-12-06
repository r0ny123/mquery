"""Make Postgres the work queue: leased search steps, YARA-X batches as
rows, one match per file and job

Stop the workers before going either way. Searches that are running are
handed to the other version as incomplete with a retry due at once, so
its watchdog starts them again from their datasets.

Revision ID: b7e3f1a2c9d4
Revises: d4a40d3bdb81
"""

from alembic import op
import sqlalchemy as sa

revision = "b7e3f1a2c9d4"
down_revision = "d4a40d3bdb81"
branch_labels = None
depends_on = None

NOW = "CAST(EXTRACT(EPOCH FROM NOW()) AS BIGINT)"


def _restart_running(reason: str) -> None:
    """The steps of a running search mean something else to the other
    version. Drop them and let a retry start over."""
    op.execute(
        f"""
        UPDATE job
        SET status = 'incomplete',
            error = '{reason}',
            retry_at = {NOW},
            files_in_progress = 0
        WHERE status = 'processing'
        """
    )
    op.execute(
        """
        DELETE FROM jobdelivery d
        USING jobdataset s, jobagent a, job j
        WHERE d.dataset_id = s.id AND s.job_agent_id = a.id
          AND a.job_id = j.internal_id AND j.finished IS NULL
        """
    )


def upgrade() -> None:
    _restart_running("Search was moved to the Postgres work queue")

    op.add_column("jobdelivery", sa.Column("job_id", sa.Integer()))
    op.add_column("jobdelivery", sa.Column("agent_id", sa.Integer()))
    op.execute(
        """
        UPDATE jobdelivery d
        SET job_id = a.job_id, agent_id = a.agent_id
        FROM jobdataset s, jobagent a
        WHERE d.dataset_id = s.id AND s.job_agent_id = a.id
        """
    )
    # Steps whose worker group is gone can't be run, nor shown.
    op.execute(
        "DELETE FROM jobdelivery WHERE job_id IS NULL OR agent_id IS NULL"
    )
    op.alter_column("jobdelivery", "job_id", nullable=False)
    op.alter_column("jobdelivery", "agent_id", nullable=False)
    op.create_foreign_key(
        "jobdelivery_job_id_fkey",
        "jobdelivery",
        "job",
        ["job_id"],
        ["internal_id"],
        ondelete="CASCADE",
    )
    op.create_foreign_key(
        "jobdelivery_agent_id_fkey",
        "jobdelivery",
        "agentgroup",
        ["agent_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.add_column(
        "jobdelivery",
        sa.Column(
            "attempts", sa.Integer(), nullable=False, server_default="0"
        ),
    )
    op.add_column("jobdelivery", sa.Column("lease_until", sa.BigInteger()))
    op.add_column("jobdelivery", sa.Column("files", sa.JSON()))
    op.add_column(
        "jobdelivery",
        sa.Column(
            "matched", sa.BigInteger(), nullable=False, server_default="0"
        ),
    )
    op.add_column("jobdelivery", sa.Column("exceptions", sa.JSON()))
    op.add_column("jobdelivery", sa.Column("error", sa.String()))
    op.create_index(
        "ix_jobdelivery_queued",
        "jobdelivery",
        ["agent_id", "queued_at", "id"],
        postgresql_where=sa.text("state = 'queued'"),
    )
    op.create_index(
        "ix_jobdelivery_waiting",
        "jobdelivery",
        ["dataset_id", "part"],
        postgresql_where=sa.text("state = 'waiting'"),
    )
    op.create_index(
        "ix_jobdelivery_leased",
        "jobdelivery",
        ["lease_until"],
        postgresql_where=sa.text("state = 'claimed'"),
    )
    op.create_index(
        "ix_jobdelivery_job_state", "jobdelivery", ["job_id", "state"]
    )

    # One match per file and job: keep the first of any repeats.
    op.execute(
        """
        DELETE FROM match m
        USING match k
        WHERE m.job_id = k.job_id AND m.file = k.file AND m.id > k.id
        """
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_match_job_file ON match (job_id, md5(file))"
    )

    op.add_column("yaraxbatch", sa.Column("group_id", sa.String()))
    op.add_column("yaraxbatch", sa.Column("payload", sa.JSON()))
    op.add_column("yaraxbatch", sa.Column("lease_until", sa.BigInteger()))
    # Their names and verdicts were in Redis. Gone with it.
    op.execute(
        f"""
        UPDATE yaraxbatch
        SET state = 'aborted', reason = 'queue_moved', finished_at = {NOW}
        WHERE state = 'queued'
        """
    )
    op.create_index(
        "ix_yaraxbatch_queued",
        "yaraxbatch",
        ["group_id", "id"],
        postgresql_where=sa.text("state = 'queued'"),
    )


def downgrade() -> None:
    op.execute(
        f"""
        UPDATE yaraxbatch
        SET state = 'aborted', reason = 'queue_moved', finished_at = {NOW}
        WHERE state = 'queued'
        """
    )
    op.drop_index("ix_yaraxbatch_queued", table_name="yaraxbatch")
    for column in ("lease_until", "payload", "group_id"):
        op.drop_column("yaraxbatch", column)

    op.drop_index("uq_match_job_file", table_name="match")

    _restart_running("Search was moved back to the Redis work queue")
    # Steps of the leased queue that older code has no states for.
    op.execute(
        "DELETE FROM jobdelivery WHERE state IN "
        "('staged', 'waiting', 'failed', 'cancelled')"
    )
    op.drop_index("ix_jobdelivery_job_state", table_name="jobdelivery")
    op.drop_index("ix_jobdelivery_leased", table_name="jobdelivery")
    op.drop_index("ix_jobdelivery_waiting", table_name="jobdelivery")
    op.drop_index("ix_jobdelivery_queued", table_name="jobdelivery")
    op.drop_constraint(
        "jobdelivery_agent_id_fkey", "jobdelivery", type_="foreignkey"
    )
    op.drop_constraint(
        "jobdelivery_job_id_fkey", "jobdelivery", type_="foreignkey"
    )
    for column in (
        "error",
        "exceptions",
        "matched",
        "files",
        "lease_until",
        "attempts",
        "agent_id",
        "job_id",
    ):
        op.drop_column("jobdelivery", column)
