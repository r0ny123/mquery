"""Keep catalog counts, and index open searches and their groups

Revision ID: d1f7a4c8e260
Revises: c9d4f2a6b318
"""

from alembic import op
import sqlalchemy as sa

revision = "d1f7a4c8e260"
down_revision = "c9d4f2a6b318"
branch_labels = None
depends_on = None

CATALOG_LOCK = 0x5332CA7A


def upgrade() -> None:
    op.execute("SET lock_timeout = '10s'")
    # No row can then commit below one that is counted. Before any table is
    # locked, as whoever adds files takes them.
    op.execute(f"SELECT pg_advisory_xact_lock({CATALOG_LOCK})")
    op.create_table(
        "catalogcount",
        sa.Column("agent_group", sa.String(), primary_key=True),
        sa.Column(
            "last_id", sa.BigInteger(), primary_key=True, autoincrement=False
        ),
        sa.Column("files", sa.BigInteger(), nullable=False),
        sa.Column("stored", sa.BigInteger(), nullable=False),
    )
    op.create_index(
        "ix_catalogfile_retired_stored",
        "catalogfile",
        ["agent_group", "id"],
        postgresql_where=sa.text(
            "retired_ns IS NOT NULL AND source IS NOT NULL"
        ),
        postgresql_include=["retired_ns"],
    )
    op.create_index("ix_jobagent_job_id", "jobagent", ["job_id"])
    op.create_index(
        "ix_job_processing",
        "job",
        ["internal_id"],
        postgresql_where=sa.text("status = 'processing'"),
    )
    op.create_index(
        "ix_job_retry",
        "job",
        ["retry_at"],
        postgresql_where=sa.text("retry_at IS NOT NULL"),
    )
    op.execute(
        """
        INSERT INTO catalogcount (agent_group, last_id, files, stored)
        SELECT agent_group, max(id), sum(count(*)) OVER w,
               sum(count(source)) OVER w
        FROM catalogfile GROUP BY agent_group, id / 4096
        WINDOW w AS (PARTITION BY agent_group ORDER BY id / 4096)
        """
    )
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    op.execute("SET lock_timeout = '10s'")
    op.drop_index("ix_job_retry", table_name="job")
    op.drop_index("ix_job_processing", table_name="job")
    op.drop_index("ix_jobagent_job_id", table_name="jobagent")
    op.drop_index("ix_catalogfile_retired_stored", table_name="catalogfile")
    op.drop_table("catalogcount")
    op.execute("RESET lock_timeout")
