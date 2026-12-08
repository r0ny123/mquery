"""Record catalog retirements and files omitted from index builds.

Revision ID: 6d8c3a1f2b47
Revises: f1a9c8e2b406
"""

from alembic import op
import sqlalchemy as sa

revision = "6d8c3a1f2b47"
down_revision = "f1a9c8e2b406"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("catalogfile", sa.Column("retired_ns", sa.BigInteger()))
    op.create_index(
        "ix_catalogfile_retired",
        "catalogfile",
        ["agent_group", "id"],
        postgresql_where=sa.text("retired_ns IS NOT NULL"),
    )
    op.add_column(
        "indexgeneration",
        sa.Column(
            "not_indexed",
            sa.ARRAY(sa.BigInteger()),
            nullable=False,
            server_default="{}",
        ),
    )
    op.add_column(
        "job",
        sa.Column(
            "files_retired",
            sa.BigInteger(),
            nullable=False,
            server_default="0",
        ),
    )
    # In-flight searches with the old filter may already have queued a subset.
    op.execute(
        """
        WITH stopped AS (
            UPDATE job SET status = 'cancelled', retry_at = NULL,
                finished = CAST(EXTRACT(EPOCH FROM now()) AS BIGINT),
                error = 'Taint filters are no longer supported'
            WHERE cardinality(taints) > 0 AND
                (status IN ('new', 'processing') OR
                 (status = 'incomplete' AND retry_at IS NOT NULL))
            RETURNING internal_id
        )
        UPDATE jobdelivery SET state = 'cancelled', lease_until = NULL, deadline = NULL
        WHERE job_id IN (SELECT internal_id FROM stopped)
            AND state IN ('staged', 'waiting', 'queued', 'claimed')
        """
    )
    op.drop_column("job", "taints")
    op.drop_column("catalogfile", "taints")


def downgrade() -> None:
    # Older workers would silently miss candidates in these generations.
    op.execute(
        """
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM indexgeneration WHERE cardinality(not_indexed) > 0)
            THEN RAISE EXCEPTION 'Cannot downgrade while generations have unindexed files';
            END IF;
        END $$
        """
    )
    op.add_column(
        "catalogfile",
        sa.Column(
            "taints",
            sa.ARRAY(sa.String()),
            nullable=False,
            server_default="{}",
        ),
    )
    op.add_column(
        "job", sa.Column("taints", sa.ARRAY(sa.String()), server_default="{}")
    )
    op.alter_column("job", "taints", server_default=None)
    op.drop_column("job", "files_retired")
    op.drop_column("indexgeneration", "not_indexed")
    op.drop_index("ix_catalogfile_retired", table_name="catalogfile")
    op.drop_column("catalogfile", "retired_ns")
