"""Add stage-2 catalog, generation table and job generation pins

Revision ID: 8a3c9e1f4d20
Revises: f4a1c8e2b9d0
"""

from alembic import op
import sqlalchemy as sa

revision = "8a3c9e1f4d20"
down_revision = "f4a1c8e2b9d0"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "catalogfile",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("agent_group", sa.String(), nullable=False),
        sa.Column("path", sa.LargeBinary(), nullable=False),
        sa.Column(
            "taints",
            sa.ARRAY(sa.String()),
            nullable=False,
            server_default="{}",
        ),
        sa.Column("sha256", sa.String(), nullable=True),
        sa.Column("size", sa.BigInteger(), nullable=True),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
    )
    op.create_index(
        "ix_catalogfile_group_id", "catalogfile", ["agent_group", "id"]
    )

    op.create_table(
        "indexgeneration",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("agent_group", sa.String(), nullable=False),
        sa.Column("generation", sa.BigInteger(), nullable=False),
        sa.Column(
            "watermark", sa.BigInteger(), nullable=False, server_default="0"
        ),
        sa.Column("manifest", sa.JSON(), nullable=False),
        sa.Column(
            "current", sa.Boolean(), nullable=False, server_default="false"
        ),
        sa.Column("published_at", sa.BigInteger(), nullable=False),
        sa.UniqueConstraint(
            "agent_group", "generation", name="uq_indexgeneration_group_gen"
        ),
    )
    op.create_index(
        "ix_indexgeneration_agent_group", "indexgeneration", ["agent_group"]
    )
    op.create_index(
        "uq_indexgeneration_current",
        "indexgeneration",
        ["agent_group"],
        unique=True,
        postgresql_where=sa.text("current = true"),
    )

    op.add_column(
        "jobagent",
        sa.Column(
            "generation_id",
            sa.Integer(),
            sa.ForeignKey("indexgeneration.id", ondelete="RESTRICT"),
            nullable=True,
        ),
    )
    op.add_column(
        "jobagent",
        sa.Column("tail_watermark", sa.BigInteger(), nullable=True),
    )
    op.create_index("ix_jobagent_generation_id", "jobagent", ["generation_id"])


def downgrade() -> None:
    op.drop_index("ix_jobagent_generation_id", table_name="jobagent")
    op.drop_column("jobagent", "tail_watermark")
    op.drop_column("jobagent", "generation_id")

    op.drop_index("uq_indexgeneration_current", table_name="indexgeneration")
    op.drop_index(
        "ix_indexgeneration_agent_group", table_name="indexgeneration"
    )
    op.drop_table("indexgeneration")

    op.drop_index("ix_catalogfile_group_id", table_name="catalogfile")
    op.drop_table("catalogfile")
