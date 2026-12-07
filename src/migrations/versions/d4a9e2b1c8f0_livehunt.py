"""Add livehunt tables and columns

Revision ID: d4a9e2b1c8f0
Revises: 4e7a2c9d1b63
"""

from alembic import op
import sqlalchemy as sa

revision = "d4a9e2b1c8f0"
down_revision = "4e7a2c9d1b63"
branch_labels = None
depends_on = None


def _fk(target: str, ondelete: str = "CASCADE") -> sa.ForeignKey:
    return sa.ForeignKey(target, ondelete=ondelete)


def upgrade() -> None:
    op.add_column(
        "job",
        sa.Column(
            "livehunt", sa.Boolean(), nullable=False, server_default="false"
        ),
    )
    op.add_column(
        "jobdelivery", sa.Column("livehunt_meta", sa.JSON(), nullable=True)
    )
    op.create_table(
        "livehuntversion",
        sa.Column("version", sa.BigInteger(), primary_key=True),
        sa.Column("rules", sa.JSON(), nullable=False),
        sa.Column(
            "job_id",
            sa.Integer(),
            _fk("job.internal_id"),
            nullable=False,
            unique=True,
        ),
        sa.Column("created", sa.BigInteger(), nullable=False),
    )
    op.create_table(
        "livehunt",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("agent_group", sa.String(), nullable=False, unique=True),
        sa.Column(
            "ruleset_version",
            sa.BigInteger(),
            _fk("livehuntversion.version", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("start_id", sa.BigInteger(), nullable=False),
        sa.Column("high_water", sa.BigInteger(), nullable=False),
        sa.Column(
            "job_id", sa.Integer(), _fk("job.internal_id"), nullable=False
        ),
        sa.Column(
            "dataset_id", sa.Integer(), _fk("jobdataset.id"), nullable=False
        ),
    )
    op.create_table(
        "livehuntoutcome",
        sa.Column(
            "catalog_file_id",
            sa.BigInteger(),
            _fk("catalogfile.id"),
            primary_key=True,
        ),
        sa.Column(
            "ruleset_version",
            sa.BigInteger(),
            _fk("livehuntversion.version"),
            primary_key=True,
        ),
        sa.Column("outcome", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=True),
        sa.Column("created", sa.BigInteger(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("livehuntoutcome")
    op.drop_table("livehunt")
    op.drop_table("livehuntversion")
    # Livehunt jobs would show up as searches that never end.
    op.execute("DELETE FROM job WHERE livehunt")
    op.drop_column("jobdelivery", "livehunt_meta")
    op.drop_column("job", "livehunt")
