"""Tables for the YARA-X worker: compiled rulesets and shadow outcomes
Revision ID: 3b7c1f0a9e52
Revises: a3c1d5e7f902
"""

from alembic import op
import sqlalchemy as sa


revision = "3b7c1f0a9e52"
down_revision = "a3c1d5e7f902"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "yaraxruleset",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("source_sha256", sa.String(), nullable=False),
        sa.Column("engine_version", sa.String(), nullable=False),
        sa.Column("options", sa.String(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("error", sa.String(), nullable=True),
        sa.Column("warnings", sa.Integer(), nullable=False),
        sa.Column("compiled", sa.LargeBinary(), nullable=True),
        sa.Column("compiled_sha256", sa.String(), nullable=True),
        sa.Column("compiled_mac", sa.String(), nullable=True),
        sa.Column("compile_seconds", sa.Float(), nullable=False),
        sa.Column("created", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("source_sha256", "engine_version", "options"),
    )
    op.create_index(
        "ix_yaraxruleset_source_sha256", "yaraxruleset", ["source_sha256"]
    )
    op.create_table(
        "yaraxjob",
        sa.Column("job_id", sa.Integer(), nullable=False),
        sa.Column("ruleset_id", sa.Integer(), nullable=True),
        sa.Column("unavailable", sa.String(), nullable=True),
        sa.ForeignKeyConstraint(
            ["job_id"], ["job.internal_id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["ruleset_id"], ["yaraxruleset.id"]),
        sa.PrimaryKeyConstraint("job_id"),
    )
    op.create_table(
        "yaraxbatch",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("job_id", sa.Integer(), nullable=False),
        sa.Column("ruleset_id", sa.Integer(), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False),
        sa.Column("batch_key", sa.String(), nullable=False),
        sa.Column("state", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=True),
        sa.Column("files", sa.Integer(), nullable=False),
        sa.Column("manifest_sha256", sa.String(), nullable=False),
        sa.Column("n_match", sa.Integer(), nullable=False),
        sa.Column("n_no_match", sa.Integer(), nullable=False),
        sa.Column("n_error", sa.Integer(), nullable=False),
        sa.Column("n_timeout", sa.Integer(), nullable=False),
        sa.Column("n_incomplete", sa.Integer(), nullable=False),
        sa.Column("n_excluded", sa.Integer(), nullable=False),
        sa.Column("n_disagree", sa.Integer(), nullable=False),
        sa.Column("bytes_scanned", sa.BigInteger(), nullable=False),
        sa.Column("cpu_seconds", sa.Float(), nullable=False),
        sa.Column("queued_at", sa.Integer(), nullable=False),
        sa.Column("finished_at", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(
            ["job_id"], ["job.internal_id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["ruleset_id"], ["yaraxruleset.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("job_id", "attempt", "batch_key"),
    )
    op.create_index("ix_yaraxbatch_job_id", "yaraxbatch", ["job_id"])
    op.create_table(
        "yaraxoutcome",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("batch_id", sa.Integer(), nullable=False),
        sa.Column("job_id", sa.Integer(), nullable=False),
        sa.Column("file", sa.String(), nullable=False),
        sa.Column("outcome", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column("rules", sa.JSON(), nullable=True),
        sa.Column("size", sa.BigInteger(), nullable=True),
        sa.Column("sha256", sa.String(), nullable=True),
        sa.Column("libyara", sa.String(), nullable=False),
        sa.Column("libyara_rules", sa.JSON(), nullable=True),
        sa.Column("disagreement", sa.String(), nullable=True),
        sa.Column("context", sa.JSON(), nullable=True),
        sa.ForeignKeyConstraint(
            ["batch_id"], ["yaraxbatch.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["job_id"], ["job.internal_id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_yaraxoutcome_batch_id", "yaraxoutcome", ["batch_id"])
    op.create_index("ix_yaraxoutcome_job_id", "yaraxoutcome", ["job_id"])
    op.create_index(
        "ix_yaraxoutcome_disagreement", "yaraxoutcome", ["disagreement"]
    )


def downgrade() -> None:
    op.drop_table("yaraxoutcome")
    op.drop_table("yaraxbatch")
    op.drop_table("yaraxjob")
    op.drop_table("yaraxruleset")
