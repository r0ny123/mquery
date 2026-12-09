"""Replace the per-file outcome ledger with covered id ranges

Revision ID: b6e1d4c9a273
Revises: b7d2e4c9a1f3
"""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

from alembic import op
import sqlalchemy as sa

revision = "b6e1d4c9a273"
down_revision = "b7d2e4c9a1f3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Every statement takes its locks with a bound wait, for the whole
    # migration: it fails rather than queue behind a long read of a table
    # while holding locks that block the others.
    op.execute("SET lock_timeout = '10s'")
    op.create_table(
        "huntrange",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("plan_hash", sa.String(), nullable=False),
        sa.Column("engine_build_hash", sa.String(), nullable=False),
        sa.Column("agent_group", sa.String(), nullable=False),
        sa.Column("last_id", sa.BigInteger(), nullable=False),
        sa.Column("catalog_rows", sa.BigInteger(), nullable=False),
        sa.Column("pinned_ns", sa.BigInteger(), nullable=False),
        sa.Column("job_id", sa.Integer(), nullable=False),
        sa.Column("translator_key", sa.String()),
        sa.Column("index_salt", sa.Integer(), nullable=False),
        sa.Column("closed", sa.Boolean(), nullable=False),
        sa.Column("closed_seq", sa.BigInteger()),
    )
    op.add_column("job", sa.Column("reuse_seq", sa.BigInteger()))
    op.create_index(
        "ix_huntrange_plan",
        "huntrange",
        ["plan_hash", "engine_build_hash", "agent_group"],
        postgresql_where=sa.text("closed"),
    )
    op.create_index("ix_huntrange_job_id", "huntrange", ["job_id"])
    op.create_index(
        "ix_huntrange_closed_seq", "huntrange", ["closed_seq"], unique=True
    )
    op.create_table(
        "huntmatch",
        sa.Column(
            "range_id",
            sa.BigInteger(),
            sa.ForeignKey("huntrange.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("catalog_file_id", sa.BigInteger(), primary_key=True),
        sa.Column("rules", sa.ARRAY(sa.String()), nullable=False),
        sa.Column("context", sa.JSON(), nullable=False),
        sa.Column("meta", sa.JSON(), nullable=False),
    )
    # A livehunt's standing job follows the catalog stream from the high
    # water mark the group kept, and its open batches name their ids.
    op.execute(
        """
        WITH old AS (
            SELECT l.start_id, l.high_water, d.id AS dataset_id,
                   d.job_agent_id
            FROM livehunt l
            JOIN jobdataset d ON d.id = l.dataset_id
            JOIN jobagent b ON b.id = d.job_agent_id
            WHERE b.follow IS NOT TRUE
        ), moved AS (
            UPDATE jobdataset d SET stream_next = old.high_water
            FROM old WHERE d.id = old.dataset_id
        )
        UPDATE jobagent b SET follow = true, start_id = old.start_id
        FROM old WHERE b.id = old.job_agent_id
        """
    )
    op.execute(
        """
        UPDATE jobdelivery SET candidate_ids = ARRAY(
            SELECT CAST(e.id AS bigint)
            FROM json_array_elements_text(livehunt_meta)
                WITH ORDINALITY AS e(id, n)
            ORDER BY e.n)
        WHERE livehunt_meta IS NOT NULL AND candidate_ids IS NULL
        """
    )
    op.drop_column("jobdelivery", "livehunt_meta")
    op.drop_column("livehunt", "start_id")
    op.drop_column("livehunt", "high_water")
    op.drop_column("jobagent", "high_water")
    op.add_column("jobagent", sa.Column("blind", sa.Boolean()))
    # Last: dropping the ledger locks catalogfile, which its foreign key
    # refers to, and the lock is held until the migration commits. Nothing
    # wrote to the ledger yet.
    op.drop_table("huntoutcome")
    op.execute("DROP FUNCTION check_huntoutcome_catalog()")
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    op.execute("SET lock_timeout = '10s'")
    op.add_column("jobagent", sa.Column("high_water", sa.BigInteger()))
    op.add_column("livehunt", sa.Column("start_id", sa.BigInteger()))
    op.add_column("livehunt", sa.Column("high_water", sa.BigInteger()))
    op.add_column("jobdelivery", sa.Column("livehunt_meta", sa.JSON()))
    # Back to the group's own high water mark; the next upgrade moves the
    # job onto the stream again from there.
    op.execute(
        """
        WITH moved AS (
            UPDATE livehunt l
            SET start_id = coalesce(b.start_id, 1),
                high_water = coalesce(d.stream_next, 0)
            FROM jobdataset d JOIN jobagent b ON b.id = d.job_agent_id
            WHERE d.id = l.dataset_id
            RETURNING b.id
        )
        UPDATE jobagent SET follow = NULL WHERE id IN (SELECT id FROM moved)
        """
    )
    op.execute(
        """
        UPDATE jobdelivery SET livehunt_meta = to_json(candidate_ids)
        WHERE candidate_ids IS NOT NULL
          AND dataset_id IN (SELECT dataset_id FROM livehunt)
        """
    )
    op.alter_column("livehunt", "start_id", nullable=False)
    op.alter_column("livehunt", "high_water", nullable=False)
    op.drop_table("huntmatch")
    op.drop_table("huntrange")
    op.drop_column("job", "reuse_seq")
    op.drop_column("jobagent", "blind")
    spec = spec_from_file_location(
        "hunt_outcomes",
        Path(__file__).with_name("91d3f2a6c847_hunt_outcomes.py"),
    )
    assert spec is not None and spec.loader is not None
    previous = module_from_spec(spec)
    spec.loader.exec_module(previous)
    # Last: the ledger's foreign key locks catalogfile until the commit.
    previous.create_ledger()
    op.execute("RESET lock_timeout")
