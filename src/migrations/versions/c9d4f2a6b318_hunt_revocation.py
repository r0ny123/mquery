"""Canary misses revoke a plan's ledger on a group

Revision ID: c9d4f2a6b318
Revises: a8c3e5f7b912

The downgrade deletes the ranges of revoked ledgers, which the release
before would reuse. Run it with no search between its first select and
its certificate: deleting can lower the last place in the closing order.
"""

from alembic import op
import sqlalchemy as sa

revision = "c9d4f2a6b318"
down_revision = "a8c3e5f7b912"
branch_labels = None
depends_on = None

CLOSE_LOCK = 0x5332CA7B


def upgrade() -> None:
    op.execute("SET lock_timeout = '10s'")
    op.create_table(
        "huntrevocation",
        sa.Column("seq", sa.BigInteger(), primary_key=True),
        sa.Column("plan_hash", sa.String(), nullable=False),
        sa.Column("engine_build_hash", sa.String(), nullable=False),
        sa.Column("translator_key", sa.String()),
        sa.Column("index_salt", sa.Integer(), nullable=False),
        sa.Column("agent_group", sa.String(), nullable=False),
        sa.Column("job_id", sa.Integer()),
    )
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    op.execute("SET lock_timeout = '10s'")
    op.execute(f"SELECT pg_advisory_xact_lock({CLOSE_LOCK})")
    # Their match rows go with them.
    op.execute(
        """
        DELETE FROM huntrange r USING huntrevocation v
        WHERE r.plan_hash = v.plan_hash
          AND r.engine_build_hash = v.engine_build_hash
          AND r.translator_key IS NOT DISTINCT FROM v.translator_key
          AND r.index_salt = v.index_salt
          AND r.agent_group = v.agent_group
        """
    )
    op.drop_table("huntrevocation")
    op.execute("RESET lock_timeout")
