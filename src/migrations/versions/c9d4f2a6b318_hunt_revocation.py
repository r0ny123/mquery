"""Canary misses revoke a plan's ledger on a group

Revision ID: c9d4f2a6b318
Revises: a8c3e5f7b912

The upgrade revokes the ledgers of misses that certificates recorded
before it: the closed ranges stay, but no search reuses them. A search
kept live keeps only its last pass's certificate. The downgrade deletes the ranges of revoked ledgers, which the release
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
        sa.Column(
            "seq", sa.BigInteger(), primary_key=True, autoincrement=False
        ),
        sa.Column("plan_hash", sa.String(), nullable=False),
        sa.Column("engine_build_hash", sa.String(), nullable=False),
        sa.Column("translator_key", sa.String()),
        sa.Column("index_salt", sa.Integer(), nullable=False),
        sa.Column("agent_group", sa.String(), nullable=False),
        sa.Column("job_id", sa.Integer()),
    )
    op.create_index(
        "ix_huntrevocation_ledger",
        "huntrevocation",
        ["plan_hash", "engine_build_hash", "agent_group", "index_salt", "seq"],
    )
    op.execute(f"SELECT pg_advisory_xact_lock({CLOSE_LOCK})")
    # A miss recorded no index salt: revoke each salt its ledger has, and
    # the only one there has been, 1, for a ledger with no range yet.
    op.execute(
        """
        INSERT INTO huntrevocation
        SELECT (SELECT coalesce(max(closed_seq), 0) FROM huntrange)
                   + row_number() OVER (ORDER BY m.job_id, m.agent_group,
                                                 m.index_salt),
               m.plan_hash, m.engine_build_hash, m.translator_key,
               m.index_salt, m.agent_group, m.job_id
        FROM (
            SELECT DISTINCT y.plan_hash, y.engine_build_hash,
                   y.translator_key, coalesce(r.index_salt, 1) AS index_salt,
                   a.key AS agent_group,
                   j.internal_id AS job_id
            FROM job j
            JOIN yaraxjob y ON y.job_id = j.internal_id
            CROSS JOIN LATERAL json_each(
                CASE WHEN json_typeof(j.certificate -> 'canary') = 'object'
                     THEN j.certificate -> 'canary' END
            ) AS a
            LEFT JOIN huntrange r
              ON r.plan_hash = y.plan_hash
             AND r.engine_build_hash = y.engine_build_hash
             AND r.translator_key IS NOT DISTINCT FROM y.translator_key
             AND r.agent_group = a.key
            WHERE y.plan_hash IS NOT NULL AND y.engine_build_hash IS NOT NULL
              AND json_typeof(a.value) = 'object'
              AND a.value ->> 'status' = 'miss'
        ) m
        """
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
