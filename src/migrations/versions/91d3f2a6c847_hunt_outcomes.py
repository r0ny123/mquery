"""Store hunt identities, catalog matches and outcome observations

Revision ID: 91d3f2a6c847
Revises: a7c3e5d9b1f2
"""

from alembic import op
import sqlalchemy as sa

revision = "91d3f2a6c847"
down_revision = "a7c3e5d9b1f2"
branch_labels = None
depends_on = None

RULESET_KEY = ["source_sha256", "engine_version", "options"]
OLD_RULESET_KEY = "yaraxruleset_source_sha256_engine_version_options_key"


def upgrade() -> None:
    op.add_column("yaraxruleset", sa.Column("engine_build_hash", sa.String()))
    op.drop_constraint(OLD_RULESET_KEY, "yaraxruleset", type_="unique")
    # Restore builds encoded by downgrade. Upstream version strings
    # cannot contain a colon.
    op.execute(
        """
        UPDATE yaraxruleset
        SET engine_build_hash = split_part(engine_version, ':build:', 2),
            engine_version = split_part(engine_version, ':build:', 1)
        WHERE engine_version ~ ':build:[0-9a-f]{64}$'
        """
    )
    op.create_unique_constraint(
        "uq_yaraxruleset_build",
        "yaraxruleset",
        [*RULESET_KEY, "engine_build_hash"],
        postgresql_nulls_not_distinct=True,
    )
    op.add_column("yaraxjob", sa.Column("plan_hash", sa.String()))
    op.add_column("yaraxjob", sa.Column("engine_build_hash", sa.String()))
    op.add_column("livehuntversion", sa.Column("member_plans", sa.JSON()))

    op.add_column("job", sa.Column("parent_job_id", sa.Integer()))
    op.create_foreign_key(
        "fk_job_parent",
        "job",
        "job",
        ["parent_job_id"],
        ["internal_id"],
        ondelete="SET NULL",
    )
    op.create_unique_constraint("uq_job_parent", "job", ["parent_job_id"])
    op.add_column("jobagent", sa.Column("start_id", sa.BigInteger()))
    op.add_column("jobagent", sa.Column("high_water", sa.BigInteger()))
    op.add_column("jobagent", sa.Column("follow", sa.Boolean()))
    op.add_column("jobdelivery", sa.Column("pinned_ns", sa.BigInteger()))
    op.add_column("jobdelivery", sa.Column("retry_at", sa.BigInteger()))

    op.add_column("match", sa.Column("catalog_file_id", sa.BigInteger()))
    op.create_foreign_key(
        "fk_match_catalog_file",
        "match",
        "catalogfile",
        ["catalog_file_id"],
        ["id"],
    )
    op.drop_index("uq_match_job_file", table_name="match")
    op.create_index(
        "uq_match_job_file",
        "match",
        ["job_id", sa.text("md5(file)")],
        unique=True,
        postgresql_where=sa.text("catalog_file_id IS NULL"),
    )
    op.create_index(
        "uq_match_job_catalog_file",
        "match",
        ["job_id", "catalog_file_id"],
        unique=True,
        postgresql_where=sa.text("catalog_file_id IS NOT NULL"),
    )

    create_ledger()


def create_ledger() -> None:
    """The outcome ledger, as this revision has it."""
    op.create_table(
        "huntoutcome",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("plan_hash", sa.String(), nullable=False),
        sa.Column("engine_build_hash", sa.String(), nullable=False),
        sa.Column(
            "catalog_file_id",
            sa.BigInteger(),
            sa.ForeignKey("catalogfile.id"),
            nullable=False,
        ),
        sa.Column("job_id", sa.Integer(), nullable=False),
        sa.Column("delivery_id", sa.Integer(), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False),
        sa.Column("member_id", sa.String(), nullable=False),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column("rules", sa.ARRAY(sa.String()), nullable=False),
        sa.Column("context", sa.JSON(), nullable=False),
        sa.Column("raw", sa.Boolean(), nullable=False),
        sa.Column("raw_stamp", sa.String()),
        sa.Column("raw_checked_ns", sa.BigInteger()),
        sa.Column("reusable", sa.Boolean(), nullable=False),
        sa.UniqueConstraint(
            "job_id",
            "delivery_id",
            "attempt",
            "member_id",
            "catalog_file_id",
            name="uq_huntoutcome_producer",
        ),
        sa.CheckConstraint(
            "kind IN ('match', 'no_match', 'error', 'timeout', 'incomplete', "
            "'filtered', 'unvisited')",
            name="ck_huntoutcome_kind",
        ),
        sa.CheckConstraint(
            "NOT reusable OR (kind IN ('match', 'no_match') AND (NOT raw OR "
            "(raw_stamp IS NOT NULL AND raw_stamp <> '' AND "
            "raw_checked_ns IS NOT NULL AND raw_checked_ns > 0)))",
            name="ck_huntoutcome_final",
        ),
    )
    op.create_index(
        "uq_huntoutcome_final",
        "huntoutcome",
        ["plan_hash", "engine_build_hash", "catalog_file_id"],
        unique=True,
        postgresql_where=sa.text("reusable"),
    )
    op.execute(
        """
        CREATE FUNCTION check_huntoutcome_catalog() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM catalogfile c
                WHERE c.id = NEW.catalog_file_id
                  AND NEW.raw = (c.source IS NULL)
                  AND (NOT NEW.reusable OR NOT NEW.raw
                       OR NEW.raw_stamp = c.raw_stamp)
            ) THEN
                RAISE check_violation USING
                    MESSAGE = 'Hunt outcome does not match its catalog file';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER check_huntoutcome_catalog
        BEFORE INSERT OR UPDATE ON huntoutcome
        FOR EACH ROW EXECUTE FUNCTION check_huntoutcome_catalog()
        """
    )


def downgrade() -> None:
    # Keep build-specific cache rows distinct and keep the jobs linked to
    # them. Older admissions will compile again if they have no old row.
    op.execute(
        "UPDATE yaraxruleset SET engine_version = "
        "engine_version || ':build:' || engine_build_hash "
        "WHERE engine_build_hash IS NOT NULL"
    )
    op.create_unique_constraint(OLD_RULESET_KEY, "yaraxruleset", RULESET_KEY)
    # Keep a path-only match if present, or the oldest catalog match.
    op.execute(
        """
        DELETE FROM match WHERE id IN (
            SELECT id FROM (
                SELECT id, row_number() OVER (
                    PARTITION BY job_id, md5(file)
                    ORDER BY catalog_file_id IS NOT NULL, id
                ) AS path_rank
                FROM match
            ) ranked
            WHERE path_rank > 1
        )
        """
    )
    op.drop_index("uq_match_job_file", table_name="match")
    op.create_index(
        "uq_match_job_file",
        "match",
        ["job_id", sa.text("md5(file)")],
        unique=True,
    )

    op.drop_table("huntoutcome")
    op.execute("DROP FUNCTION check_huntoutcome_catalog()")
    op.drop_index("uq_match_job_catalog_file", table_name="match")
    op.drop_constraint("fk_match_catalog_file", "match", type_="foreignkey")
    op.drop_column("match", "catalog_file_id")

    op.drop_column("jobdelivery", "retry_at")
    op.drop_column("jobdelivery", "pinned_ns")
    for column in ("follow", "high_water", "start_id"):
        op.drop_column("jobagent", column)
    op.drop_constraint("uq_job_parent", "job", type_="unique")
    op.drop_constraint("fk_job_parent", "job", type_="foreignkey")
    op.drop_column("job", "parent_job_id")

    op.drop_column("livehuntversion", "member_plans")
    op.drop_column("yaraxjob", "engine_build_hash")
    op.drop_column("yaraxjob", "plan_hash")
    op.drop_constraint("uq_yaraxruleset_build", "yaraxruleset", type_="unique")
    op.drop_column("yaraxruleset", "engine_build_hash")
