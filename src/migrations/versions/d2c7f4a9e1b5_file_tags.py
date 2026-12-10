"""Tags on catalog files, set on a search's matches, and an index of
each job's matches

Revision ID: d2c7f4a9e1b5
Revises: b5d2e8f1a3c7
"""

from alembic import op
import sqlalchemy as sa

revision = "d2c7f4a9e1b5"
down_revision = "b5d2e8f1a3c7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # The foreign key locks catalogfile: fail rather than queue behind a
    # writer while blocking the ones after it.
    op.execute("SET lock_timeout = '10s'")
    # A run that failed building the index left the table: re-runnable.
    if not sa.inspect(op.get_bind()).has_table("filetag"):
        op.create_table(
            "filetag",
            sa.Column(
                "catalog_file_id",
                sa.BigInteger(),
                sa.ForeignKey("catalogfile.id", ondelete="CASCADE"),
                primary_key=True,
            ),
            sa.Column("tag", sa.String(), primary_key=True),
            sa.Column("owner", sa.String(), nullable=False),
        )
    op.execute("RESET lock_timeout")
    # Workers keep adding matches while it is built. A failed build
    # leaves an invalid index, which would stay unused.
    invalid = (
        op.get_bind()
        .execute(
            sa.text(
                "SELECT 1 FROM pg_index WHERE NOT indisvalid"
                " AND indexrelid = to_regclass('ix_match_job_id')"
            )
        )
        .first()
    )
    with op.get_context().autocommit_block():
        if invalid:
            op.execute("DROP INDEX CONCURRENTLY ix_match_job_id")
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_match_job_id"
            " ON match (job_id, id)"
        )


def downgrade() -> None:
    op.drop_index("ix_match_job_id", table_name="match")
    op.drop_table("filetag")
