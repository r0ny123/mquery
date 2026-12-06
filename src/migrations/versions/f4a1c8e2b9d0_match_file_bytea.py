"""Store match.file as bytea

Revision ID: f4a1c8e2b9d0
Revises: c2d8e5f1a7b3
"""

from alembic import op
import sqlalchemy as sa

revision = "f4a1c8e2b9d0"
down_revision = "c2d8e5f1a7b3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("DROP INDEX IF EXISTS uq_match_job_file")
    op.alter_column(
        "match",
        "file",
        existing_type=sa.String(),
        type_=sa.LargeBinary(),
        existing_nullable=False,
        postgresql_using="convert_to(file, 'UTF8')",
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_match_job_file ON match (job_id, md5(file))"
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            PERFORM convert_from(file, 'UTF8') FROM match;
        EXCEPTION WHEN character_not_in_repertoire OR untranslatable_character THEN
            RAISE EXCEPTION
                'Cannot downgrade match.file to varchar: match contains non-UTF-8 bytes that cannot round-trip through text';
        END $$;
        """
    )
    op.execute("DROP INDEX IF EXISTS uq_match_job_file")
    op.alter_column(
        "match",
        "file",
        existing_type=sa.LargeBinary(),
        type_=sa.String(),
        existing_nullable=False,
        postgresql_using="convert_from(file, 'UTF8')",
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_match_job_file ON match (job_id, md5(file))"
    )
