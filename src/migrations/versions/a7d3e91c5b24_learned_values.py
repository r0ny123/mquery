"""Keep the hashes that scans tell of files

Revision ID: a7d3e91c5b24
Revises: e8b2c5d90f13
"""

from alembic import op
import sqlalchemy as sa

revision = "a7d3e91c5b24"
down_revision = "e8b2c5d90f13"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "learnedvalue",
        sa.Column("name", sa.String(), primary_key=True),
        sa.Column(
            "catalog_file_id",
            sa.BigInteger(),
            primary_key=True,
            autoincrement=False,
        ),
        sa.Column("value", sa.BigInteger()),
    )
    op.create_index("ix_learnedvalue_value", "learnedvalue", ["name", "value"])
    op.execute("SET lock_timeout = '10s'")
    op.create_index(
        "ix_catalogfile_raw",
        "catalogfile",
        ["agent_group", "id"],
        postgresql_where=sa.text("source IS NULL"),
        postgresql_include=["retired_ns"],
    )
    op.add_column("job", sa.Column("learns", sa.ARRAY(sa.String())))
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    op.execute("SET lock_timeout = '10s'")
    op.drop_column("job", "learns")
    op.drop_index("ix_catalogfile_raw", table_name="catalogfile")
    op.execute("RESET lock_timeout")
    op.drop_table("learnedvalue")
