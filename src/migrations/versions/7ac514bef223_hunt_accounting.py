"""Record hunt costs and live workers.

Revision ID: 7ac514bef223
Revises: e7b2d9a4c1f6
"""

from alembic import op
import sqlalchemy as sa

revision = "7ac514bef223"
down_revision = "e7b2d9a4c1f6"
branch_labels = None
depends_on = None

TOTALS = ("scan_timeouts", "scan_cpu_ns", "scan_ns", "lookup_ns")
COLUMNS = {
    "job": ("translate_ns", "admission_ns", *TOTALS),
    "jobdelivery": ("scanned_bytes", "scan_cpu_ns"),
}


def upgrade() -> None:
    for table, fields in COLUMNS.items():
        for field in fields:
            total = table == "job" and field in TOTALS
            op.add_column(
                table,
                sa.Column(
                    field,
                    sa.BigInteger(),
                    nullable=not total,
                    server_default="0" if total else None,
                ),
            )
    op.create_table(
        "workerpresence",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column(
            "agent_id",
            sa.Integer(),
            sa.ForeignKey("agentgroup.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("workers", sa.Integer(), nullable=False),
        sa.Column("expires", sa.BigInteger(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("workerpresence")
    for table, fields in COLUMNS.items():
        for field in fields:
            op.drop_column(table, field)
