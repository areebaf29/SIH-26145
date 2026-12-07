"""Append scoped alert blocks linked by SHA-256."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0004_alert_blocks"
down_revision = "0003_dashboard_receipts"
branch_labels = None
depends_on = None


def upgrade():
    keys = ("organization_id", "site_id", "source_id")
    op.create_table(
        "alert_blocks",
        *(sa.Column(k, sa.Uuid, primary_key=True) for k in keys),
        sa.Column("height", sa.Integer, primary_key=True),
        sa.Column("alert_key", sa.String(64), nullable=False),
        sa.Column("previous_hash", sa.String(64), nullable=False),
        sa.Column("block_hash", sa.String(64), nullable=False),
        sa.Column("record", JSONB, nullable=False),
    )
    op.create_index("uq_alert_key", "alert_blocks", [*keys, "alert_key"], unique=True)


def downgrade():
    op.drop_table("alert_blocks")
