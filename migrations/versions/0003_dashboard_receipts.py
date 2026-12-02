"""Index recent receipt queries within a dashboard source scope."""

from alembic import op

revision = "0003_dashboard_receipts"
down_revision = "0002_flow_feature_reads"
branch_labels = None
depends_on = None

INDEX = "ix_telemetry_source_received_at"


def upgrade() -> None:
    op.create_index(
        INDEX, "telemetry_events",
        ["organization_id", "site_id", "source_id", "received_at", "event_id"],
    )


def downgrade() -> None:
    op.drop_index(INDEX, table_name="telemetry_events")
