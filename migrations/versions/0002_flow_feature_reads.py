"""Index source-scoped flow reads in stable observation order."""

from alembic import op

revision = "0002_flow_feature_reads"
down_revision = "0001_telemetry_events"
branch_labels = None
depends_on = None

_INDEX = "ix_telemetry_source_origin_observed_at"


def upgrade() -> None:
    op.create_index(
        _INDEX,
        "telemetry_events",
        ["organization_id", "site_id", "source_id", "origin", "observed_at", "event_id"],
    )


def downgrade() -> None:
    op.drop_index(_INDEX, table_name="telemetry_events")
