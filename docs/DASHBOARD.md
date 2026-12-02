# Phase 9 SOC dashboard

The dashboard is a read-only, loopback application for the monitoring enclave.
It uses one organization, site, and source scope selected at launch. The
ingestion API is a separate process. Use a PostgreSQL account with permission
to read telemetry and give the dashboard process read access to its own shadow
output directory.

Apply the new receipt index migration using the database migration account.

```sh
uv run --locked alembic upgrade head
```

Set `NEXGUARD_DATABASE_URL` to the read-only PostgreSQL connection and supply
the dashboard settings in the process environment.

| Setting | Value |
| --- | --- |
| `NEXGUARD_DASHBOARD_ORGANIZATION_ID` | Organization UUID |
| `NEXGUARD_DASHBOARD_SITE_ID` | Site UUID |
| `NEXGUARD_DASHBOARD_SOURCE_ID` | Source UUID |
| `NEXGUARD_DASHBOARD_PASSWORD` | Random operator password of at least 24 characters, supplied as a secret |
| `NEXGUARD_DASHBOARD_SHADOW_DIRECTORY` | Optional Phase 8 output directory for the same source |

```sh
uv run --locked uvicorn nexguard.dashboard:create_app --factory --host 127.0.0.1 --port 8101
```

Open `http://127.0.0.1:8101/` from inside the enclave and sign in as
`operator` with the configured password. Keep this Basic-authenticated HTTP
listener on loopback. The shell and API refresh from stored data every 30
seconds and support a manual refresh.

Telemetry activity counts database receipts in the current UTC hour and 23
earlier hourly buckets. The recent table gives observation and receipt times
for the latest 12 records. The last-receipt card reports data freshness. A
source can be quiet while its collector is running.

Detector totals read the latest 12 committed Phase 8 summaries for the
configured source. Each denominator counts only intervals where that detector
was enabled. Shadow flags are review signals, and the production alert area
has an explicit unconfigured state. Empty telemetry, unsettled shadow output,
scope mismatches and temporary failures have distinct readouts.
